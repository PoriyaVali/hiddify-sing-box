package balancer

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/monitoring"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func RegisterLoadBalance(registry *outbound.Registry) {
	outbound.Register[option.BalancerOutboundOptions](registry, C.TypeBalancer, NewLoadBalance)
}

var _ adapter.OutboundGroup = (*Balancer)(nil)

const (
	StrategyRoundRobin        = "round-robin"
	StrategyConsistentHashing = "consistent-hashing"
	StrategyStickySessions    = "sticky-sessions"
	StrategyLowestDelay       = "lowest-delay"
)

// idleBeforeCut: a connection on which data moved this recently is not cut,
// even if its node failed its tests. It is not longer than the time between
// those two tests, so whatever has been waiting since the node went away is.
const idleBeforeCut = 3 * time.Second

type Balancer struct {
	outbound.Adapter
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	connection                   adapter.ConnectionManager
	logger                       log.ContextLogger
	tags                         []string
	strategyFn                   Strategy
	options                      option.BalancerOutboundOptions
	interruptExternalConnections bool

	monitor *monitoring.OutboundMonitoring

	updateAccess sync.Mutex
	links        links
	silentDelay  time.Duration
}

func NewLoadBalance(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.BalancerOutboundOptions) (adapter.Outbound, error) {
	if options.Strategy == "" {
		options.Strategy = StrategyRoundRobin
	}
	outbound := &Balancer{
		Adapter:                      outbound.NewAdapter(C.TypeBalancer, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.Outbounds),
		ctx:                          ctx,
		outbound:                     service.FromContext[adapter.OutboundManager](ctx),
		connection:                   service.FromContext[adapter.ConnectionManager](ctx),
		logger:                       logger,
		tags:                         options.Outbounds,
		interruptExternalConnections: options.InterruptExistConnections,
		options:                      options,
		silentDelay:                  defaultSilentAfter,
	}
	if len(outbound.tags) == 0 {
		return nil, E.New("missing tags")
	}

	return outbound, nil
}

func (s *Balancer) Strategy() string {
	return s.options.Strategy
}

func (s *Balancer) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateStart:
		return s.start()
	case adapter.StartStatePostStart:
		go s.worker()
	}
	return nil
}

func (s *Balancer) start() error {
	s.monitor = monitoring.Get(s.ctx)
	s.logger.Info("starting load balance, monitoring enabled: ", s.monitor != nil)
	outbounds := make([]adapter.Outbound, 0, len(s.tags))
	for i, tag := range s.tags {
		detour, loaded := s.outbound.Outbound(tag)
		if !loaded {
			return E.New("outbound ", i, " not found: ", tag)
		}
		outbounds = append(outbounds, detour)
	}
	switch s.options.Strategy {
	case StrategyRoundRobin:
		s.strategyFn = NewRoundRobin(outbounds, s.options)
	case StrategyConsistentHashing:
		s.strategyFn = NewConsistentHashing(outbounds, s.options)
	case StrategyStickySessions:
		s.strategyFn = NewStickySession(outbounds, s.options)
	case StrategyLowestDelay:
		s.strategyFn = NewLowestDelay(outbounds, s.options)
	default:
		return E.New("unknown load balance strategy: ", s.options.Strategy)
	}
	if s.monitor != nil {
		// What the last session found is a better start than none: the first
		// connections come before the first test has a result.
		s.strategyFn.UpdateOutboundsInfo(s.monitor.OutboundsHistory(s.Tag()))
	}
	return nil
}

func (s *Balancer) worker() {
	if s.monitor == nil {
		return
	}
	observer, err := s.monitor.SubscribeGroup(s.Tag())
	if err != nil {
		s.logger.Error("failed to observe monitoring group: ", err)
		return
	}
	defer s.monitor.UnsubscribeGroup(s.Tag(), observer)

	for {
		select {
		case <-s.ctx.Done():
			return
		case _, ok := <-observer:
			if !ok {
				return
			}
			history := s.update()
			// Make sure the pick and the next candidates carry data both
			// ways. Checking a few together means the group can switch once,
			// to a verified node, instead of trying them one at a time.
			for _, tag := range transferCandidates(s.strategyFn.Now(), history, 3) {
				s.monitor.VerifyTransfer(tag)
			}
		}
	}
}

// update hands the latest results to the strategy and cuts the connections of
// nodes that stopped working while another one works; their users would wait
// for minutes otherwise. All other connections stay, also when new ones go
// elsewhere from now on: a node that became faster is no reason to break a
// download or a call on one that works.
func (s *Balancer) update() map[string]*adapter.URLTestHistory {
	s.updateAccess.Lock()
	defer s.updateAccess.Unlock()
	history := s.monitor.OutboundsHistory(s.Tag())
	s.strategyFn.UpdateOutboundsInfo(history)
	if stopped := stoppedNodes(history); len(stopped) > 0 {
		if closed := s.links.interrupt(stopped, idleBeforeCut, s.interruptExternalConnections); closed > 0 {
			s.logger.Info("closed ", closed, " connections of nodes that stopped working")
		}
	}
	return history
}

// stoppedNodes are the nodes whose connections are better opened again: they
// failed two tests in a row, or do not carry data. It is empty while no other
// node is known to work.
func stoppedNodes(history map[string]*adapter.URLTestHistory) map[string]bool {
	stopped := make(map[string]bool)
	var works bool
	for tag, his := range history {
		switch getModifiedDelay(his).class() {
		case classVerified:
			works = true
		case classNoTransfer:
			stopped[tag] = true
		case classDead:
			stopped[tag] = his.Failures > 1
		}
	}
	if !works {
		return nil
	}
	return stopped
}

// silentAfter is how long node may take to open a connection before a second
// one is asked as well: longer for one that is known to be slow.
func (s *Balancer) silentAfter(node adapter.Outbound) time.Duration {
	delay := time.Duration(s.strategyFn.Delay(node.Tag())) * time.Millisecond
	return s.silentDelay + min(2*delay, s.silentDelay)
}

// opened is told about every connection that a node opened.
func (s *Balancer) opened(metadata *adapter.InboundContext, network string, picked adapter.Outbound, node adapter.Outbound, failures []error) {
	if node == picked {
		if poolNetwork(network) == N.NetworkTCP { // opening a UDP socket proves nothing
			s.monitor.ReportSuccess(node.Tag())
		}
		return
	}
	if sessions, isSessions := s.strategyFn.(sessionStrategy); isSessions {
		sessions.moved(*metadata, node)
	}
	if len(failures) > 0 && E.IsClosedOrCanceled(failures[0]) {
		return // the device changed its network, which is not the node's fault
	}
	if s.monitor.ReportFailure(picked.Tag()) {
		s.update()
	}
}

func (s *Balancer) Now() string {
	if s.strategyFn == nil {
		return ""
	}
	return s.strategyFn.Now()
}

func (s *Balancer) All() []string {
	return s.tags
}

// SelectsPerConnection marks the balancer as a per-connection group: the
// router hands it each connection instead of following Selected. //H
func (s *Balancer) SelectsPerConnection() {}

// Selected reports the strategy's current pick, for display and URL tests.
func (s *Balancer) Selected(network string) adapter.Outbound {
	tag := s.Now()
	if tag == "" {
		return nil
	}
	outbound, _ := s.outbound.Outbound(tag)
	return outbound
}

// AttachConnection has nothing to do: the router attaches a connection before
// the group has picked a node for it, and the group keeps track of what each
// node carries by itself.
func (s *Balancer) AttachConnection(closer io.Closer) func() {
	return func() {}
}

func (s *Balancer) dialer(ctx context.Context, node adapter.Outbound, metadata *adapter.InboundContext, inbound io.Closer) *nodeDialer {
	return &nodeDialer{
		Outbound: node,
		group:    s,
		metadata: metadata,
		link:     &link{group: &s.links, inbound: inbound, external: interrupt.IsExternalConnectionFromContext(ctx)},
	}
}

func contextMetadata(ctx context.Context) *adapter.InboundContext {
	if metadata := adapter.ContextFrom(ctx); metadata != nil {
		return metadata
	}
	return &adapter.InboundContext{}
}

func (s *Balancer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	metadata := contextMetadata(ctx)
	dialer := s.dialer(ctx, s.strategyFn.Select(*metadata, network, true), metadata, nil)
	conn, err := dialer.DialContext(ctx, network, destination)
	if err != nil {
		s.logger.ErrorContext(ctx, err)
		return nil, err
	}
	return dialer.link.outboundConn(conn), nil
}

func (s *Balancer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	metadata := contextMetadata(ctx)
	selected := s.strategyFn.Select(*metadata, N.NetworkUDP, true)
	if !common.Contains(selected.Network(), N.NetworkUDP) {
		return nil, E.New("missing supported outbound")
	}
	dialer := s.dialer(ctx, selected, metadata, nil)
	conn, err := dialer.ListenPacket(ctx, destination)
	if err != nil {
		s.logger.ErrorContext(ctx, err)
		return nil, err
	}
	return dialer.link.outboundPacketConn(conn), nil
}

func (s *Balancer) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = interrupt.ContextWithIsExternalConnection(ctx, true)
	selected := s.strategyFn.Select(metadata, N.NetworkTCP, true)
	metadata.SetRealOutbound(selected.Tag())
	dialer := s.dialer(ctx, selected, &metadata, conn)
	conn = dialer.link.inboundConn(conn)
	if outboundHandler, isHandler := selected.(adapter.ConnectionHandler); isHandler {
		dialer.link.carriedBy(selected.Tag(), nil, func() {})
		outboundHandler.NewConnection(ctx, conn, metadata, onClose)
	} else {
		s.connection.NewConnection(ctx, dialer, conn, metadata, onClose)
	}
}

func (s *Balancer) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = interrupt.ContextWithIsExternalConnection(ctx, true)
	selected := s.strategyFn.Select(metadata, N.NetworkUDP, true)
	if !common.Contains(selected.Network(), N.NetworkUDP) {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("missing supported outbound"))
		return
	}
	metadata.SetRealOutbound(selected.Tag())
	dialer := s.dialer(ctx, selected, &metadata, conn)
	conn = dialer.link.inboundPacketConn(conn)
	if outboundHandler, isHandler := selected.(adapter.PacketConnectionHandler); isHandler {
		dialer.link.carriedBy(selected.Tag(), nil, func() {})
		outboundHandler.NewPacketConnection(ctx, conn, metadata, onClose)
	} else {
		s.connection.NewPacketConnection(ctx, dialer, conn, metadata, onClose)
	}
}
