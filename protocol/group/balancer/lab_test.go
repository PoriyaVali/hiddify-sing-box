package balancer

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

type nodeState int

const (
	up         nodeState = iota
	refusing             // the server is gone and says so
	silent               // the server is gone, or a carrier drops its packets
	failsTests           // carries data, but not to the address the URL test asks for
)

var (
	errRefused = errors.New("connection refused")
	echoServer = M.ParseSocksaddrHostPort("echo", 7)
	sinkServer = M.ParseSocksaddrHostPort("sink", 9) // takes everything, says nothing
)

// testNode is an outbound whose server can be slowed down, shut down or
// silenced while connections run through it.
type testNode struct {
	tag      string
	networks []string

	access sync.Mutex
	state  nodeState
	delay  time.Duration
	deaf   bool            // does not notice that its context has ended
	dials  int             // for users
	tests  int             // for URL tests
	open   int             // connections that were opened and not closed
	last   context.Context // what the last user connection was dialed with
}

func newNode(tag string, delay time.Duration) *testNode {
	return &testNode{tag: tag, networks: []string{N.NetworkTCP, N.NetworkUDP}, delay: delay}
}

func (n *testNode) Type() string           { return "test" }
func (n *testNode) Tag() string            { return n.tag }
func (n *testNode) Network() []string      { return n.networks }
func (n *testNode) Dependencies() []string { return nil }
func (n *testNode) DisplayType() string    { return "test" }
func (n *testNode) IsReady() bool          { return true }

func (n *testNode) set(state nodeState, delay time.Duration) {
	n.access.Lock()
	defer n.access.Unlock()
	n.state, n.delay = state, delay
}

func (n *testNode) setDeaf(delay time.Duration) {
	n.access.Lock()
	defer n.access.Unlock()
	n.deaf, n.delay = true, delay
}

func (n *testNode) count() (dials int, open int) {
	n.access.Lock()
	defer n.access.Unlock()
	return n.dials, n.open
}

func (n *testNode) current() (nodeState, time.Duration) {
	n.access.Lock()
	defer n.access.Unlock()
	return n.state, n.delay
}

func (n *testNode) dial(ctx context.Context, host string) (net.Conn, error) {
	n.access.Lock()
	state, delay := n.state, n.delay
	switch host {
	case "test":
		n.tests++
		if state == failsTests {
			state = refusing
		}
	case "echo", "sink":
		n.dials++
		n.last = ctx
	case "nowhere": // a server that is down, whichever way one goes to it
		n.dials++
		n.access.Unlock()
		select {
		case <-time.After(3 * time.Second):
			return nil, errRefused
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	default: // the monitor asks for the node's address
		state = refusing
	}
	if n.deaf {
		ctx = context.WithoutCancel(ctx)
	}
	n.access.Unlock()
	switch state {
	case refusing:
		return nil, errRefused
	case silent:
		<-ctx.Done()
		return nil, ctx.Err()
	}
	select {
	case <-time.After(delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	near, far := net.Pipe()
	switch host {
	case "test":
		go n.serveTest(far)
	case "echo":
		go n.serveEcho(far)
	case "sink":
		go n.serveSink(far)
	}
	n.access.Lock()
	n.open++
	n.access.Unlock()
	return &testConn{Conn: near, node: n}, nil
}

type testConn struct {
	net.Conn
	node *testNode
	once sync.Once
}

func (c *testConn) Close() error {
	c.once.Do(func() {
		c.node.access.Lock()
		c.node.open--
		c.node.access.Unlock()
	})
	return c.Conn.Close()
}

func (n *testNode) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return n.dial(ctx, destination.Fqdn)
}

func (n *testNode) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := n.dial(ctx, destination.Fqdn)
	if err != nil {
		return nil, err
	}
	return testPacketConn{conn}, nil
}

// testPacketConn carries one packet per write, as net.Pipe does.
type testPacketConn struct {
	net.Conn
}

func (c testPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, echoServer, err
}

func (c testPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.Write(p)
}

func (n *testNode) serveEcho(conn net.Conn) {
	defer conn.Close()
	buffer := make([]byte, 1024)
	for {
		length, err := conn.Read(buffer)
		if err != nil {
			return
		}
		if state, _ := n.current(); state == silent || state == refusing {
			continue // a server that lost its power does not say goodbye
		}
		if _, err = conn.Write(buffer[:length]); err != nil {
			return
		}
	}
}

func (n *testNode) serveSink(conn net.Conn) {
	defer conn.Close()
	buffer := make([]byte, 32<<10)
	for {
		if state, _ := n.current(); state == silent {
			// Nobody takes the data any more, but the end has to be noticed.
			if _, err := conn.Read(nil); err != nil {
				return
			}
			time.Sleep(time.Second)
			continue
		}
		if _, err := conn.Read(buffer); err != nil {
			return
		}
	}
}

func (n *testNode) serveTest(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		if _, err := http.ReadRequest(reader); err != nil {
			return
		}
		if state, _ := n.current(); state != up {
			continue
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 204 No Content\r\n\r\n"); err != nil {
			return
		}
	}
}

// lab runs a group over test nodes, with the real monitor and connection
// manager. It belongs in a synctest bubble: seconds pass in no time.
type lab struct {
	adapter.OutboundManager
	t       *testing.T
	ctx     context.Context
	nodes   []*testNode
	group   *Balancer
	monitor *monitoring.OutboundMonitoring

	access sync.Mutex
	users  []net.Conn
}

func (l *lab) Outbounds() []adapter.Outbound {
	outbounds := []adapter.Outbound{l.group}
	for _, node := range l.nodes {
		outbounds = append(outbounds, node)
	}
	return outbounds
}

func (l *lab) Outbound(tag string) (adapter.Outbound, bool) {
	for _, outbound := range l.Outbounds() {
		if outbound.Tag() == tag {
			return outbound, true
		}
	}
	return nil, false
}

type noEndpoints struct {
	adapter.EndpointManager
}

func (noEndpoints) Endpoints() []adapter.Endpoint { return nil }

type lastSession struct {
	adapter.CacheFile
	results []byte
}

func (s lastSession) LoadBinary(string) *adapter.SavedBinary {
	return &adapter.SavedBinary{Content: s.results}
}

func (s lastSession) SaveBinary(string, *adapter.SavedBinary) error { return nil }

func newLab(t *testing.T, strategy string, nodes ...*testNode) *lab {
	l := startLab(t, strategy, nil, nodes...)
	time.Sleep(5 * time.Second) // the first tests
	return l
}

// startLab is newLab without the wait. before is what the last session found.
func startLab(t *testing.T, strategy string, before map[string]*adapter.URLTestHistory, nodes ...*testNode) *lab {
	l := &lab{t: t, nodes: nodes}
	ctx, cancel := context.WithCancel(service.ContextWithDefaultRegistry(context.Background()))
	ctx = pause.WithDefaultManager(ctx)
	l.ctx = ctx
	logger := log.NewNOPFactory().Logger()
	connections := route.NewConnectionManager(ctx, logger)
	service.MustRegister[adapter.OutboundManager](ctx, l)
	service.MustRegister[adapter.EndpointManager](ctx, noEndpoints{})
	service.MustRegister[adapter.ConnectionManager](ctx, connections)
	if before != nil {
		results, err := json.Marshal(monitoring.History{OutboundData: before})
		require.NoError(t, err)
		service.MustRegister[adapter.CacheFile](ctx, lastSession{results: results})
	}

	var tags []string
	for _, node := range nodes {
		tags = append(tags, node.tag)
	}
	outbound, err := NewLoadBalance(ctx, nil, logger, "auto", option.BalancerOutboundOptions{
		Outbounds:                 tags,
		Strategy:                  strategy,
		DelayAcceptableRatio:      2,
		InterruptExistConnections: true,
	})
	require.NoError(t, err)
	l.group = outbound.(*Balancer)
	l.monitor, err = monitoring.NewOutboundMonitoring(ctx, logger, option.MonitoringOptions{
		URLs:        []string{"http://test/generate_204"},
		Interval:    badoption.Duration(10 * time.Minute),
		IdleTimeout: badoption.Duration(24 * time.Hour),
	})
	require.NoError(t, err)
	service.MustRegisterPtr(ctx, l.monitor)

	scope := adapter.NewScope(ctx, logger)
	for _, stage := range []func() error{
		func() error { return l.monitor.Start(adapter.StartStateInitialize, scope) },
		func() error { return l.group.Start(adapter.StartStateStart, scope) },
		func() error { return l.group.Start(adapter.StartStatePostStart, scope) },
		func() error { return l.monitor.Start(adapter.StartStatePostStart, scope) },
	} {
		require.NoError(t, stage())
	}
	t.Cleanup(func() {
		for _, user := range l.users {
			user.Close()
		}
		connections.CloseAll()
		require.NoError(t, scope.Close())
		cancel()
		time.Sleep(time.Minute) // everything that waits for something gives up
		require.Zero(t, l.group.links.len(), "connections that nobody counts out")
		for _, node := range nodes {
			_, open := node.count()
			require.Zero(t, open, "%s: connections that nobody closed", node.tag)
		}
	})
	return l
}

// connect opens a user's connection, as the router does.
func (l *lab) connect() net.Conn {
	return l.connectTo(adapter.InboundContext{Source: M.ParseSocksaddrHostPort("10.0.0.1", 1), Destination: echoServer})
}

func (l *lab) connectTo(metadata adapter.InboundContext) net.Conn {
	near, far := net.Pipe()
	l.access.Lock()
	l.users = append(l.users, near)
	l.access.Unlock()
	go l.group.NewConnection(l.ctx, far, metadata, func(error) {})
	return near
}

// ping sends a byte and waits for its echo.
func ping(conn net.Conn) error {
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	defer conn.SetDeadline(time.Time{})
	if _, err := conn.Write([]byte("x")); err != nil {
		return err
	}
	_, err := io.ReadFull(conn, make([]byte, 1))
	return err
}

// dials is how many user connections each node was asked to open.
func (l *lab) dials() map[string]int {
	dials := make(map[string]int)
	for _, node := range l.nodes {
		dials[node.tag], _ = node.count()
	}
	return dials
}
