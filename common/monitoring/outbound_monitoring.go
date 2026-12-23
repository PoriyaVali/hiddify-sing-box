package monitoring

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/transfercheck"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"

	"github.com/sagernet/sing-box/hiddify/ipinfo"
	"github.com/sagernet/sing/common/x/list"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/pause"
)

const TimeoutDelay uint16 = 65535

var _ adapter.ConnectionTracker = (*OutboundMonitoring)(nil)
var _ adapter.LifecycleService = (*OutboundMonitoring)(nil)
var _ adapter.InterfaceUpdateListener = (*OutboundMonitoring)(nil)

// notReadyDelay is how long a test waits for an outbound that is not ready.
var notReadyDelay = 3 * time.Second

const (
	defaultWorkerCount    = 10
	defaultDebounceWindow = 500 * time.Millisecond
	defaultURLTestTimeout = 5 * time.Second
	defaultIdleTimeout    = 10 * time.Minute
	defaultInterval       = 5 * time.Minute
	defaultURLTest        = "https://www.gstatic.com/generate_204"

	// suspicionPause is how long an outbound whose test has just cleared it is
	// not suspected again. Connections that still fail on it then fail for a
	// reason of their own, such as a destination that only others reach.
	suspicionPause = 10 * time.Second
	// successPause is how old a failed test must be before a connection that
	// the outbound opened asks for another one. Opening a connection does not
	// prove much: with some protocols it only reaches the server.
	successPause = 3 * time.Second
)

// defaultRetestDelays is when an outbound that stopped answering is tried
// again. Most outages are short - a lift, a dead spot, a server's restart - and
// the next regular test can be ten minutes away. The first of them also
// confirms the failure, before groups cut the connections of a dead node.
var defaultRetestDelays = []time.Duration{3 * time.Second, 10 * time.Second, 30 * time.Second, 90 * time.Second}

// func RegisterService(registry *boxService.Registry) {
// 	boxService.Register[option.MonitoringOptions](registry, C.TypeOutboundMonitor, func(ctx context.Context, logger log.ContextLogger, tag string, options option.MonitoringOptions) (adapter.Service, error) {
// 		return NewOutboundMonitoring(ctx, logger, tag, options)
// 	})
// }

func Get(ctx context.Context) *OutboundMonitoring {
	return service.PtrFromContext[OutboundMonitoring](ctx)
}

// OutboundMonitoring orchestrates URL testing and traffic sampling for outbounds.
type OutboundMonitoring struct {
	endpointManager  adapter.EndpointManager
	outboundManager  adapter.OutboundManager
	logger           log.ContextLogger
	cache            adapter.CacheFile
	ctx              context.Context
	cancel           context.CancelFunc
	tag              string
	pause            pause.Manager
	pauseCallback    *list.Element[pause.Callback]
	started          atomic.Bool
	urls             []string
	currentLinkIndex atomic.Uint32
	access           sync.Mutex
	idleTimeout      time.Duration
	lastActive       common.TypedValue[time.Time]
	workersRunning   atomic.Bool
	closing          atomic.Bool
	mainInterval     time.Duration
	debounceWindow   time.Duration
	urlTestTimeout   time.Duration
	workersCount     int
	retestDelays     []time.Duration
	history          adapter.URLTestHistoryStorage

	// Transfer check (Doctor Mobile): nil endpoints mean it is off.
	transferEndpoints []string
	transferSlots     chan struct{}
	transferRoots     *tls.Config // nil: the system roots
	// transferPassed is when any node last passed. Failures only count
	// against a node while the endpoint is known to answer through some
	// other node; otherwise an unreachable endpoint would fail every node
	// and push the group from one pick to the next.
	transferPassed common.TypedValue[time.Time]

	// IP information (country, organisation) for each node's row, looked up
	// after the node's result is out; see lookUpIPInfo. ipLookup is the
	// lookup itself, replaceable in tests.
	ipSlots  chan struct{}
	ipLookup func(ctx context.Context, detour N.Dialer) (*ipinfo.IpInfo, error)

	mainTicker *time.Ticker

	priorityQueue chan *testTask
	normalQueue   chan *testTask

	outbounds map[string]*outboundState
	groups    map[string]*groupState

	cacheDirty atomic.Bool

	cycleSeq     atomic.Uint64
	cycleRunning atomic.Bool
	// cycleAgain asks for another cycle after the running one.
	cycleAgain atomic.Bool

	workerWG    sync.WaitGroup
	schedulerWG sync.WaitGroup
	closerOnce  sync.Once
}

// InterfaceUpdated implements [adapter.InterfaceUpdateListener]: the device is
// on another network. What the last one measured says little about this one - a
// carrier blocks nodes that a fixed line does not - so every outbound is tested
// again, and until then its old result ranks like one from an earlier session.
func (m *OutboundMonitoring) InterfaceUpdated(ctx context.Context) {
	if !m.started.Load() || m.closing.Load() {
		return
	}
	for tag, state := range m.outbounds {
		if _, isGroup := m.groups[tag]; isGroup {
			continue
		}
		state.mu.Lock()
		state.stale = true
		state.invalid = true
		state.suspect = false
		state.failures = 0
		if state.history.Delay >= TimeoutDelay {
			// Dead there is not dead here: untested.
			state.history.Delay = 0
		}
		if state.transfer.Status == transfercheck.Failed {
			state.transfer.Status = transfercheck.Unknown
			state.transfer.CheckedAt = time.Time{}
		}
		state.mu.Unlock()
	}
	m.emitAllGroupEvents()
	if m.pause != nil && m.pause.IsPaused() {
		return // waking up starts the cycle
	}
	m.cycleAgain.Store(true)
	m.startCycleOnce()
}

// Refresh tests, now, the outbounds whose results are old or missing. The app
// calls it when the device leaves its sleep, during which no timer ran.
func (m *OutboundMonitoring) Refresh() {
	if m == nil || !m.started.Load() || m.closing.Load() || (m.pause != nil && m.pause.IsPaused()) {
		return
	}
	m.startCycleOnce()
}

// Name implements [adapter.LifecycleService].
func (m *OutboundMonitoring) Name() string {
	return "outbound-monitoring"
}

func (m *OutboundMonitoring) OutboundsHistory(groupTag string) map[string]*adapter.URLTestHistory {

	histories := make(map[string]*adapter.URLTestHistory)

	grp, ok := m.groups[groupTag]
	if !ok {
		return histories
	}
	//m.logger.Debug("collecting history for group ", groupTag, " with ", len(grp.outbounds), " outbounds")
	for outboundTag := range grp.outbounds {
		histories[outboundTag] = m.getUrlTest(outboundTag)
		// m.logger.Error("checking history for outbound ", outboundTag)

	}
	return histories
}

func (m *OutboundMonitoring) getUrlTest(outboundTag string) *adapter.URLTestHistory {
	state, ok := m.outbounds[outboundTag]
	if !ok {
		return nil
	}

	if grp, ok := m.groups[outboundTag]; ok {
		realtag := RealTag(state.outbound)
		//m.logger.Debug("outbound ", outboundTag, " is a group, checking group ", grp.tag, " with real tag ", realtag)
		if realtag != "" && realtag != outboundTag {
			return m.getUrlTest(realtag)
		}

		return m.getMinGroupOutboundHistory(grp.tag)

	}
	state.mu.Lock()
	his := state.history
	his.IsFromCache = state.from_cache || state.stale
	his.Suspect = state.suspect
	his.Failures = state.failures
	his.TransferFailed = m.transferEndpoints != nil && m.transferEndpointAnswers() && state.transfer.FailedNow(time.Now())
	state.mu.Unlock()
	return &his

}

func (m *OutboundMonitoring) getMinGroupOutboundHistory(groupTag string) *adapter.URLTestHistory {
	grp, ok := m.groups[groupTag]
	if !ok {
		return nil
	}
	var minHis *adapter.URLTestHistory
	var minHisFromCache *adapter.URLTestHistory
	for outboundTag := range grp.outbounds {
		his := m.getUrlTest(outboundTag)
		if his == nil || his.Delay == 0 {
			continue
		}
		if !his.IsFromCache {
			if minHis == nil || his.Delay < minHis.Delay {
				minHis = his
			} else if minHis.IpInfo == nil {
				minHis.IpInfo = his.IpInfo
			}
		} else {
			if minHisFromCache == nil || his.Delay < minHisFromCache.Delay {
				minHisFromCache = his
			} else if minHisFromCache.IpInfo == nil {
				minHisFromCache.IpInfo = his.IpInfo
			}
		}
	}

	final := minHis
	if minHis == nil || minHis.Delay >= TimeoutDelay {
		final = minHisFromCache
	} else if minHisFromCache != nil && minHis.IpInfo == nil {
		final.IpInfo = minHisFromCache.IpInfo
	}

	return final

}

func (m *OutboundMonitoring) RoutedConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) net.Conn {
	m.Touch()
	return conn
}
func (m *OutboundMonitoring) RoutedFlow(ctx context.Context, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) tun.FlowTracker {
	m.Touch()
	return nil
}
func (m *OutboundMonitoring) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) N.PacketConn {
	m.Touch()
	return conn
}

// NewOutboundMonitoring creates and starts a monitoring instance.
func NewOutboundMonitoring(ctx context.Context, logger log.ContextLogger, options option.MonitoringOptions) (*OutboundMonitoring, error) {
	if options.Interval <= 0 {
		options.Interval = badoption.Duration(defaultInterval)
	}
	if options.Workers <= 0 {
		options.Workers = defaultWorkerCount
	}
	if options.URLTestTimeout <= 0 {
		options.URLTestTimeout = badoption.Duration(defaultURLTestTimeout)
	}
	if options.IdleTimeout <= 0 {
		options.IdleTimeout = badoption.Duration(defaultIdleTimeout)
	}
	if options.DebounceWindow <= 0 {
		options.DebounceWindow = badoption.Duration(defaultDebounceWindow)
	}

	cloned := append([]string(nil), options.URLs...)
	if len(cloned) == 0 {
		cloned = []string{defaultURLTest}
	}

	var history adapter.URLTestHistoryStorage
	if historyFromCtx := service.PtrFromContext[urltest.HistoryStorage](ctx); historyFromCtx != nil {
		history = historyFromCtx
	} else {
		history = urltest.NewHistoryStorage()
	}

	ctx, cancel := context.WithCancel(ctx)
	m := &OutboundMonitoring{
		ctx:             ctx,
		cancel:          cancel,
		urls:            cloned,
		pause:           service.FromContext[pause.Manager](ctx),
		logger:          logger,
		outboundManager: service.FromContext[adapter.OutboundManager](ctx),
		endpointManager: service.FromContext[adapter.EndpointManager](ctx),

		history: history,

		mainInterval:   options.Interval.Build(),
		idleTimeout:    options.IdleTimeout.Build(),
		workersCount:   options.Workers,
		urlTestTimeout: options.URLTestTimeout.Build(),
		debounceWindow: options.DebounceWindow.Build(),
		retestDelays:   defaultRetestDelays,

		priorityQueue: make(chan *testTask, 1000),
		normalQueue:   make(chan *testTask, 10000),
		outbounds:     make(map[string]*outboundState),
		groups:        make(map[string]*groupState),
		ipSlots:       make(chan struct{}, 4),
	}
	if check := options.TransferCheck; check != nil && check.Enabled {
		if err := transfercheck.ValidateEndpoints(check.Endpoints); err != nil {
			logger.Warn("transfer check disabled: ", err)
		} else {
			m.transferEndpoints = append([]string(nil), check.Endpoints...)
			m.transferSlots = make(chan struct{}, 4)
		}
	}

	return m, nil
}

func (m *OutboundMonitoring) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	m.logger.Info("starting outbound monitoring ", stage)
	switch stage {
	case adapter.StartStateInitialize:
		scope.Add(m.Close)
		m.cache = service.FromContext[adapter.CacheFile](m.ctx)

		for _, outbound := range m.outboundManager.Outbounds() {
			// if _, ok := outbound.(adapter.OutboundGroup); !ok {
			m.outbounds[outbound.Tag()] = &outboundState{groupTags: []string{}, invalid: true, outbound: outbound, dependencies: outbound.Dependencies()}
			// }
			//m.logger.Info("registered outbound for monitoring: ", outbound.Tag())
		}
		for _, outbound := range m.endpointManager.Endpoints() {
			// if _, ok := outbound.(adapter.OutboundGroup); !ok {
			m.outbounds[outbound.Tag()] = &outboundState{groupTags: []string{}, invalid: true, outbound: outbound, dependencies: outbound.Dependencies()}
			// }
			//m.logger.Info("registered outbound for monitoring: ", outbound.Tag())
		}
		for tag, outbound := range m.outbounds {
			for _, dep := range outbound.dependencies {
				m.outbounds[dep].dependenciesInverse = append(m.outbounds[dep].dependenciesInverse, tag)
			}
		}

		m.logger.Info("registered ", len(m.outbounds), " outbounds for monitoring")
		grp := m.makeGroup("")
		for tag := range m.outbounds {
			grp.outbounds[tag] = struct{}{}
			m.outbounds[tag].groupTags = append(m.outbounds[tag].groupTags, "")
		}
		for _, outbound := range m.outboundManager.Outbounds() {
			if og, ok := outbound.(adapter.OutboundGroup); ok {
				groupTag := og.Tag()
				grp := m.makeGroup(groupTag)
				for _, tag := range og.All() {
					if _, exists := m.outbounds[tag]; !exists {
						return errors.New("outbound monitoring: outbound not found: " + tag + " in group " + groupTag)
					}
					grp.outbounds[tag] = struct{}{}
					m.outbounds[tag].groupTags = append(m.outbounds[tag].groupTags, groupTag)
				}

				//m.logger.Info("registered outbound group for monitoring: ", groupTag, " with ", len(og.All()), " outbounds")

			}
		}
		m.logger.Info("registered ", len(m.groups), " outbound groups for monitoring")
		m.loadHistory()
	case adapter.StartStatePostStart:
		for i := 0; i < m.workersCount; i++ {
			m.workerWG.Add(1)
			go m.workerLoop()
		}
		for groupTag := range m.groups {
			m.schedulerWG.Add(1)
			go m.groupNotifierLoop(m.groups[groupTag])
		}

		m.started.Store(true)
		m.Touch()
	}

	return nil
}

// startTimerWorkers is called with m.access held (Touch).
func (m *OutboundMonitoring) startTimerWorkers() {
	if m.closing.Load() {
		return
	}
	if !m.workersRunning.CompareAndSwap(false, true) {
		return
	}
	ticker := time.NewTicker(m.mainInterval)
	m.mainTicker = ticker

	// After a wake-up the ticker counts a full interval again, so results that
	// are old by then are renewed right away.
	m.pauseCallback = pause.RegisterTicker(m.pause, ticker, m.mainInterval, m.Refresh)
	m.schedulerWG.Add(1)
	// The loop gets its ticker here. It used to read m.mainTicker itself, and
	// a box closed right after it started (a quick disconnect, a network
	// analysis trial) had set it to nil by then: the loop's select took .C of
	// a nil ticker and the core crashed.
	go m.scheduleLoop(ticker)
}

func (m *OutboundMonitoring) stopTimerWorkers() {
	m.access.Lock()
	if !m.workersRunning.CompareAndSwap(true, false) {
		m.access.Unlock()
		return
	}
	m.mainTicker.Stop()
	m.mainTicker = nil
	callback := m.pauseCallback
	m.pauseCallback = nil
	m.access.Unlock()

	if m.cacheDirty.Load() {
		m.saveHistory()
	}
	m.pause.UnregisterCallback(callback)
}

// SignalChange tells a group's observers, or those of every group an outbound
// is in, to look again. It never waits for them.
func (m *OutboundMonitoring) SignalChange(outboundTag string) error {
	if _, ok := m.groups[outboundTag]; ok {
		m.emitGroupEvent([]string{outboundTag})
		return nil
	}
	state := m.getState(outboundTag)
	if state == nil {
		return errors.New("outbound not registered")
	}
	m.emitGroupEvent(state.groupTags)
	return nil
}
func (m *OutboundMonitoring) TestNow(outboundTag string) error {
	m.testParents(outboundTag, true)
	return m.testNow(outboundTag, true)
}
func (m *OutboundMonitoring) testNow(outboundTag string, priority bool) error {
	m.logger.Info("testing outbound ", outboundTag, " with priority: ", priority)
	if grp, ok := m.groups[outboundTag]; ok {
		for tag := range grp.outbounds {
			m.testNow(tag, false)
		}
	} else {
		state := m.getState(outboundTag)
		if state == nil {
			return errors.New("outbound not registered")
		}

		task := &testTask{
			outboundTag: outboundTag,
			cycleID:     m.cycleSeq.Load(),
			priority:    priority,
		}

		if !m.enqueueTask(task) {
			// return errors.New("test already queued")
		}
	}
	return nil
}

func (m *OutboundMonitoring) testParents(outboundTag string, first bool) {
	state := m.getState(outboundTag)
	if state == nil {
		return
	}
	if _, ok := m.groups[outboundTag]; !ok && !first {
		m.logger.Info("testing outbound ", outboundTag)
		m.testNow(outboundTag, true)
	}
	for _, dep := range state.dependenciesInverse {
		m.logger.Info("testing parent outbound ", dep, " of ", outboundTag)
		m.testParents(dep, false)
	}
}

// InvalidateTest marks the cached test result as invalid so it will be retested.
func (m *OutboundMonitoring) InvalidateTest(outboundTag string) error {
	state := m.getState(outboundTag)
	if state == nil {
		return errors.New("outbound not registered")
	}
	state.mu.Lock()
	state.invalid = true
	state.mu.Unlock()

	m.enqueueTask(&testTask{
		outboundTag: outboundTag,
		cycleID:     m.cycleSeq.Load(),
		priority:    true,
	})

	return nil
}

// ReportFailure tells the monitor that a connection failed on an outbound
// while another outbound opened it. The outbound's test starts now, and until
// its result groups rank it behind every outbound that works. It reports
// whether that changed the outbound's rank.
func (m *OutboundMonitoring) ReportFailure(outboundTag string) bool {
	return m.reportFailure(outboundTag, true)
}

// RequestTest tells the monitor that a connection failed on an outbound and
// that no other one could tell whose fault it was. The outbound is tested soon;
// its rank waits for the result.
func (m *OutboundMonitoring) RequestTest(outboundTag string) {
	m.reportFailure(outboundTag, false)
}

func (m *OutboundMonitoring) reportFailure(outboundTag string, suspect bool) bool {
	if m == nil {
		return false
	}
	state := m.getState(outboundTag)
	if state == nil {
		return false
	}
	if _, isGroup := m.groups[outboundTag]; isGroup {
		if realTag := RealTag(state.outbound); realTag != "" && realTag != outboundTag {
			return m.reportFailure(realTag, suspect)
		}
		return false
	}
	state.mu.Lock()
	answered := state.history.Delay != 0 && state.history.Delay < TimeoutDelay
	if state.suspect || !answered || time.Since(state.clearedAt) < suspicionPause {
		// Known already, or never tested: a test is on its way.
		state.mu.Unlock()
		return false
	}
	state.suspect = suspect
	if !suspect {
		// Asked again by every failing connection: count it as cleared once
		// the test passes, see applyResult.
		state.requested = true
	}
	state.mu.Unlock()
	m.enqueueTask(&testTask{
		outboundTag: outboundTag,
		cycleID:     m.cycleSeq.Load(),
		priority:    true,
	})
	if suspect {
		m.logger.Info("outbound ", outboundTag, " failed a connection that another outbound opened, testing it")
		m.emitGroupEvent(state.groupTags)
	}
	return suspect
}

// ReportSuccess tells the monitor that a connection was opened through an
// outbound. If its last test failed, that was a while ago and it is tested
// again now: this is how groups find their way back after an outage.
func (m *OutboundMonitoring) ReportSuccess(outboundTag string) {
	if m == nil {
		return
	}
	state := m.getState(outboundTag)
	if state == nil {
		return
	}
	state.mu.Lock()
	dead := state.failures > 0 && time.Since(state.history.Time) > successPause
	state.mu.Unlock()
	if !dead {
		return
	}
	if _, isGroup := m.groups[outboundTag]; isGroup {
		return
	}
	m.enqueueTask(&testTask{
		outboundTag: outboundTag,
		cycleID:     m.cycleSeq.Load(),
		priority:    true,
	})
}

func (m *OutboundMonitoring) SubscribeGroup(groupTag string) (observer <-chan GroupEvent, err error) {

	if g, ok := m.groups[groupTag]; ok {
		return g.observer.Subscribe(1), nil
	}
	return nil, E.New("group not found ", groupTag)
}
func (m *OutboundMonitoring) UnsubscribeGroup(groupTag string, observer <-chan GroupEvent) (err error) {
	if g, ok := m.groups[groupTag]; ok {
		g.observer.Unsubscribe(observer)
		return nil
	}
	return E.New("group not found ", groupTag)
}

func (m *OutboundMonitoring) Close() error {
	m.closerOnce.Do(func() {
		// No new scheduler after this, even if something touches the monitor
		// while it closes.
		m.closing.Store(true)
		m.stopTimerWorkers()
		for _, state := range m.outbounds {
			state.mu.Lock()
			if state.retestTimer != nil {
				state.retestTimer.Stop()
			}
			state.mu.Unlock()
		}

		// close(m.priorityQueue)
		// close(m.normalQueue)
		for _, g := range m.groups {
			if g.observer != nil {
				g.observer.Close()
			}
		}
		m.cancel()
		m.workerWG.Wait()
		m.schedulerWG.Wait()

	})
	return nil
}

func (m *OutboundMonitoring) scheduleLoop(ticker *time.Ticker) {
	m.logger.Info("outbound monitoring schedule loop started")
	m.startCycleOnce()
	for {
		select {
		case <-m.ctx.Done():
			m.schedulerWG.Done()
			return
		case <-ticker.C:
			if time.Since(m.lastActive.Load()) > m.idleTimeout {
				m.schedulerWG.Done()
				m.stopTimerWorkers()
				return
			}
			m.startCycleOnce()
		}
	}
}

func (m *OutboundMonitoring) workerLoop() {

	defer m.workerWG.Done()
	for {

		select {
		case <-m.ctx.Done():
			return
		case task := <-m.priorityQueue:
			m.executeTask(task) //for prioritising tasks, we execute them immediately
		default:
			select {
			case <-m.ctx.Done():
				return
			case task := <-m.priorityQueue:
				m.executeTask(task)
			case task := <-m.normalQueue:
				m.executeTask(task)
			}
		}
	}
}

func (m *OutboundMonitoring) executeTask(task *testTask) {
	select {
	case <-m.ctx.Done():
		return
	default:
	}

	state := m.outbounds[task.outboundTag]
	if state == nil {
		return
	}

	state.mu.Lock()
	state.testing = true
	state.mu.Unlock()
	defer func() {
		state.mu.Lock()
		state.testing = false
		state.mu.Unlock()
	}()

	if task.cycleID < 10 && !state.outbound.IsReady() {
		m.logger.Info("outbound ", task.outboundTag, " is not ready, skipping test")
		go func() {
			select {
			case <-m.ctx.Done():
				return
			case <-time.After(notReadyDelay):
			}
			m.requeue(state, task)
		}()
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		delay, err := m.tester(m.ctx, task.outboundTag)

		outcome := testOutcome{
			outboundTag: task.outboundTag,
			history:     delay,
			err:         err,
			cycleID:     task.cycleID,
			priority:    task.priority,
		}

		m.applyResult(outcome)
		if task.resultCh != nil {
			select {
			case task.resultCh <- outcome:
			case <-m.ctx.Done():
			default:
			}

		}
	}()
	select {
	case <-m.ctx.Done():
		return
	case <-done:
	}

}

// requeue puts a task back that could not run yet. The task's own mark on the
// outbound goes first: with it, a priority task was refused as a duplicate of
// itself, and since no test ever removed the mark, that outbound was never
// tested again.
func (m *OutboundMonitoring) requeue(state *outboundState, task *testTask) {
	state.mu.Lock()
	if task.priority {
		state.priorityQueued = false
	} else {
		state.queued = false
		state.enqueuedCycle = 0
	}
	state.mu.Unlock()
	task.cycleID++
	if m.enqueueTask(task) || task.resultCh == nil {
		return
	}
	// Someone else queued a test in between. The cycle still waits for this one.
	select {
	case task.resultCh <- testOutcome{outboundTag: task.outboundTag, err: errors.New("test not queued"), cycleID: task.cycleID}:
	default:
	}
}

func (m *OutboundMonitoring) tester(parent context.Context, tag string) (adapter.URLTestHistory, error) {
	out, ok := m.outbounds[tag]
	if !ok {
		return adapter.URLTestHistory{Delay: 0}, errors.New("outbound not registered")
	}

	idx := m.currentLinkIndex.Load()

	ctx, cancel := context.WithTimeout(parent, m.urlTestTimeout)
	defer cancel()

	delay, err := urltest.URLTest(ctx, m.urls[idx], out.outbound)

	his := adapter.URLTestHistory{
		Time:  time.Now(),
		Delay: delay,
	}
	if err != nil || delay >= TimeoutDelay {
		his.Delay = TimeoutDelay
		m.logger.Warn("outbound ", tag, " URL test failed: ", err)
		return his, err
	}
	if his.Delay == 0 {
		his.Delay = 1 // under a millisecond: 0 means untested
	}
	select {
	case <-parent.Done():
		return his, parent.Err()
	default:
	}
	m.lookUpIPInfo(tag, out)
	m.logger.Info("outbound ", tag, " answered its URL test (", his.Delay, "ms)")
	return his, nil
}

// lookUpIPInfo fetches a node's IP information - the country and organisation
// its row shows - once its test result is out, instead of before.
//
// It used to run inside the test, between the URL test passing and the result
// being applied: a node's first latency waited for a lookup through it, of up
// to the URL-test timeout again (5 s), and kept a test worker the whole time.
// One lookup per node and four at a time: each is a handshake through a node,
// and a burst of handshakes is what one carrier punishes. A node is looked up
// while it has no information yet, or only what the cache had.
func (m *OutboundMonitoring) lookUpIPInfo(tag string, state *outboundState) {
	state.mu.Lock()
	if state.ipLookupRunning || (state.history.IpInfo != nil && !state.from_cache) {
		state.mu.Unlock()
		return
	}
	state.ipLookupRunning = true
	state.mu.Unlock()
	go func() {
		defer func() {
			state.mu.Lock()
			state.ipLookupRunning = false
			state.mu.Unlock()
		}()
		select {
		case m.ipSlots <- struct{}{}:
			defer func() { <-m.ipSlots }()
		case <-m.ctx.Done():
			return
		}
		lookup := m.ipLookup
		if lookup == nil {
			lookup = func(ctx context.Context, detour N.Dialer) (*ipinfo.IpInfo, error) {
				info, _, err := ipinfo.GetIpInfo(m.logger, ctx, detour)
				return info, err
			}
		}
		ctx, cancel := context.WithTimeout(m.ctx, m.urlTestTimeout)
		info, err := lookup(ctx, state.outbound)
		cancel()
		if err != nil || info == nil || m.ctx.Err() != nil {
			return
		}
		state.mu.Lock()
		state.history.IpInfo = mergeIpInfo(state.history.IpInfo, info)
		if m.history != nil {
			stored := state.history
			m.history.StoreURLTestHistory(tag, &stored)
		}
		groups := state.groupTags
		state.mu.Unlock()
		m.cacheDirty.Store(true)
		m.logger.Info("outbound ", tag, " IP ", fmt.Sprint(info))
		m.emitGroupEvent(groups)
	}()
}

func (m *OutboundMonitoring) startCycleOnce() bool {
	if !m.cycleRunning.CompareAndSwap(false, true) {
		return false
	}
	go func() {
		m.cycleAgain.Store(false)
		m.logger.Info("starting regular outbound monitoring cycle")
		m.runCycle()
		m.cycleRunning.Store(false)
		if m.cycleAgain.Load() && m.ctx.Err() == nil {
			// The network changed while this cycle ran, and took its open tests
			// with it.
			m.startCycleOnce()
		}
	}()
	return true
}

func (m *OutboundMonitoring) runCycle() {
	cycleID := m.cycleSeq.Add(1)
	tags := m.collectCycleTargets()

	if len(tags) == 0 {
		return
	}
	defer func() {
		if m.cacheDirty.Swap(false) {
			m.saveHistory()
		}
	}()

	for idx, _ := range m.urls {
		outcomes := m.runStage(cycleID, tags)
		success := 0
		for _, result := range outcomes {
			if result.err == nil {
				success++
			}
		}
		if success > 0 || idx == len(m.urls)-1 {
			return
		}
		m.currentLinkIndex.Store((m.currentLinkIndex.Load() + 1) % uint32(len(m.urls)))
	}
}

func (m *OutboundMonitoring) runStage(cycleID uint64, tags []string) []testOutcome {
	resultCh := make(chan testOutcome, len(tags))

	expected := 0
	for _, tag := range tags {
		state := m.getState(tag)
		if state == nil {
			continue
		}

		task := &testTask{
			outboundTag: tag,
			cycleID:     cycleID,
			priority:    false,
			resultCh:    resultCh,
		}
		if m.enqueueTask(task) {
			expected++
		}

	}

	results := make([]testOutcome, 0, expected)

	for expected > 0 {
		select {
		case <-m.ctx.Done():
			return results
		case r := <-resultCh:
			results = append(results, r)
			expected--
		}
	}

	return results
}

func (m *OutboundMonitoring) enqueueTask(task *testTask) bool {

	select {
	case <-m.ctx.Done():
		return false
	default:
	}
	state, ok := m.outbounds[task.outboundTag]
	if !ok {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()

	if task.priority {
		if state.priorityQueued {
			return false
		}
		state.priorityQueued = true
	} else {
		if state.enqueuedCycle == task.cycleID {
			return false
		}
		state.enqueuedCycle = task.cycleID
		state.queued = true
	}
	if task.priority {
		select {
		case m.priorityQueue <- task:
			return true
		default:
			state.priorityQueued = false
			return false
		}

	} else {
		select {
		case m.normalQueue <- task:
			return true
		default:
			state.queued = false
			state.enqueuedCycle = 0
			return false
		}
	}

}

func (m *OutboundMonitoring) applyResult(outcome testOutcome) *adapter.URLTestHistory {
	select {
	case <-m.ctx.Done():
		return nil
	default:
	}
	state, ok := m.outbounds[outcome.outboundTag]
	if !ok {
		return nil
	}
	state.mu.Lock()
	defer state.mu.Unlock()

	state.queued = false
	state.priorityQueued = false
	state.enqueuedCycle = 0
	state.invalid = outcome.err != nil
	if outcome.err == nil {
		state.failures = 0
		state.retests = m.retestDelays
		if state.suspect || state.requested {
			state.clearedAt = time.Now()
		}
	} else {
		state.failures++
		if len(state.retests) > 0 {
			m.retestLater(state, outcome.outboundTag, state.retests[0])
			state.retests = state.retests[1:]
		}
	}
	state.suspect = false
	state.requested = false
	state.stale = false
	state.lastURL = outcome.url
	if (outcome.history.Delay != state.history.Delay) || state.history.IpInfo == nil || (outcome.history.IpInfo != nil) {
		m.cacheDirty.Store(true)
	}
	state.history.Delay = outcome.history.Delay
	state.history.Time = outcome.history.Time
	state.from_cache = false
	if outcome.history.IpInfo != nil {
		state.history.IpInfo = outcome.history.IpInfo
	}
	stored := state.history
	m.history.StoreURLTestHistory(outcome.outboundTag, &stored)

	m.emitGroupEvent(state.groupTags)
	return &stored
}

// retestLater tests an outbound again after delay, unless it answers before.
// The caller holds state.mu.
func (m *OutboundMonitoring) retestLater(state *outboundState, tag string, delay time.Duration) {
	if state.retestTimer != nil {
		state.retestTimer.Stop()
	}
	state.retestTimer = time.AfterFunc(delay, func() {
		if m.closing.Load() || m.ctx.Err() != nil || (m.pause != nil && m.pause.IsPaused()) {
			return
		}
		state.mu.Lock()
		failing := state.failures > 0
		state.mu.Unlock()
		if !failing {
			return
		}
		m.enqueueTask(&testTask{
			outboundTag: tag,
			cycleID:     m.cycleSeq.Load(),
		})
	})
}

func mergeIpInfo(old, new *ipinfo.IpInfo) *ipinfo.IpInfo {
	if old == nil {
		return new
	}
	if new == nil {
		return old
	}
	new2 := *new // copy
	if new2.CountryCode == "" {
		new2.CountryCode = old.CountryCode
	}
	if new2.Org == "" {
		new2.Org = old.Org
	}
	return &new2
}

func (m *OutboundMonitoring) collectCycleTargets() []string {

	tags := make([]string, 0, len(m.outbounds))

	delays := make(map[string]uint16, len(tags))
	now := time.Now().Round(0)

	for tag, state := range m.outbounds {
		if _, ok := m.groups[tag]; ok {
			continue
		}
		state.mu.Lock()
		if state.testing || state.queued || state.priorityQueued {
			state.mu.Unlock()
			continue
		}
		// Half an interval, not a whole one: a result comes in a little after
		// the tick that asked for it, so at the next tick it is a little
		// younger than the interval, and every outbound was only tested every
		// second time. Wall clock time, as the monotonic clock stops while the
		// device sleeps.
		age := now.Sub(state.history.Time.Round(0))
		if state.invalid || age < 0 || age >= m.mainInterval/2 {
			tags = append(tags, tag)
			delays[tag] = state.history.Delay
		}
		state.mu.Unlock()
	}

	sort.SliceStable(tags, func(i, j int) bool {
		return delays[tags[i]] < delays[tags[j]]
	})
	return tags
}

func (m *OutboundMonitoring) makeGroup(tag string) *groupState {
	grp, ok := m.groups[tag]
	if ok {
		return grp
	}

	grp = &groupState{
		tag:       tag,
		outbounds: make(map[string]struct{}),
		observer:  NewBroadcaster[GroupEvent](m.ctx),
		notifyCh:  make(chan struct{}, 1),
	}
	m.groups[tag] = grp
	return grp
}

func (m *OutboundMonitoring) Touch() {
	if !m.started.Load() {
		return
	}
	m.access.Lock()
	defer m.access.Unlock()
	m.lastActive.Store(time.Now())
	if m.mainTicker != nil {
		return
	}
	m.startTimerWorkers()

}

func (m *OutboundMonitoring) emitGroupEvent(groupTags []string) {
	for _, groupTag := range groupTags {
		grp, ok := m.groups[groupTag]
		if !ok || grp.observer == nil {
			continue
		}

		select {
		case grp.notifyCh <- struct{}{}:
		default:
		}
	}
}

func (m *OutboundMonitoring) emitGroupEventThrottled(groupTag string, since time.Time) {

	grp, ok := m.groups[groupTag]
	if !ok || grp.observer == nil {
		return
	}
	tags := make([]string, 0, len(grp.outbounds))
	for tag := range grp.outbounds {
		state := m.outbounds[tag]
		if state == nil {
			continue
		}
		state.mu.Lock()
		if !state.history.Time.Before(since) {
			tags = append(tags, tag)
		}
		state.mu.Unlock()
	}
	grp.observer.Publish(GroupEvent{
		GroupTag: groupTag,
		From:     since,
		To:       time.Now(),
		tags:     tags,
	})
}

// func (m *OutboundMonitoring) OutboundsHistories() map[string]adapter.URLTestHistory {

//		histories := make(map[string]adapter.URLTestHistory)
//		outbounds := m.outbounds
//		for outboundTag, state := range outbounds {
//			state.mu.Lock()
//			histories[outboundTag] = state.history
//			state.mu.Unlock()
//		}
//		return histories
//	}
func RealTag(detour adapter.Outbound) string {
	if group, isGroup := detour.(adapter.OutboundGroup); isGroup {
		if selected := group.Selected(N.NetworkTCP); selected != nil {
			return selected.Tag()
		}
	}
	return detour.Tag()
}

func (m *OutboundMonitoring) groupNotifierLoop(grp *groupState) {

	defer m.schedulerWG.Done()

	var (
		timer   *time.Timer
		timerCh <-chan time.Time
		since   time.Time
	)

	for {
		select {
		case <-m.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-grp.notifyCh:
			// if !m.cacheDirty.Load() {
			// 	continue
			// }
			if timer == nil {
				timer = time.NewTimer(m.debounceWindow)
				timerCh = timer.C
			}
		case <-timerCh:
			m.emitGroupEventThrottled(grp.tag, since)
			since = time.Now()
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer = nil
			timerCh = nil
		}
	}
}

func (m *OutboundMonitoring) getState(tag string) *outboundState {
	return m.outbounds[tag]
}

type testTask struct {
	outboundTag string
	cycleID     uint64
	priority    bool
	resultCh    chan<- testOutcome
}

type testOutcome struct {
	outboundTag string
	url         string
	history     adapter.URLTestHistory
	err         error
	cycleID     uint64
	priority    bool
}

type outboundState struct {
	mu sync.Mutex

	outbound            adapter.Outbound
	groupTags           []string
	dependenciesInverse []string
	dependencies        []string
	lastURL             string

	invalid        bool
	queued         bool
	priorityQueued bool
	testing        bool
	enqueuedCycle  uint64
	from_cache     bool

	// stale: the result comes from the network the device was on before.
	stale bool
	// suspect: a connection failed on the outbound and its test is running;
	// requested: the same, but the fault may lie elsewhere.
	suspect   bool
	requested bool
	clearedAt time.Time // when a test last cleared the outbound
	// failures is how many tests in a row failed; retests is what is left of
	// the quick tests that follow a failure.
	failures    int
	retests     []time.Duration
	retestTimer *time.Timer

	ipLookupRunning bool

	history adapter.URLTestHistory

	transfer transfercheck.State
}

type GroupEvent struct {
	GroupTag string
	From     time.Time
	To       time.Time
	tags     []string
}

type groupState struct {
	tag       string
	outbounds map[string]struct{}

	observer  *Broadcaster[GroupEvent]
	notifyCh  chan struct{}
	bestDelay uint16
}

type History struct {
	OutboundData map[string]*adapter.URLTestHistory `json:"outbound_data"`
}

func (m *OutboundMonitoring) saveHistory() error {
	if m.cache == nil {
		return nil
	}
	history := &History{
		OutboundData: make(map[string]*adapter.URLTestHistory),
	}
	for tag, state := range m.outbounds {
		state.mu.Lock()
		h := state.history
		state.mu.Unlock()
		history.OutboundData[tag] = &h
	}
	content, err := json.Marshal(history)
	if err != nil {
		m.logger.Error("failed to marshal outbound monitoring history: ", err)
		return err
	}
	m.cache.SaveBinary("outbound_monitoring_history", &adapter.SavedBinary{
		LastUpdated: time.Now(),
		Content:     content,
	})
	return nil
}
func (m *OutboundMonitoring) loadHistory() *History {
	history := &History{}
	if m.cache == nil {
		return history
	}
	saved := m.cache.LoadBinary("outbound_monitoring_history")
	if saved == nil {
		return history
	}
	err := json.Unmarshal(saved.Content, history)
	if err != nil {
		m.logger.Error("failed to unmarshal outbound monitoring history: ", err)
		return history
	}
	for tag, his := range history.OutboundData {
		if state, ok := m.outbounds[tag]; ok && his != nil {
			if _, ok := m.groups[tag]; ok {
				continue
			}
			if his.Delay >= TimeoutDelay {
				his.Delay = 0
			}
			state.mu.Lock()
			state.history = *his
			state.from_cache = true
			if his.Delay != 0 {
				state.retests = m.retestDelays
			}
			state.mu.Unlock()
		}
	}
	return history
}

func (m *OutboundMonitoring) transferEndpointAnswers() bool {
	passed := m.transferPassed.Load()
	return !passed.IsZero() && time.Since(passed) < transfercheck.FailedFor
}

// VerifyTransfer checks, in the background, that an outbound a group is
// picking - or about to pick - carries a real upload and download. Only a
// group's leading candidates are checked, about 200 KB each and again only
// after 15 minutes, not every node every cycle. Once any node has passed, a
// node that failed is ranked behind every node that did not, so the group
// settles on the fastest node that carries data both ways, switching once.
// While no node has passed (the endpoint may simply be unreachable), failures
// change nothing: the user keeps the fastest node by delay.
func (m *OutboundMonitoring) VerifyTransfer(tag string) {
	if m == nil || m.transferEndpoints == nil {
		return
	}
	state, ok := m.outbounds[tag]
	if !ok {
		return
	}
	if _, isGroup := m.groups[tag]; isGroup {
		// A group's own pick is checked when that group reports it.
		return
	}
	state.mu.Lock()
	if state.invalid || state.history.Delay == 0 || state.history.Delay >= TimeoutDelay || !state.transfer.Due(time.Now()) {
		state.mu.Unlock()
		return
	}
	state.transfer.Running = true
	state.mu.Unlock()

	go func() {
		var err error
		select {
		case m.transferSlots <- struct{}{}:
			ctx, cancel := context.WithTimeout(m.ctx, 2*transfercheck.ProbeTimeout+time.Second)
			err = transfercheck.Check(ctx, state.outbound, m.transferEndpoints, m.transferRoots)
			cancel()
			<-m.transferSlots
		case <-m.ctx.Done():
			err = m.ctx.Err()
		}
		if m.ctx.Err() != nil {
			state.mu.Lock()
			state.transfer.Running = false
			state.mu.Unlock()
			return
		}
		answeredBefore := m.transferEndpointAnswers()
		if err == nil {
			m.transferPassed.Store(time.Now())
		}
		state.mu.Lock()
		before := state.transfer.Status
		state.transfer.Running = false
		state.transfer.CheckedAt = time.Now()
		if err == nil {
			state.transfer.Status = transfercheck.Healthy
		} else {
			state.transfer.Status = transfercheck.Failed
		}
		after := state.transfer.Status
		state.mu.Unlock()
		if err != nil {
			m.logger.Warn("outbound ", tag, " answers the URL test but failed the transfer check: ", err)
		} else if before != after {
			m.logger.Info("outbound ", tag, " carried the transfer check's upload and download")
		}
		switch {
		case !answeredBefore && m.transferEndpointAnswers():
			// The first pass makes earlier failures count, in every group.
			m.emitAllGroupEvents()
		case before != after:
			state.mu.Lock()
			groups := state.groupTags
			state.mu.Unlock()
			m.emitGroupEvent(groups)
		}
	}()
}

func (m *OutboundMonitoring) emitAllGroupEvents() {
	tags := make([]string, 0, len(m.groups))
	for tag := range m.groups {
		tags = append(tags, tag)
	}
	m.emitGroupEvent(tags)
}
