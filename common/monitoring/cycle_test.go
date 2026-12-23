package monitoring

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
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/transfercheck"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/hiddify/ipinfo"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

// node answers URL tests after a while, or not at all, and remembers when it
// was asked. It lives in virtual time.
type node struct {
	fakeOutbound
	access   sync.Mutex
	dead     bool
	notReady bool
	delay    time.Duration
	tests    []time.Time
	lookups  int
}

func newNode(tag string) *node {
	return &node{fakeOutbound: fakeOutbound{tag: tag}, delay: 100 * time.Millisecond}
}

func (n *node) IsReady() bool {
	n.access.Lock()
	defer n.access.Unlock()
	return !n.notReady
}

func (n *node) set(change func(n *node)) {
	n.access.Lock()
	defer n.access.Unlock()
	change(n)
}

// since is when the node was tested after start, in whole seconds.
func (n *node) since(start time.Time) []int {
	n.access.Lock()
	defer n.access.Unlock()
	seconds := []int{}
	for _, at := range n.tests {
		if !at.Before(start) {
			seconds = append(seconds, int(at.Sub(start)/time.Second))
		}
	}
	return seconds
}

func (n *node) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	n.access.Lock()
	n.tests = append(n.tests, time.Now())
	dead, delay := n.dead, n.delay
	n.access.Unlock()
	if dead {
		return nil, errors.New("connection refused")
	}
	select {
	case <-time.After(delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	near, far := net.Pipe()
	go func() {
		defer far.Close()
		reader := bufio.NewReader(far)
		for {
			if _, err := http.ReadRequest(reader); err != nil {
				return
			}
			if _, err := io.WriteString(far, "HTTP/1.1 204 No Content\r\n\r\n"); err != nil {
				return
			}
		}
	}()
	return near, nil
}

type group struct {
	fakeOutbound
	tags []string
}

func (g *group) Selected(string) adapter.Outbound         { return nil }
func (g *group) All() []string                            { return g.tags }
func (g *group) AttachConnection(closer io.Closer) func() { return func() {} }

type outboundList struct {
	adapter.OutboundManager
	adapter.EndpointManager
	list []adapter.Outbound
}

func (l *outboundList) Outbounds() []adapter.Outbound { return l.list }
func (l *outboundList) Endpoints() []adapter.Endpoint { return nil }
func (l *outboundList) Start(adapter.StartStage, *adapter.Scope) error {
	return nil
}
func (l *outboundList) Create(context.Context, adapter.Router, log.ContextLogger, string, string, any) error {
	return nil
}

type cacheFile struct {
	adapter.CacheFile
	access sync.Mutex
	saved  *adapter.SavedBinary
}

func (c *cacheFile) LoadBinary(string) *adapter.SavedBinary {
	c.access.Lock()
	defer c.access.Unlock()
	return c.saved
}

func (c *cacheFile) SaveBinary(_ string, saved *adapter.SavedBinary) error {
	c.access.Lock()
	defer c.access.Unlock()
	c.saved = saved
	return nil
}

// run starts the monitor as a box does, over nodes in one group "auto", with
// an interval of ten minutes. It belongs in a synctest bubble.
func run(t *testing.T, cache *cacheFile, nodes ...*node) (*OutboundMonitoring, context.Context) {
	ctx, cancel := context.WithCancel(service.ContextWithDefaultRegistry(context.Background()))
	ctx = pause.WithDefaultManager(ctx)
	auto := &group{fakeOutbound: fakeOutbound{tag: "auto"}}
	list := &outboundList{list: []adapter.Outbound{auto}}
	for _, node := range nodes {
		auto.tags = append(auto.tags, node.tag)
		list.list = append(list.list, node)
	}
	service.MustRegister[adapter.OutboundManager](ctx, list)
	service.MustRegister[adapter.EndpointManager](ctx, list)
	if cache != nil {
		service.MustRegister[adapter.CacheFile](ctx, cache)
	}
	service.MustRegisterPtr(ctx, urltest.NewHistoryStorage())
	m, err := NewOutboundMonitoring(ctx, log.NewNOPFactory().Logger(), option.MonitoringOptions{
		URLs:        []string{"http://test/generate_204"},
		Interval:    badoption.Duration(10 * time.Minute),
		IdleTimeout: badoption.Duration(24 * time.Hour),
	})
	require.NoError(t, err)
	m.ipLookup = func(_ context.Context, detour N.Dialer) (*ipinfo.IpInfo, error) {
		detour.(*node).set(func(n *node) { n.lookups++ })
		return &ipinfo.IpInfo{IP: "203.0.113.7", CountryCode: "DE"}, nil
	}
	scope := adapter.NewScope(ctx, m.logger)
	require.NoError(t, m.Start(adapter.StartStateInitialize, scope))
	require.NoError(t, m.Start(adapter.StartStatePostStart, scope))
	t.Cleanup(func() {
		require.NoError(t, scope.Close())
		cancel()
	})
	return m, ctx
}

func inBubble(t *testing.T, name string, test func(t *testing.T)) {
	t.Run(name, func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, test)
	})
}

func TestWhenNodesAreTested(t *testing.T) {
	t.Parallel()
	inBubble(t, "once in every interval", func(t *testing.T) {
		start := time.Now()
		a, b := newNode("a"), newNode("b")
		run(t, nil, a, b)
		time.Sleep(time.Hour + time.Minute)
		want := []int{0, 600, 1200, 1800, 2400, 3000, 3600}
		require.Equal(t, want, a.since(start))
		require.Equal(t, want, b.since(start))
		require.Equal(t, 1, a.lookups)
	})
	inBubble(t, "soon after it stopped answering", func(t *testing.T) {
		a, b := newNode("a"), newNode("b")
		m, _ := run(t, nil, a, b)
		time.Sleep(time.Minute)
		start := time.Now()
		a.set(func(n *node) { n.dead = true })
		require.NoError(t, m.TestNow("a"))
		time.Sleep(5 * time.Minute)
		require.Equal(t, []int{0, 3, 13, 43, 133}, a.since(start))
		require.Empty(t, b.since(start))
		require.Equal(t, 5, m.getUrlTest("a").Failures)

		// It returns, and falls out again: the short waits start over.
		a.set(func(n *node) { n.dead = false })
		require.NoError(t, m.TestNow("a"))
		time.Sleep(time.Second)
		require.Zero(t, m.getUrlTest("a").Failures)
		a.set(func(n *node) { n.dead = true })
		start = time.Now()
		require.NoError(t, m.TestNow("a"))
		time.Sleep(10 * time.Second)
		a.set(func(n *node) { n.dead = false })
		time.Sleep(3 * time.Minute)
		require.Equal(t, []int{0, 3, 13}, a.since(start), "it answered: no more of them")
	})
	inBubble(t, "one that never answered is not asked again and again", func(t *testing.T) {
		start := time.Now()
		a, b := newNode("a"), newNode("b")
		a.dead = true
		run(t, nil, a, b)
		time.Sleep(21 * time.Minute)
		require.Equal(t, []int{0, 600, 1200}, a.since(start))
	})
	inBubble(t, "one that worked in the last session is", func(t *testing.T) {
		content, err := json.Marshal(History{OutboundData: map[string]*adapter.URLTestHistory{
			"a": {Time: time.Now().Add(-time.Hour), Delay: 80},
			"b": {Time: time.Now().Add(-time.Hour), Delay: TimeoutDelay},
		}})
		require.NoError(t, err)
		start := time.Now()
		a, b := newNode("a"), newNode("b")
		a.dead, b.dead = true, true
		m, _ := run(t, &cacheFile{saved: &adapter.SavedBinary{Content: content}}, a, b)
		require.EqualValues(t, 80, m.getUrlTest("a").Delay)
		require.True(t, m.getUrlTest("a").IsFromCache)
		require.Zero(t, m.getUrlTest("b").Delay, "dead then is not dead now")
		time.Sleep(5 * time.Minute)
		require.Equal(t, []int{0, 3, 13, 43, 133}, a.since(start))
		require.Equal(t, []int{0}, b.since(start))
	})
	inBubble(t, "when the user asks while it is not ready", func(t *testing.T) {
		a := newNode("a")
		m, _ := run(t, nil, a)
		time.Sleep(time.Minute)
		start := time.Now()
		a.set(func(n *node) { n.notReady = true })
		require.NoError(t, m.TestNow("a"))
		time.Sleep(4 * time.Second)
		a.set(func(n *node) { n.notReady = false })
		time.Sleep(4 * time.Second)
		require.Equal(t, []int{6}, a.since(start), "the test was refused as a duplicate of itself")
		require.NoError(t, m.TestNow("a"))
		time.Sleep(time.Second)
		require.Equal(t, []int{6, 8}, a.since(start))
	})
	inBubble(t, "as soon as it is ready", func(t *testing.T) {
		start := time.Now()
		a := newNode("a")
		a.notReady = true
		m, _ := run(t, nil, a)
		time.Sleep(time.Second)
		require.NoError(t, m.TestNow("a"))
		time.Sleep(4 * time.Second)
		a.set(func(n *node) { n.notReady = false })
		time.Sleep(10 * time.Second)
		require.NotEmpty(t, a.since(start))
		require.LessOrEqual(t, len(a.since(start)), 2)
		require.EqualValues(t, 100, m.getUrlTest("a").Delay)
		time.Sleep(10 * time.Minute)
		require.NoError(t, m.TestNow("a"))
		now := time.Now()
		time.Sleep(time.Second)
		require.Len(t, a.since(now), 1)
	})
}

func TestTheDeviceMovesToAnotherNetwork(t *testing.T) {
	t.Parallel()
	inBubble(t, "every node is tested again", func(t *testing.T) {
		a, b, c := newNode("a"), newNode("b"), newNode("c")
		b.dead = true
		m, ctx := run(t, nil, a, b, c)
		time.Sleep(2 * time.Minute)
		m.outbounds["c"].transfer = transfercheck.State{Status: transfercheck.Failed, CheckedAt: time.Now()}

		start := time.Now()
		b.set(func(n *node) { n.dead = false })
		events, err := m.SubscribeGroup("auto")
		require.NoError(t, err)
		m.InterfaceUpdated(ctx)
		history := m.OutboundsHistory("auto")
		require.True(t, history["a"].IsFromCache, "an old result is as good as one from the last session")
		require.EqualValues(t, 100, history["a"].Delay)
		require.Zero(t, history["b"].Delay, "a carrier's dead node may live on another network")
		require.Equal(t, transfercheck.Unknown, m.outbounds["c"].transfer.Status)
		<-events // groups hear of it before the results are in, and with them

		time.Sleep(time.Minute)
		for _, node := range []*node{a, b, c} {
			require.Equal(t, []int{0}, node.since(start))
			require.Equal(t, 1, node.lookups, "where a node is does not depend on the device's network")
			his := m.getUrlTest(node.tag)
			require.False(t, his.IsFromCache)
			require.EqualValues(t, 100, his.Delay)
		}
	})
	inBubble(t, "while a test runs", func(t *testing.T) {
		a, b := newNode("a"), newNode("b")
		b.delay = 4 * time.Second
		start := time.Now()
		m, ctx := run(t, nil, a, b)
		time.Sleep(2 * time.Second)
		m.InterfaceUpdated(ctx)
		m.InterfaceUpdated(ctx)
		time.Sleep(time.Minute)
		require.Equal(t, []int{0, 4}, a.since(start), "once more, after the running cycle")
		require.Equal(t, []int{0}, b.since(start), "its first result is from the new network")
	})
	inBubble(t, "and has none for a while", func(t *testing.T) {
		a := newNode("a")
		m, ctx := run(t, nil, a)
		manager := service.FromContext[pause.Manager](ctx)
		time.Sleep(time.Minute)
		start := time.Now()
		manager.NetworkPause()
		m.InterfaceUpdated(ctx)
		time.Sleep(30 * time.Minute)
		require.Empty(t, a.since(start), "tested without a network")
		manager.NetworkWake()
		m.InterfaceUpdated(ctx)
		time.Sleep(time.Minute)
		require.NotEmpty(t, a.since(start))
		require.LessOrEqual(t, len(a.since(start)), 2)
		require.False(t, m.getUrlTest("a").IsFromCache)
	})
	inBubble(t, "before the start or after the end", func(t *testing.T) {
		m := testMonitor(t, "", nil, &fakeOutbound{tag: "a"})
		m.InterfaceUpdated(m.ctx)
		m.Refresh()
		require.False(t, m.getUrlTest("a").IsFromCache)
		m, ctx := run(t, nil, newNode("a"))
		require.NoError(t, m.Close())
		m.InterfaceUpdated(ctx)
		m.Refresh()
		(*OutboundMonitoring)(nil).Refresh()
	})
}

func TestTheDeviceWakesUp(t *testing.T) {
	t.Parallel()
	inBubble(t, "", func(t *testing.T) {
		a := newNode("a")
		m, _ := run(t, nil, a)
		time.Sleep(4 * time.Minute)
		start := time.Now()
		m.Refresh()
		time.Sleep(time.Second)
		require.Empty(t, a.since(start), "the result is still good")

		// Timers stand still while a phone sleeps, the wall clock does not.
		state := m.outbounds["a"]
		state.mu.Lock()
		state.history.Time = state.history.Time.Add(-time.Hour)
		state.mu.Unlock()
		m.Refresh()
		time.Sleep(time.Second)
		require.Equal(t, []int{1}, a.since(start))
	})
}

func TestAConnectionFailedOnANode(t *testing.T) {
	t.Parallel()
	inBubble(t, "but another node opened it", func(t *testing.T) {
		a, b := newNode("a"), newNode("b")
		m, _ := run(t, nil, a, b)
		time.Sleep(time.Minute)
		start := time.Now()
		require.True(t, m.ReportFailure("a"))
		require.True(t, m.getUrlTest("a").Suspect)
		require.False(t, m.ReportFailure("a"), "known already")
		time.Sleep(time.Second)
		require.Equal(t, []int{0}, a.since(start))
		require.False(t, m.getUrlTest("a").Suspect, "it answers after all")
		require.False(t, m.ReportFailure("a"), "it has just been cleared")
		time.Sleep(10 * time.Second)
		a.set(func(n *node) { n.dead = true })
		require.True(t, m.ReportFailure("a"))
		time.Sleep(time.Second)
		his := m.getUrlTest("a")
		require.False(t, his.Suspect)
		require.Equal(t, TimeoutDelay, his.Delay)
		require.Equal(t, 1, his.Failures)
		require.False(t, m.ReportFailure("a"), "its test says the same")
		require.Empty(t, b.since(start))
	})
	inBubble(t, "and nobody could open it", func(t *testing.T) {
		a := newNode("a")
		m, _ := run(t, nil, a)
		time.Sleep(time.Minute)
		start := time.Now()
		for range 100 { // a site that is down, and a browser that insists
			m.RequestTest("a")
			require.False(t, m.getUrlTest("a").Suspect)
			time.Sleep(100 * time.Millisecond)
		}
		require.Equal(t, []int{0}, a.since(start))
	})
	inBubble(t, "and the next one is opened", func(t *testing.T) {
		a := newNode("a")
		m, _ := run(t, nil, a)
		time.Sleep(time.Minute)
		m.ReportSuccess("a")
		a.set(func(n *node) { n.dead = true })
		require.NoError(t, m.TestNow("a"))
		time.Sleep(200 * time.Second)
		start := time.Now()
		for range 65 { // it opens connections, but does not answer its test
			m.ReportSuccess("a")
			time.Sleep(100 * time.Millisecond)
		}
		require.Equal(t, []int{0, 3, 6}, a.since(start), "tested for each of them")
		a.set(func(n *node) { n.dead = false })
		time.Sleep(4 * time.Second)
		m.ReportSuccess("a")
		time.Sleep(time.Second)
		require.EqualValues(t, 100, m.getUrlTest("a").Delay)
	})
	inBubble(t, "that nobody knows", func(t *testing.T) {
		m, _ := run(t, nil, newNode("a"))
		require.False(t, m.ReportFailure("x"))
		m.RequestTest("x")
		m.ReportSuccess("x")
		require.False(t, m.ReportFailure("auto"), "a group has no test of its own")
		m = nil
		require.False(t, m.ReportFailure("a"))
		m.RequestTest("a")
		m.ReportSuccess("a")
	})
}

func TestSignalChangeWaitsForNobody(t *testing.T) {
	t.Parallel()
	m := testMonitor(t, "", nil, &fakeOutbound{tag: "a"})
	m.makeGroup("auto").outbounds["a"] = struct{}{}
	m.outbounds["a"].groupTags = []string{"auto"}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 { // and nobody listens
			_ = m.SignalChange("auto")
			_ = m.SignalChange("a")
		}
		if m.SignalChange("x") == nil {
			t.Error("an outbound that does not exist changed")
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the user's choice in the app waits here")
	}
}

func TestAFailedTestLeavesNoResultToURLTestGroups(t *testing.T) {
	t.Parallel()
	inBubble(t, "", func(t *testing.T) {
		a := newNode("a")
		m, ctx := run(t, nil, a)
		history := service.PtrFromContext[urltest.HistoryStorage](ctx)
		time.Sleep(time.Second)
		require.EqualValues(t, 100, history.LoadURLTestHistory("a").Delay)
		require.Equal(t, "DE", history.LoadURLTestHistory("a").IpInfo.CountryCode)
		a.set(func(n *node) { n.dead = true })
		require.NoError(t, m.TestNow("a"))
		time.Sleep(time.Second)
		require.Nil(t, history.LoadURLTestHistory("a"))
	})
}
