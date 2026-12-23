package balancer

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func outbounds(tags ...string) (list []adapter.Outbound) {
	for _, tag := range tags {
		list = append(list, newNode(tag, 0))
	}
	return
}

func delays(list ...any) map[string]*adapter.URLTestHistory {
	history := make(map[string]*adapter.URLTestHistory)
	for i := 0; i < len(list); i += 2 {
		history[list[i].(string)] = &adapter.URLTestHistory{Delay: uint16(list[i+1].(int))}
	}
	return history
}

const dead = int(monitoring.TimeoutDelay)

// picks is which nodes the next connections get, and how many each.
func picks(s Strategy, connections int) map[string]int {
	nodes := make(map[string]int)
	for range connections {
		nodes[s.Select(adapter.InboundContext{}, N.NetworkTCP, true).Tag()]++
	}
	return nodes
}

func TestPoolIsWhatIsAboutAsFastAsTheFastest(t *testing.T) {
	t.Parallel()
	s := NewRoundRobin(outbounds("a", "b", "c", "d"), option.BalancerOutboundOptions{DelayAcceptableRatio: 2})
	for _, step := range []struct {
		why     string
		history map[string]*adapter.URLTestHistory
		want    map[string]int
	}{
		{"twice the fastest is the limit", delays("a", 200, "b", 390, "c", 410, "d", 900), map[string]int{"a": 6, "b": 6}},
		{"one that is in stays in near the limit", delays("a", 200, "b", 440, "c", 410, "d", 900), map[string]int{"a": 6, "b": 6}},
		{"beyond that it leaves", delays("a", 200, "b", 460, "c", 410, "d", 900), map[string]int{"a": 12}},
		{"and returns when it is within the limit", delays("a", 200, "b", 440, "c", 390, "d", 900), map[string]int{"a": 6, "c": 6}},
		{"a few milliseconds are no reason to leave a node out", delays("a", 10, "b", 60, "c", 150, "d", 250), map[string]int{"a": 4, "b": 4, "c": 4}},
		{"nodes that take half a minute have a limit too", delays("a", 40000, "b", 60000, "c", dead, "d", dead), map[string]int{"a": 6, "b": 6}},
		{"none answers: each is tried", delays("a", dead, "b", dead, "c", dead, "d", dead), map[string]int{"a": 3, "b": 3, "c": 3, "d": 3}},
		{"one that was not tested may be better than one that failed", delays("a", dead, "b", dead, "c", dead), map[string]int{"d": 12}},
	} {
		s.UpdateOutboundsInfo(step.history)
		require.Equal(t, step.want, picks(s, 12), step.why)
	}
}

func TestOldAndDoubtfulResultsComeLater(t *testing.T) {
	t.Parallel()
	history := map[string]*adapter.URLTestHistory{
		"cached":      {Delay: 10, IsFromCache: true},
		"suspect":     {Delay: 10, Suspect: true},
		"no transfer": {Delay: 10, TransferFailed: true},
		"dead":        {Delay: monitoring.TimeoutDelay},
		"verified":    {Delay: 60000},
	}
	s := NewRoundRobin(outbounds("dead", "untested", "no transfer", "suspect", "cached", "verified"), option.BalancerOutboundOptions{})
	for _, next := range []string{"verified", "cached", "suspect", "no transfer", "untested", "dead"} {
		s.UpdateOutboundsInfo(history)
		require.Equal(t, map[string]int{next: 6}, picks(s, 6))
		history[next] = &adapter.URLTestHistory{Delay: monitoring.TimeoutDelay}
		if next == "untested" {
			break
		}
	}
}

func TestLowestDelayMovesOnlyForAReason(t *testing.T) {
	t.Parallel()
	s := NewLowestDelay(outbounds("a", "b", "c"), option.BalancerOutboundOptions{Tolerance: 50})
	for _, step := range []struct {
		why     string
		history map[string]*adapter.URLTestHistory
		want    string
	}{
		{"the first results", delays("a", 300, "b", 100, "c", 120), "b"},
		{"another one is a little faster", delays("a", 300, "b", 130, "c", 81), "b"},
		{"another one is much faster", delays("a", 300, "b", 140, "c", 80), "c"},
		{"it no longer answers", delays("a", 300, "b", 140, "c", dead), "b"},
		{"the fastest is back", delays("a", 300, "b", 140, "c", 80), "c"},
		{"nobody answers, so nobody is better", delays("a", dead, "b", dead, "c", dead), "c"},
		{"one does again", delays("a", 300, "b", dead, "c", dead), "a"},
	} {
		s.UpdateOutboundsInfo(step.history)
		require.Equal(t, step.want, s.Now(), step.why)
	}
	history := delays("a", 300, "b", 900, "c", dead)
	history["a"].Suspect = true
	s.UpdateOutboundsInfo(history)
	require.Equal(t, "b", s.Now(), "a connection failed on it")
}

func TestLowestDelayStartsWithTheFastestOfTheLastSession(t *testing.T) {
	t.Parallel()
	s := NewLowestDelay(outbounds("a", "b", "c"), option.BalancerOutboundOptions{})
	history := delays("a", 300, "b", 100, "c", 200)
	for _, his := range history {
		his.IsFromCache = true
	}
	s.UpdateOutboundsInfo(history)
	require.Equal(t, "b", s.Now())
	require.Equal(t, "c", s.Other(adapter.InboundContext{}, N.NetworkTCP, "b").Tag())
}

func TestTheSecondAttempt(t *testing.T) {
	t.Parallel()
	for _, s := range []Strategy{
		NewLowestDelay(outbounds("a", "b", "c"), option.BalancerOutboundOptions{}),
		NewRoundRobin(outbounds("a", "b", "c"), option.BalancerOutboundOptions{}),
		NewConsistentHashing(outbounds("a", "b", "c"), option.BalancerOutboundOptions{}),
		NewStickySession(outbounds("a", "b", "c"), option.BalancerOutboundOptions{}),
	} {
		other := func(network string, failed string) string {
			if node := s.Other(adapter.InboundContext{}, network, failed); node != nil {
				return node.Tag()
			}
			return ""
		}
		require.Contains(t, []string{"b", "c"}, other(N.NetworkTCP, "a"), "%T: before the first test any other will do", s)
		s.UpdateOutboundsInfo(delays("a", 100, "b", dead, "c", 900))
		require.Equal(t, "c", other(N.NetworkUDP, "a"), "%T: slow, but it answers", s)
		require.Equal(t, "a", other(N.NetworkTCP, "c"), "%T", s)
		s.UpdateOutboundsInfo(delays("a", 100, "b", dead, "c", dead))
		require.Empty(t, other(N.NetworkTCP, "a"), "%T: the others are known to be dead", s)
		s.UpdateOutboundsInfo(delays("a", dead, "b", dead, "c", dead))
		require.Empty(t, other(N.NetworkTCP, "a"), "%T: all are, and the next connection tries another one", s)
	}
}

func TestADestinationKeepsItsNode(t *testing.T) {
	t.Parallel()
	const sites = 1000
	tags := []string{"node-1", "node-2", "node-3", "node-4", "node-5"}
	site := func(i int) adapter.InboundContext {
		return adapter.InboundContext{Destination: M.ParseSocksaddrHostPort(fmt.Sprintf("www.site%d.com", i), 443)}
	}
	history := delays("node-1", 100, "node-2", 101, "node-3", 102, "node-4", 103, "node-5", 104)
	s := NewConsistentHashing(outbounds(tags...), option.BalancerOutboundOptions{})
	s.UpdateOutboundsInfo(history)
	where, count := make([]string, sites), map[string]int{}
	for i := range sites {
		where[i] = s.Select(site(i), N.NetworkTCP, true).Tag()
		count[where[i]]++
	}
	for _, tag := range tags {
		require.InDelta(t, sites/len(tags), count[tag], 70, "%v", count)
	}

	// Another session, with the nodes in another order.
	again := NewConsistentHashing(outbounds("node-4", "node-2", "node-5", "node-1", "node-3"), option.BalancerOutboundOptions{})
	again.UpdateOutboundsInfo(history)
	for i := range sites {
		require.Equal(t, where[i], again.Select(site(i), N.NetworkTCP, true).Tag())
	}

	// A node leaves: only its own sites move, to where a connection that failed
	// on it was sent.
	next := make([]string, sites)
	for i := range sites {
		next[i] = s.Other(site(i), N.NetworkTCP, "node-3").Tag()
	}
	history["node-3"].Delay = monitoring.TimeoutDelay
	s.UpdateOutboundsInfo(history)
	for i := range sites {
		want := where[i]
		if want == "node-3" {
			want = next[i]
		}
		require.Equal(t, want, s.Select(site(i), N.NetworkTCP, true).Tag())
	}
}

func TestASessionStaysUntilItsNodeStopsWorking(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := NewStickySession(outbounds("a", "b", "c"), option.BalancerOutboundOptions{TTL: badoption.Duration(time.Minute)})
		session := adapter.InboundContext{
			Source:      M.ParseSocksaddrHostPort("10.0.0.1", 40000),
			Destination: M.ParseSocksaddrHostPort("bank.example", 443),
		}
		node := func() string { return s.Select(session, N.NetworkTCP, true).Tag() }

		s.UpdateOutboundsInfo(delays("a", 100, "b", 100, "c", 100))
		first := node()
		slow := delays("a", 100, "b", 100, "c", 100)
		slow[first].Delay = 900
		s.UpdateOutboundsInfo(slow)
		for range 10 {
			time.Sleep(50 * time.Second) // each connection starts the minute again
			require.Equal(t, first, node(), "it became slow, but the bank would ask who we are")
		}
		slow[first].Suspect = true
		s.UpdateOutboundsInfo(slow)
		second := node()
		require.NotEqual(t, first, second)
		s.UpdateOutboundsInfo(delays("a", 100, "b", 100, "c", 100))
		require.Equal(t, second, node(), "there is no way back either")

		s.moved(session, s.Other(session, N.NetworkTCP, second))
		third := node()
		require.NotEqual(t, second, third, "the connection was opened by another one after all")
		for range 100 {
			require.Equal(t, third, node())
		}
		seen := map[string]bool{}
		for range 100 {
			time.Sleep(61 * time.Second)
			seen[node()] = true
		}
		require.Len(t, seen, 3, "a session that is over is forgotten")
	})
}
