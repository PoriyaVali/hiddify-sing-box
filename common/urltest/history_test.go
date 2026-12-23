package urltest

import (
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/ipinfo"
	"github.com/sagernet/sing/common/observable"

	"github.com/stretchr/testify/require"
)

func TestHistoryHoldsOnlyWhatAnswered(t *testing.T) {
	t.Parallel()
	s := NewHistoryStorage()
	s.StoreURLTestHistory("a", &adapter.URLTestHistory{Delay: 100})
	s.StoreURLTestHistory("b", &adapter.URLTestHistory{Delay: 200})
	s.StoreURLTestHistory("a", &adapter.URLTestHistory{Delay: failedDelay})
	require.Nil(t, s.LoadURLTestHistory("a"), "a failed test")
	s.DeleteURLTestHistory("b")
	require.Nil(t, s.LoadURLTestHistory("b"), "upstream deletes the result of a node that failed a connection")
}

// Groups read an entry after LoadURLTestHistory has returned, without a lock.
func TestHistoryEntriesAreNeverChanged(t *testing.T) {
	t.Parallel()
	s := NewHistoryStorage()
	s.StoreURLTestHistory("a", &adapter.URLTestHistory{Delay: 100, IpInfo: &ipinfo.IpInfo{CountryCode: "DE"}})
	before := s.LoadURLTestHistory("a")
	s.StoreURLTestHistory("a", &adapter.URLTestHistory{Delay: 300})
	require.EqualValues(t, 100, before.Delay)
	require.EqualValues(t, 300, s.LoadURLTestHistory("a").Delay)
	require.Equal(t, "DE", s.LoadURLTestHistory("a").IpInfo.CountryCode, "a test does not look the country up again")

	before = s.LoadURLTestHistory("a")
	s.AddOnlyIpToHistory("a", &adapter.URLTestHistory{IpInfo: &ipinfo.IpInfo{CountryCode: "NL"}})
	require.Equal(t, "DE", before.IpInfo.CountryCode)
	require.Equal(t, "NL", s.LoadURLTestHistory("a").IpInfo.CountryCode)
	require.EqualValues(t, 300, s.LoadURLTestHistory("a").Delay)
}

// The monitor stores its first results while the box still starts, and adds
// more hooks.
func TestHooksAreAddedWhileResultsComeIn(t *testing.T) {
	t.Parallel()
	s := NewHistoryStorage()
	var group sync.WaitGroup
	group.Go(func() {
		for range 1000 {
			s.StoreURLTestHistory("a", &adapter.URLTestHistory{Delay: 100})
		}
	})
	for range 100 {
		s.AddUpdateHook(observable.NewSubscriber[struct{}](1))
	}
	group.Wait()
}
