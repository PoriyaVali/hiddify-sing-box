package balancer

import (
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

type Strategy interface {
	// UpdateOutboundsInfo takes the latest test results. They decide where new
	// connections go; open ones stay where they are.
	UpdateOutboundsInfo(history map[string]*adapter.URLTestHistory)
	Select(metadata adapter.InboundContext, network string, touch bool) adapter.Outbound
	// Other picks a second node for a connection that failed on the first one,
	// nil if no other is worth it.
	Other(metadata adapter.InboundContext, network string, failed string) adapter.Outbound
	// Delay is what a node's last test measured, 0 if it has no result.
	Delay(tag string) uint16
	Now() string
}

// sessionStrategy is a strategy that remembers where a session goes.
type sessionStrategy interface {
	moved(metadata adapter.InboundContext, node adapter.Outbound)
}

// base is what the strategies have in common.
type base struct {
	mu   sync.Mutex
	pool *pool
}

func newBase(outbounds []adapter.Outbound, options option.BalancerOutboundOptions) base {
	return base{pool: newPool(outbounds, options.DelayAcceptableRatio, options.Tolerance)}
}

func (s *base) UpdateOutboundsInfo(history map[string]*adapter.URLTestHistory) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pool.update(history)
}

func (s *base) Other(metadata adapter.InboundContext, network string, failed string) adapter.Outbound {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pool.other(poolNetwork(network), failed)
}

func (s *base) Delay(tag string) uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if score, loaded := s.pool.scores[tag]; loaded && score.works() {
		return score.delay()
	}
	return 0
}

func (s *base) Now() string {
	return ""
}
