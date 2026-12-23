package balancer

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

var _ Strategy = (*RoundRobin)(nil)

// RoundRobin spreads connections over the nodes that are about as fast as the
// fastest one.
type RoundRobin struct {
	base
}

func NewRoundRobin(outbounds []adapter.Outbound, options option.BalancerOutboundOptions) *RoundRobin {
	return &RoundRobin{newBase(outbounds, options)}
}

func (s *RoundRobin) Select(metadata adapter.InboundContext, network string, touch bool) adapter.Outbound {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pool.next(poolNetwork(network), touch)
}
