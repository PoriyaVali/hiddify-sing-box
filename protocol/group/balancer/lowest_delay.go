package balancer

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

// LowestDelay sends everything to one node, the fastest.
type LowestDelay struct {
	base
	selectedOutbound map[string]adapter.Outbound
}

func NewLowestDelay(outbounds []adapter.Outbound, options option.BalancerOutboundOptions) *LowestDelay {
	s := &LowestDelay{
		base:             newBase(outbounds, options),
		selectedOutbound: make(map[string]adapter.Outbound),
	}
	for network, nodes := range s.pool.nodes {
		s.selectedOutbound[network] = nodes[0]
	}
	return s
}

var _ Strategy = (*LowestDelay)(nil)

func (s *LowestDelay) Now() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.selectedOutbound[N.NetworkTCP].Tag()
}

// UpdateOutboundsInfo moves to the fastest node if that is worth it: the
// current one stopped working, or is slower by more than the tolerance. When
// no node works the pick stays, as nothing says that another is better.
func (s *LowestDelay) UpdateOutboundsInfo(history map[string]*adapter.URLTestHistory) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pool.update(history)
	for network, sorted := range s.pool.sorted {
		current, best := s.pool.score(s.selectedOutbound[network]), s.pool.score(sorted[0])
		if !best.works() {
			continue
		}
		if current.class() == best.class() && int(current.delay()) <= int(best.delay())+int(s.pool.tolerance) {
			continue
		}
		s.selectedOutbound[network] = sorted[0]
	}
}

func (s *LowestDelay) Select(metadata adapter.InboundContext, network string, touch bool) adapter.Outbound {
	s.mu.Lock()
	defer s.mu.Unlock()
	network = poolNetwork(network)
	if s.pool.blind(network) {
		return s.pool.next(network, touch)
	}
	return s.selectedOutbound[network]
}
