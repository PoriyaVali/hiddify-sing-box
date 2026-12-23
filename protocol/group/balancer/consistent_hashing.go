package balancer

import (
	"hash/fnv"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

// ConsistentHashing sends a destination to the same node every time, also after
// a restart. Each node of the pool gets a number for the destination and the
// highest one wins (rendezvous hashing), so when a node leaves, only its own
// destinations move, and when it returns they come back.
type ConsistentHashing struct {
	base
}

func NewConsistentHashing(outbounds []adapter.Outbound, options option.BalancerOutboundOptions) *ConsistentHashing {
	return &ConsistentHashing{newBase(outbounds, options)}
}

var _ Strategy = (*ConsistentHashing)(nil)

func (s *ConsistentHashing) Select(metadata adapter.InboundContext, network string, touch bool) adapter.Outbound {
	s.mu.Lock()
	defer s.mu.Unlock()
	network = poolNetwork(network)
	if s.pool.blind(network) {
		return s.pool.next(network, touch)
	}
	return highest(getKey(&metadata), s.pool.usable[network], "")
}

// Other is where the destination goes once the failed node has left the pool.
func (s *ConsistentHashing) Other(metadata adapter.InboundContext, network string, failed string) adapter.Outbound {
	s.mu.Lock()
	defer s.mu.Unlock()
	network = poolNetwork(network)
	if !s.pool.blind(network) {
		if node := highest(getKey(&metadata), s.pool.usable[network], failed); node != nil {
			return node
		}
	}
	return s.pool.other(network, failed)
}

func highest(key string, nodes []adapter.Outbound, except string) (node adapter.Outbound) {
	var most uint64
	for _, candidate := range nodes {
		if candidate.Tag() == except {
			continue
		}
		hash := fnv.New64a()
		hash.Write([]byte(key))
		hash.Write([]byte{0})
		hash.Write([]byte(candidate.Tag()))
		if weight := mix(hash.Sum64()); node == nil || weight > most {
			node, most = candidate, weight
		}
	}
	return node
}

// mix spreads FNV's result: tags that differ in their last letter only would
// otherwise win in the same order for every destination.
func mix(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	return x ^ x>>31
}
