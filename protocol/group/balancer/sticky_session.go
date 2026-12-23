package balancer

import (
	"math/rand/v2"
	"slices"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
)

// defaultStickyTTL is how long a session is remembered after its last
// connection, as in mihomo.
const defaultStickyTTL = 10 * time.Minute

// StickySession keeps the connections from one source to one destination on the
// node that the first of them got, as long as that node works.
type StickySession struct {
	base
	hash     maphash.Hasher[string]
	sessions *freelru.Cache[uint64, string] // to the node's tag
}

func NewStickySession(outbounds []adapter.Outbound, options option.BalancerOutboundOptions) *StickySession {
	sessions := common.Must1(freelru.New[uint64, string](1000, maphash.NewHasher[uint64]().Hash32, false))
	ttl := options.TTL.Build()
	if ttl <= 0 {
		ttl = defaultStickyTTL
	}
	sessions.SetLifetime(ttl)
	return &StickySession{
		base:     newBase(outbounds, options),
		hash:     maphash.NewHasher[string](),
		sessions: sessions,
	}
}

var _ Strategy = (*StickySession)(nil)

func (s *StickySession) Select(metadata adapter.InboundContext, network string, touch bool) adapter.Outbound {
	s.mu.Lock()
	defer s.mu.Unlock()
	network = poolNetwork(network)
	if s.pool.blind(network) {
		return s.pool.next(network, touch)
	}
	key := s.hash.Hash(getKeyWithSrcAndDst(&metadata))
	if tag, loaded := s.sessions.Get(key); loaded {
		nodes := s.pool.nodes[network]
		index := slices.IndexFunc(nodes, func(node adapter.Outbound) bool { return node.Tag() == tag })
		if index != -1 && s.keeps(network, nodes[index]) {
			s.sessions.Add(key, tag) // its lifetime starts over
			return nodes[index]
		}
	}
	usable := s.pool.usable[network]
	node := usable[rand.IntN(len(usable))]
	s.sessions.Add(key, node.Tag())
	return node
}

// keeps reports whether a node may keep its sessions: a slower one does, one
// that does not work gives them up as soon as there is one that does.
func (s *StickySession) keeps(network string, node adapter.Outbound) bool {
	current, best := s.pool.score(node), s.pool.score(s.pool.sorted[network][0])
	return current < classSuspect || current.class() == best.class()
}

var _ sessionStrategy = (*StickySession)(nil)

// moved puts the session on the node that opened its connection after the first
// one failed, so that its next connection does not try the failed one again.
func (s *StickySession) moved(metadata adapter.InboundContext, node adapter.Outbound) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions.Add(s.hash.Hash(getKeyWithSrcAndDst(&metadata)), node.Tag())
}
