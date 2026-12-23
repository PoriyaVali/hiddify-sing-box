package balancer

import (
	"slices"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	N "github.com/sagernet/sing/common/network"
)

// score orders nodes, lower is better: what is known about a node in the high
// bits, its delay in the low ones. A slow node that works is always ahead of a
// fast one that may not.
type score uint32

const (
	classVerified   score = iota << 16 // answered its URL test on this network
	classCached                        // answered in an earlier session, or on another network
	classSuspect                       // a connection just failed on it, its test is running
	classNoTransfer                    // answers the URL test, but did not carry an upload and a download
	classUntested
	classDead
)

func (s score) class() score {
	return s &^ 0xffff
}

func (s score) delay() uint16 {
	return uint16(s)
}

// works reports whether the node is known to answer, or was a moment ago.
func (s score) works() bool {
	return s < classUntested
}

func getModifiedDelay(his *adapter.URLTestHistory) score {
	switch {
	case his == nil || his.Delay == 0:
		return classUntested
	case his.Delay >= monitoring.TimeoutDelay:
		return classDead
	case his.TransferFailed:
		// Answered the URL test but not a real upload and download: behind
		// every node that did and every cached one, still ahead of dead ones,
		// and in delay order among themselves - so if every node fails (an
		// unreachable check endpoint) the fastest one is still picked.
		return classNoTransfer | score(his.Delay)
	case his.Suspect:
		return classSuspect | score(his.Delay)
	case his.IsFromCache:
		return classCached | score(his.Delay)
	default:
		return classVerified | score(his.Delay)
	}
}

const (
	// defaultTolerance is upstream's for the URL-test group: two nodes 50 ms
	// apart are equally good, and which is ahead changes with every test.
	defaultTolerance uint16 = 50
	// defaultAcceptableRatio is what hiddify-core configures.
	defaultAcceptableRatio = 2
	// minAcceptableDelay: below this, a multiple of the fastest node's delay
	// would leave out nodes for a few milliseconds.
	minAcceptableDelay = 100
)

// pool keeps a group's nodes in order for the strategies. The nodes worth
// using are those of the best class there is, as long as they are not much
// slower than the fastest of them.
type pool struct {
	nodes     map[string][]adapter.Outbound // by network, as configured
	ratio     float64
	tolerance uint16

	scores map[string]score              // by tag
	sorted map[string][]adapter.Outbound // by network, best first
	usable map[string][]adapter.Outbound // by network, best first
	turn   map[string]int
}

func newPool(outbounds []adapter.Outbound, ratio float64, tolerance uint16) *pool {
	if ratio < 1 {
		ratio = defaultAcceptableRatio
	}
	if tolerance == 0 {
		tolerance = defaultTolerance
	}
	p := &pool{
		nodes:     convertOutbounds(outbounds),
		ratio:     ratio,
		tolerance: tolerance,
		scores:    make(map[string]score, len(outbounds)),
		sorted:    make(map[string][]adapter.Outbound),
		usable:    make(map[string][]adapter.Outbound),
		turn:      make(map[string]int),
	}
	p.update(nil)
	return p
}

func (p *pool) score(node adapter.Outbound) score {
	if s, loaded := p.scores[node.Tag()]; loaded {
		return s
	}
	return classUntested
}

// update takes the latest results.
func (p *pool) update(history map[string]*adapter.URLTestHistory) {
	members := make(map[string][]adapter.Outbound)
	for network := range p.sorted {
		if !p.blind(network) {
			members[network] = p.usable[network]
		}
	}
	for _, nodes := range p.nodes {
		for _, node := range nodes {
			p.scores[node.Tag()] = getModifiedDelay(history[node.Tag()])
		}
	}
	for network, nodes := range p.nodes {
		sorted := slices.Clone(nodes)
		slices.SortStableFunc(sorted, func(a, b adapter.Outbound) int {
			return int(p.score(a)) - int(p.score(b))
		})
		p.sorted[network] = sorted
		best := p.score(sorted[0])
		limit := float64(max(minAcceptableDelay, best.delay())) * p.ratio
		var usable []adapter.Outbound
		for _, node := range sorted {
			s := p.score(node)
			if s.class() != best.class() {
				break
			}
			if !best.works() {
				// Nothing is known to work. Any of these may be the first that does.
				usable = append(usable, node)
				continue
			}
			// A node that is in stays in for a little longer, or one near the
			// limit would join and leave with every test.
			limit := limit
			if slices.Contains(members[network], node) {
				limit += float64(p.tolerance)
			}
			if float64(s.delay()) <= limit {
				usable = append(usable, node)
			}
		}
		p.usable[network] = usable
	}
}

// blind reports that no node is known to work on the network. Strategies then
// send each connection to another node, whatever else they do: the first that
// gets through shows the way.
func (p *pool) blind(network string) bool {
	return !p.score(p.sorted[network][0]).works()
}

// next goes round the nodes worth using.
func (p *pool) next(network string, touch bool) adapter.Outbound {
	usable := p.usable[network]
	turn := (p.turn[network] + 1) % len(usable)
	if touch {
		p.turn[network] = turn
	}
	return usable[turn]
}

// other is a second node for a connection that failed on one: the best of the
// rest. nil if no other is worth it: one whose test failed is not. While the
// tests of all have failed there is therefore no second attempt - each
// connection goes to another node then anyway, and a carrier that has just
// blocked the servers should not see twice the handshakes.
func (p *pool) other(network string, failed string) adapter.Outbound {
	if p.blind(network) {
		// Before the first results: no order to go by.
		for range p.usable[network] {
			node := p.next(network, true)
			if node.Tag() != failed && p.score(node) < classDead {
				return node
			}
		}
		return nil
	}
	for _, node := range p.sorted[network] {
		if node.Tag() != failed {
			if p.score(node) >= classDead {
				return nil
			}
			return node
		}
	}
	return nil
}

func poolNetwork(network string) string {
	if N.NetworkName(network) == N.NetworkUDP {
		return N.NetworkUDP
	}
	return N.NetworkTCP
}
