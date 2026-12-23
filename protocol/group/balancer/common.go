package balancer

import (
	"fmt"
	"net"
	"net/netip"
	"sort"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/publicsuffix"
)

func getKey(metadata *adapter.InboundContext) string {
	if metadata == nil {
		return ""
	}

	var metadataHost string
	if metadata.Destination.IsFqdn() {
		metadataHost = metadata.Destination.Fqdn
	} else {
		metadataHost = metadata.Domain
	}

	if metadataHost != "" {
		// ip host
		if ip := net.ParseIP(metadataHost); ip != nil {
			return metadataHost
		}

		if etld, err := publicsuffix.EffectiveTLDPlusOne(metadataHost); err == nil {
			return etld
		}
	}

	var destinationAddr netip.Addr
	if len(metadata.DestinationAddresses) > 0 {
		destinationAddr = metadata.DestinationAddresses[0]
	} else {
		destinationAddr = metadata.Destination.Addr
	}

	if !destinationAddr.IsValid() {
		return ""
	}

	return destinationAddr.String()
}

func getKeyWithSrcAndDst(metadata *adapter.InboundContext) string {
	dst := getKey(metadata)
	src := ""
	if metadata != nil {
		src = metadata.Source.Addr.String()
	}

	return fmt.Sprintf("%s%s", src, dst)
}

func filterOutbounds(outbounds []adapter.Outbound, network string) []adapter.Outbound {
	res := []adapter.Outbound{}
	for _, out := range outbounds {
		if !common.Contains(out.Network(), network) {
			continue
		}
		res = append(res, out)
	}
	if len(res) == 0 {
		return outbounds
	}
	return res
}
func convertOutbounds(outbounds []adapter.Outbound) map[string][]adapter.Outbound {
	return map[string][]adapter.Outbound{
		N.NetworkTCP: filterOutbounds(outbounds, N.NetworkTCP),
		N.NetworkUDP: filterOutbounds(outbounds, N.NetworkUDP),
	}
}

// transferCandidates is the current pick plus the k fastest nodes by the
// ranking the strategies use, so a pick that fails its transfer check already
// has checked successors.
func transferCandidates(now string, history map[string]*adapter.URLTestHistory, k int) []string {
	type ranked struct {
		tag   string
		score score
	}
	var list []ranked
	for tag, his := range history {
		if score := getModifiedDelay(his); score.works() {
			list = append(list, ranked{tag, score})
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].score != list[j].score {
			return list[i].score < list[j].score
		}
		return list[i].tag < list[j].tag
	})
	limit := k
	tags := make([]string, 0, k+1)
	if now != "" {
		tags = append(tags, now)
		limit++
	}
	for _, r := range list {
		if len(tags) >= limit {
			break
		}
		if r.tag != now {
			tags = append(tags, r.tag)
		}
	}
	return tags
}
