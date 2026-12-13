package trafficcontrol

import "github.com/gofrs/uuid/v5"

// Per-outbound traffic, which hiddify-core reports for each proxy. The 1.13
// fork kept running counters for it; the 1.14 manager counts per connection,
// so the totals are summed the same way Total() sums them.

type outboundUsage struct {
	upload   int64
	download int64
}

// addClosedOutboundUsage must be called with closedConnectionsAccess held.
func (m *Manager) addClosedOutboundUsage(metadata *TrackerMetadata) {
	if m.closedOutboundTotal == nil {
		m.closedOutboundTotal = make(map[string]*outboundUsage)
	}
	usage := m.closedOutboundTotal[metadata.Outbound]
	if usage == nil {
		usage = &outboundUsage{}
		m.closedOutboundTotal[metadata.Outbound] = usage
	}
	usage.upload += metadata.Upload.Load()
	usage.download += metadata.Download.Load()
}

// OutboundUsage returns the bytes sent and received through outbound.
func (m *Manager) OutboundUsage(outbound string) (up int64, down int64) {
	m.closedConnectionsAccess.Lock()
	if usage := m.closedOutboundTotal[outbound]; usage != nil {
		up, down = usage.upload, usage.download
	}
	for element := m.closedConnections.Front(); element != nil; element = element.Next() {
		if element.Value.Outbound == outbound {
			up += element.Value.Upload.Load()
			down += element.Value.Download.Load()
		}
	}
	m.closedConnectionsAccess.Unlock()
	m.connections.Range(func(_ uuid.UUID, tracker Tracker) bool {
		metadata := tracker.Metadata()
		if metadata.Outbound == outbound {
			up += metadata.Upload.Load()
			down += metadata.Download.Load()
		}
		return true
	})
	return
}

// ResetStatistic forgets all counted traffic, as the 1.13 fork's did.
func (m *Manager) ResetStatistic() {
	m.closedConnectionsAccess.Lock()
	m.closedUploadTotal = 0
	m.closedDownloadTotal = 0
	m.closedOutboundTotal = nil
	m.closedConnections.Init()
	m.closedConnectionsAccess.Unlock()
}
