package group

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

type testOutbound struct {
	adapter.Outbound
	tag string
}

func (o testOutbound) Tag() string       { return o.tag }
func (o testOutbound) Network() []string { return []string{N.NetworkTCP, N.NetworkUDP} }

// The outbound monitor writes a failed test as a delay of 65535. This group
// adds its tolerance to the delay it finds, in 16 bits: 65535 plus 50 is 49, and
// so a dead node that came last won against every living one.
func TestURLTestGroupDoesNotChooseADeadNode(t *testing.T) {
	t.Parallel()
	ctx := pause.WithDefaultManager(service.ContextWithDefaultRegistry(context.Background()))
	history := urltest.NewHistoryStorage()
	service.MustRegisterPtr(ctx, history)
	outbounds := []adapter.Outbound{testOutbound{tag: "slow"}, testOutbound{tag: "fast"}, testOutbound{tag: "dead"}}
	group, err := NewURLTestGroup(ctx, nil, log.NewNOPFactory().Logger(), outbounds, "", 0, 0, 0, false)
	require.NoError(t, err)
	history.StoreURLTestHistory("slow", &adapter.URLTestHistory{Time: time.Now(), Delay: 300})
	history.StoreURLTestHistory("fast", &adapter.URLTestHistory{Time: time.Now(), Delay: 100})
	history.StoreURLTestHistory("dead", &adapter.URLTestHistory{Time: time.Now(), Delay: 65535})
	selected, tested := group.Select(N.NetworkTCP)
	require.True(t, tested)
	require.Equal(t, "fast", selected.Tag())
}
