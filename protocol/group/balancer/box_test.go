package balancer_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group/balancer"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

// proxy is an HTTP proxy that leads to nothing but the URL test's address, and
// counts how often it was asked for it.
func proxy(t *testing.T) (address string, tests *atomic.Int32) {
	tests = new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "test:80" {
			http.Error(w, "no way", http.StatusBadGateway)
			return
		}
		tests.Add(1)
		w.WriteHeader(http.StatusOK)
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		for {
			if _, err = http.ReadRequest(reader); err != nil {
				return
			}
			if _, err = io.WriteString(conn, "HTTP/1.1 204 No Content\r\n\r\n"); err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	return server.Listener.Addr().String(), tests
}

// The monitor hears that the device is on another network. It is neither an
// inbound, an endpoint nor an outbound, and nobody used to tell it.
func TestABoxTestsItsNodesAgainOnAnotherNetwork(t *testing.T) {
	t.Parallel()
	var tests []*atomic.Int32
	var nodes string
	for i := range 2 {
		address, count := proxy(t)
		var host string
		var port int
		_, err := fmt.Sscanf(address, "127.0.0.1:%d", &port)
		require.NoError(t, err)
		host = "127.0.0.1"
		nodes += fmt.Sprintf(`,{"type":"http","tag":"n%d","server":"%s","server_port":%d}`, i, host, port)
		tests = append(tests, count)
	}
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{
		"log": {"disabled": true},
		"outbounds": [
			{"type":"selector","tag":"select","outbounds":["balance","lowest","n0","n1"],"default":"balance"},
			{"type":"balancer","tag":"lowest","outbounds":["n0","n1"],"strategy":"lowest-delay"},
			{"type":"balancer","tag":"balance","outbounds":["n0","n1"],"strategy":"round-robin"}
			`+nodes+`
		],
		"route": {"final": "select"},
		"experimental": {"monitoring": {"urls": ["http://test/generate_204"], "interval": "10m", "debounce_window": "10ms"}}
	}`))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	defer instance.Close()
	require.NoError(t, instance.Start())

	tested := func(times int32) func() bool {
		return func() bool { return tests[0].Load() == times && tests[1].Load() == times }
	}
	require.Eventually(t, tested(1), 10*time.Second, 10*time.Millisecond)
	time.Sleep(200 * time.Millisecond) // the end of that cycle
	instance.Network().ResetNetwork(context.Background())
	require.Eventually(t, tested(2), 10*time.Second, 10*time.Millisecond, "nodes keep the results of the network before")
	require.NotNil(t, monitoring.Get(ctx))
}

// create makes a box of the outbounds and endpoints, without starting it.
func create(content string) (*box.Box, error) {
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(content))
	if err != nil {
		return nil, err
	}
	options.Log = &option.LogOptions{Disabled: true}
	return box.New(box.Options{Context: ctx, Options: options})
}

func TestStrategyIsRoundRobinIfNoneIsGiven(t *testing.T) {
	t.Parallel()
	instance, err := create(`{"outbounds":[{"type":"balancer","tag":"group","outbounds":["a","b"]},{"type":"direct","tag":"a"},{"type":"direct","tag":"b"}]}`)
	require.NoError(t, err)
	defer instance.Close()
	group, _ := instance.Outbound().Outbound("group")
	require.Equal(t, balancer.StrategyRoundRobin, group.(*balancer.Balancer).Strategy())
}

// An outbound that cannot be created is replaced by a placeholder, unless there
// is nothing else to use. A WireGuard endpoint is something else.
func TestUselessOutboundsNextToAnEndpoint(t *testing.T) {
	t.Parallel()
	const useless = `{"type":"shadowsocks","tag":"x","server":"127.0.0.1","server_port":1,"method":"rot13","password":"p"}`
	_, err := create(`{"outbounds":[` + useless + `]}`)
	require.ErrorContains(t, err, "rot13")
	instance, err := create(`{"outbounds":[` + useless + `],"endpoints":[{"type":"wireguard","tag":"wg","address":["10.0.0.2/32"],"private_key":"cPXCrPOdoZiZqXZ/3pSCBQ7pHHk7tEEKQPSMbdcEMHs=","peers":[{"address":"127.0.0.1","port":1,"public_key":"kRSbVNEBTmyQnDuFKsGWh1LBIJBoOmMmiaGDSbeJvBw=","allowed_ips":["0.0.0.0/0"]}]}]}`)
	require.NoError(t, err)
	defer instance.Close()
	placeholder, _ := instance.Outbound().Outbound("x")
	require.Contains(t, placeholder.DisplayType(), "rot13")
}

// A profile can ask for the placeholder itself. The list of nodes asked for its
// reason, and that ended the app.
func TestPlaceholderWithoutAReason(t *testing.T) {
	t.Parallel()
	instance, err := create(`{"outbounds":[{"type":"hinvalid","tag":"x"}]}`)
	require.NoError(t, err)
	defer instance.Close()
	placeholder, _ := instance.Outbound().Outbound("x")
	require.NotEmpty(t, placeholder.DisplayType())
}
