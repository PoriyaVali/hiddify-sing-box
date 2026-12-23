package route_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

// startWithList starts a core that blocks what a list from the given server
// names. visit tells whether the one site there is, which is on the list, can be
// opened.
func startWithList(t *testing.T, list http.HandlerFunc) (startedIn time.Duration, visit func() bool) {
	t.Helper()
	listServer := httptest.NewServer(list)
	t.Cleanup(listServer.Close)
	site := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(site.Close)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()

	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	t.Cleanup(cancel)
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(fmt.Sprintf(`{
		"log": {"disabled": true},
		"inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": %d}],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {
			"rule_set": [{"type": "remote", "tag": "list", "format": "source", "url": "%s/%d", "download_detour": "direct", "update_interval": "120h"}],
			"rules": [{"rule_set": ["list"], "action": "reject"}],
			"final": "direct"
		}
	}`, port, listServer.URL, site.Listener.Addr().(*net.TCPAddr).Port)))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	t.Cleanup(func() { instance.Close() })
	start := time.Now()
	require.NoError(t, instance.Start())
	startedIn = time.Since(start)
	client := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: fmt.Sprint("127.0.0.1:", port)}),
	}}
	return startedIn, func() bool {
		response, err := client.Get(site.URL)
		if err != nil {
			return false
		}
		response.Body.Close()
		return response.StatusCode == http.StatusOK
	}
}

// serveList names the port in the path of the request.
func serveList(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, `{"version": 3, "rules": [{"port": [%s]}]}`, r.URL.Path[1:])
}

func TestAListIsInForceFromTheStart(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	_, visit := startWithList(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		serveList(w, r)
	})
	require.False(t, visit())
	require.EqualValues(t, 1, requests.Load())
}

// The lists of a region are downloaded through the tunnel. When its first node
// is dead, or the site with the lists out of reach, that used to be the end of
// the connection: the core did not start.
func TestTheCoreStartsWithoutAListAndGetsItLater(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	_, visit := startWithList(t, func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		serveList(w, r)
	})
	require.True(t, visit(), "there is no list yet")
	require.Eventually(t, func() bool { return !visit() }, 20*time.Second, 100*time.Millisecond, "the list is never asked for again")
}

func TestAListThatDoesNotComeHoldsNothingUp(t *testing.T) {
	t.Parallel()
	startedIn, visit := startWithList(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	})
	require.Less(t, startedIn, 8*time.Second)
	require.True(t, visit())
}
