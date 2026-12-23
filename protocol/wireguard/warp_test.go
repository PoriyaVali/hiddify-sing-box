package wireguard_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const cloudflareAPI = "api.cloudflareclient.com"

var cloudflareCertificate tls.Certificate

// TestMain lets this process trust a certificate for the API of Cloudflare.
func TestMain(m *testing.M) {
	directory, err := os.MkdirTemp("", "warp")
	if err != nil {
		panic(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cloudflareAPI},
		DNSNames:              []string{cloudflareAPI},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	content, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		panic(err)
	}
	cloudflareCertificate = tls.Certificate{Certificate: [][]byte{content}, PrivateKey: key}
	file := filepath.Join(directory, "root.pem")
	if err = os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: content}), 0o600); err != nil {
		panic(err)
	}
	os.Setenv("SSL_CERT_FILE", file)
	code := m.Run()
	os.RemoveAll(directory)
	os.Exit(code)
}

const (
	clientPrivate = "cPXCrPOdoZiZqXZ/3pSCBQ7pHHk7tEEKQPSMbdcEMHs="
	serverPrivate = "mEYVYcwrIhVhBiKJOYL4EwbNeMGJwP6rj3VzQpOPDXU="
)

func publicKey(private string) string {
	key, err := wgtypes.ParseKey(private)
	if err != nil {
		panic(err)
	}
	return key.PublicKey().String()
}

func start(t *testing.T, ctx context.Context, profile string) *box.Box {
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(profile))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	t.Cleanup(func() { instance.Close() })
	require.NoError(t, instance.Start())
	return instance
}

func freePort(t *testing.T, network string) (port int) {
	if network == "udp" {
		conn, err := net.ListenPacket(network, "127.0.0.1:0")
		require.NoError(t, err)
		defer conn.Close()
		return conn.LocalAddr().(*net.UDPAddr).Port
	}
	listener, err := net.Listen(network, "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

// warpNetwork is what a WARP node needs outside: a proxy through which it
// registers, and the server the registration names. Neither is there at first.
type warpNetwork struct {
	proxy, server int
	page          int // a web server on the address 10.9.0.1 inside the tunnel
	api           *httptest.Server
	registrations atomic.Int32
}

func newWARPNetwork(t *testing.T) *warpNetwork {
	n := &warpNetwork{proxy: freePort(t, "tcp"), server: freePort(t, "udp")}
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "through the tunnel") }))
	t.Cleanup(page.Close)
	n.page = page.Listener.Addr().(*net.TCPAddr).Port
	n.api = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.registrations.Add(1)
		fmt.Fprintf(w, `{"result":{"id":"id","token":"token","config":%s}}`, n.registration())
	}))
	n.api.TLS = &tls.Config{Certificates: []tls.Certificate{cloudflareCertificate}}
	n.api.StartTLS()
	t.Cleanup(n.api.Close)
	return n
}

func (n *warpNetwork) registration() string {
	return fmt.Sprintf(`{"interface":{"addresses":{"v4":"10.9.0.2","v6":"fd00::2"}},"peers":[{"public_key":%q,"endpoint":{"host":"127.0.0.1:%d","ports":[%d]}}]}`,
		publicKey(serverPrivate), n.server, n.server)
}

func (n *warpNetwork) comesUp(t *testing.T) {
	start(t, include.Context(context.Background()), fmt.Sprintf(`{"log":{"disabled":true},
		"inbounds":[{"type":"socks","tag":"in","listen":"127.0.0.1","listen_port":%d}],
		"endpoints":[{"type":"wireguard","tag":"wg","address":["10.9.0.1/24"],"private_key":%q,"listen_port":%d,"peers":[{"public_key":%q,"allowed_ips":["10.9.0.2/32"]}]}],
		"outbounds":[{"type":"direct","tag":"direct"}],
		"route":{"rules":[{"inbound":"in","action":"route","outbound":"direct","override_address":"127.0.0.1","override_port":%d}]}}`,
		n.proxy, serverPrivate, n.server, publicKey(clientPrivate), n.api.Listener.Addr().(*net.TCPAddr).Port))
}

// node starts a core with a WARP node that registers through the proxy.
func (n *warpNetwork) node(t *testing.T, cache string, settings string) adapter.Outbound {
	instance := start(t, include.Context(context.Background()), fmt.Sprintf(`{"log":{"disabled":true},
		"endpoints":[{"type":"warp","tag":"warp","profile":{"detour":"proxy","private_key":%q}%s}],
		"outbounds":[{"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":%d}],
		"experimental":{"cache_file":{"enabled":true,"path":%q,"store_warp_config":true}}}`, clientPrivate, settings, n.proxy, cache))
	node, found := instance.Outbound().Outbound("warp")
	require.True(t, found)
	return node
}

func (n *warpNetwork) load(node adapter.Outbound, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return node.DialContext(ctx, network, M.ParseSocksaddr(address))
	}}}
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://10.9.0.1:%d/", n.page), nil)
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	content, err := io.ReadAll(response.Body)
	return string(content), err
}

func (n *warpNetwork) requireTunnel(t *testing.T, node adapter.Outbound) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		content, err := n.load(node, 5*time.Second)
		require.NoError(c, err)
		require.Equal(c, "through the tunnel", content)
	}, 30*time.Second, 100*time.Millisecond)
}

// The app asks every node for its name and state when it lists them, and all of
// them had to wait for the one that was registering.
func TestNobodyWaitsWhileWARPRegisters(t *testing.T) {
	n := newWARPNetwork(t)
	silent, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(n.proxy)))
	require.NoError(t, err)
	defer silent.Close()
	node := n.node(t, filepath.Join(t.TempDir(), "cache.db"), "")

	started := time.Now()
	require.False(t, node.IsReady())
	require.Contains(t, node.DisplayType(), "Connecting")
	_, err = n.load(node, 100*time.Millisecond)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(started), 5*time.Second)
}

func TestWARPRegistersOnceItCan(t *testing.T) {
	n := newWARPNetwork(t)
	cache := filepath.Join(t.TempDir(), "cache.db")
	node := n.node(t, cache, "")
	time.Sleep(500 * time.Millisecond) // nobody listens there yet
	n.comesUp(t)
	n.requireTunnel(t, node)
	require.True(t, node.IsReady(), "it works, whoever has found out")
	require.NotContains(t, node.DisplayType(), "Connecting")
	require.EqualValues(t, 1, n.registrations.Load())
}

func TestWARPRegistersOnlyOnce(t *testing.T) {
	n := newWARPNetwork(t)
	n.comesUp(t)
	cache := filepath.Join(t.TempDir(), "cache.db")
	for range 2 {
		t.Run("start", func(t *testing.T) { n.requireTunnel(t, n.node(t, cache, "")) })
	}
	require.EqualValues(t, 1, n.registrations.Load())
}

// A registration that lacks something used to end the whole program.
func TestWARPWithAnIncompleteRegistration(t *testing.T) {
	n := newWARPNetwork(t)
	n.comesUp(t)
	cache := filepath.Join(t.TempDir(), "cache.db")

	t.Run("saved", func(t *testing.T) {
		ctx := include.Context(context.Background())
		instance := start(t, ctx, fmt.Sprintf(`{"log":{"disabled":true},"experimental":{"cache_file":{"enabled":true,"path":%q,"store_warp_config":true}}}`, cache))
		file := service.FromContext[adapter.CacheFile](ctx)
		require.NoError(t, file.SaveBinary("warp", &adapter.SavedBinary{Content: []byte(`{"private_key":"` + clientPrivate + `"}`)}))
		instance.Close()
		n.requireTunnel(t, n.node(t, cache, ""))
		require.EqualValues(t, 1, n.registrations.Load(), "it is replaced")
	})
	t.Run("without a port", func(t *testing.T) {
		node := n.node(t, filepath.Join(t.TempDir(), "cache.db"), fmt.Sprintf(`,"private_key":%q,"server_port":%d,
			"interface":{"addresses":{"v4":"10.9.0.2"}},"peers":[{"public_key":%q,"endpoint":{"host":"127.0.0.1"}}]`,
			clientPrivate, n.server, publicKey(serverPrivate)))
		n.requireTunnel(t, node)
	})
	for name, registration := range map[string]string{
		"without a peer":     `"interface":{"addresses":{"v4":"10.9.0.2","v6":"fd00::2"}}`,
		"without an address": `"peers":[{"public_key":"` + publicKey(serverPrivate) + `","endpoint":{"host":"127.0.0.1:1","ports":[1]}}]`,
		"with a bad address": `"interface":{"addresses":{"v4":"10.9.0"}},"peers":[{"public_key":"` + publicKey(serverPrivate) + `","endpoint":{"host":"127.0.0.1:1","ports":[1]}}]`,
	} {
		t.Run(name, func(t *testing.T) {
			node := n.node(t, filepath.Join(t.TempDir(), "cache.db"), `,"private_key":"`+clientPrivate+`",`+registration)
			_, err := n.load(node, 5*time.Second)
			require.ErrorContains(t, err, "endpoint not initialized")
			require.False(t, node.IsReady())
		})
	}
	require.EqualValues(t, 1, n.registrations.Load(), "what the profile says is not replaced")
}
