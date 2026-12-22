//go:build with_utls && with_quic

package xhttp_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	Xbadoption "github.com/sagernet/sing-box/common/xray/json/badoption"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	xhttp "github.com/sagernet/sing-box/transport/v2rayxhttp"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"

	"github.com/stretchr/testify/require"
)

// ways are the ones a connection can take. Without an ALPN there is no TLS.
var ways = []struct{ mode, alpn string }{
	{"stream-one", "h2"},
	{"stream-up", "h2"},
	{"packet-up", "h2"},
	{"packet-up", "http/1.1"},
	{"packet-up", ""},
	{"stream-one", "h3"},
	{"stream-up", "h3"},
	{"packet-up", "h3"},
}

type echoHandler struct{}

func (echoHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		_, err := io.Copy(conn, conn)
		conn.Close()
		if onClose != nil {
			onClose(err)
		}
	}()
}

// openDialer counts the connections it made and the ones that are still open.
type openDialer struct {
	N.Dialer
	access sync.Mutex
	made   int
	open   int
}

func (d *openDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	d.access.Lock()
	d.made++
	d.open++
	d.access.Unlock()
	return &countedConn{Conn: conn, dialer: d}, nil
}

func (d *openDialer) counts() (made, open int) {
	d.access.Lock()
	defer d.access.Unlock()
	return d.made, d.open
}

type countedConn struct {
	net.Conn
	dialer *openDialer
	once   sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() {
		c.dialer.access.Lock()
		c.dialer.open--
		c.dialer.access.Unlock()
	})
	return c.Conn.Close()
}

// resetFirst passes TCP connections on to address, except that the first few
// are reset once they have sent something.
func resetFirst(t *testing.T, address string, count int) M.Socksaddr {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for n := 0; ; n++ {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if n < count {
					conn.Read(make([]byte, 1))
					conn.(*net.TCPConn).SetLinger(0)
					return
				}
				server, err := net.Dial("tcp", address)
				if err != nil {
					return
				}
				defer server.Close()
				go func() {
					io.Copy(server, conn)
					server.(*net.TCPConn).CloseWrite()
				}()
				io.Copy(conn, server)
			}()
		}
	}()
	return M.SocksaddrFromNet(listener.Addr())
}

func newTLSServer(t *testing.T, alpn ...string) tls.ServerConfig {
	t.Helper()
	tlsConfig, err := tls.NewServer(context.Background(), log.NewNOPFactory().NewLogger(""), option.InboundTLSOptions{
		Enabled: true, Insecure: true, ServerName: "www.example.com", ALPN: alpn,
	})
	require.NoError(t, err)
	require.NoError(t, tlsConfig.Start())
	t.Cleanup(func() { tlsConfig.Close() })
	return tlsConfig
}

func newXHTTPServer(t *testing.T, options option.V2RayXHTTPOptions, alpn string) string {
	t.Helper()
	return newHandledXHTTPServer(t, options, alpn, echoHandler{})
}

func newHandledXHTTPServer(t *testing.T, options option.V2RayXHTTPOptions, alpn string, handler adapter.V2RayServerTransportHandler) string {
	t.Helper()
	var tlsConfig tls.ServerConfig
	switch alpn {
	case "":
	case "h3":
		tlsConfig = newTLSServer(t, "h3")
	default:
		tlsConfig = newTLSServer(t, "h2", "http/1.1")
	}
	server, err := xhttp.NewServer(context.Background(), log.NewNOPFactory().NewLogger(""), options, tlsConfig, handler)
	require.NoError(t, err)
	t.Cleanup(func() { server.Close() })
	if alpn == "h3" {
		packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { packetConn.Close() })
		go server.ServePacket(packetConn)
		return packetConn.LocalAddr().String()
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go server.Serve(listener)
	return listener.Addr().String()
}

// newHandlerServer serves HTTP with a handler of the test's.
func newHandlerServer(t *testing.T, alpn string, handler http.HandlerFunc) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{Handler: handler, Protocols: protocols}
	if alpn != "" {
		listener = aTLS.NewListener(listener, newTLSServer(t, alpn))
	}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	return listener.Addr().String()
}

func newXHTTPClient(t *testing.T, dialer N.Dialer, server string, options option.V2RayXHTTPOptions, alpn string, mirage bool) adapter.V2RayClientTransport {
	t.Helper()
	var tlsConfig tls.Config
	if alpn != "" {
		var err error
		tlsConfig, err = tls.NewClient(context.Background(), log.NewNOPFactory().NewLogger(""), "www.example.com", option.OutboundTLSOptions{
			Enabled: true, Insecure: true, ServerName: "www.example.com", ALPN: badoption.Listable[string]{alpn}, Mirage: mirage, MirageAuto: mirage,
		})
		require.NoError(t, err)
	}
	client, err := xhttp.NewClient(context.Background(), dialer, M.ParseSocksaddr(server), options, tlsConfig)
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	return client
}

func withMode(mode string) option.V2RayXHTTPOptions {
	return option.V2RayXHTTPOptions{Mode: mode, V2RayXHTTPBaseOptions: option.V2RayXHTTPBaseOptions{Path: "/x"}}
}

func rangeOf(value int32) *Xbadoption.Range {
	return &Xbadoption.Range{From: value, To: value}
}

// echo sends size bytes and expects them back.
func echo(conn net.Conn, size int) error {
	sent := make([]byte, size)
	rand.Read(sent)
	written := make(chan error, 1)
	go func() {
		for rest := sent; len(rest) > 0; {
			length := min(len(rest), 1+len(rest)/7)
			n, err := conn.Write(rest[:length])
			if err == nil && n != length {
				err = fmt.Errorf("wrote %d of %d bytes", n, length)
			}
			if err != nil {
				written <- err
				return
			}
			rest = rest[length:]
		}
		written <- nil
	}()
	received := make([]byte, size)
	read := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(conn, received)
		if err == nil && !bytes.Equal(sent, received) {
			err = fmt.Errorf("received something else than was sent")
		}
		read <- err
	}()
	timeout := time.After(20 * time.Second)
	for range 2 {
		select {
		case err := <-written:
			if err != nil {
				return fmt.Errorf("write: %w", err)
			}
		case err := <-read:
			if err != nil {
				return fmt.Errorf("read: %w", err)
			}
		case <-timeout:
			return fmt.Errorf("no answer")
		}
	}
	return nil
}

func requireOpen(t *testing.T, dialer *openDialer, expected int) {
	t.Helper()
	require.Eventually(t, func() bool {
		_, open := dialer.counts()
		return open == expected
	}, 3*time.Second, 10*time.Millisecond, "connections left open")
}

func TestXHTTPCarriesDataWhenAHelloWasDropped(t *testing.T) {
	t.Parallel()
	for _, way := range ways {
		if way.alpn == "" || way.alpn == "h3" {
			continue
		}
		t.Run(way.mode+" "+way.alpn, func(t *testing.T) {
			t.Parallel()
			address := resetFirst(t, newXHTTPServer(t, withMode(way.mode), way.alpn), 1)
			client := newXHTTPClient(t, N.SystemDialer, address.String(), withMode(way.mode), way.alpn, true)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, err := client.DialContext(ctx)
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, echo(conn, 4))
		})
	}
}

// A handshake that failed left its connection open.
func TestXHTTPClosesAConnectionWhoseHandshakeFailed(t *testing.T) {
	t.Parallel()
	dialer := &openDialer{Dialer: N.SystemDialer}
	client := newXHTTPClient(t, dialer, resetFirst(t, "", 100).String(), withMode("stream-one"), "h2", false)
	for range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := client.DialContext(ctx)
		cancel()
		require.Error(t, err)
		require.NotErrorIs(t, err, context.DeadlineExceeded)
	}
	made, _ := dialer.counts()
	require.GreaterOrEqual(t, made, 3)
	requireOpen(t, dialer, 0)
}

// The context is the dial's. A multiplexer or a DNS transport cancels it once it
// has the connection it is going to keep.
func TestXHTTPConnectionsOutliveTheDial(t *testing.T) {
	t.Parallel()
	for _, way := range ways {
		t.Run(way.mode+" "+way.alpn, func(t *testing.T) {
			t.Parallel()
			client := newXHTTPClient(t, N.SystemDialer, newXHTTPServer(t, withMode(way.mode), way.alpn), withMode(way.mode), way.alpn, false)
			var group sync.WaitGroup
			errs := make(chan error, 4)
			for range cap(errs) {
				group.Go(func() {
					ctx, cancel := context.WithCancel(context.Background())
					conn, err := client.DialContext(ctx)
					cancel()
					if err != nil {
						errs <- err
						return
					}
					defer conn.Close()
					errs <- echo(conn, 512<<10)
				})
			}
			group.Wait()
			for range cap(errs) {
				require.NoError(t, <-errs)
			}
		})
	}
}

// The connections of the network that was left kept being used until the pings
// on them gave up.
func TestXHTTPLeavesItsConnectionsWhenTheNetworkChanges(t *testing.T) {
	t.Parallel()
	for _, way := range ways {
		t.Run(way.mode+" "+way.alpn, func(t *testing.T) {
			t.Parallel()
			options := withMode(way.mode)
			// Every connection here goes over ones of its own, and those of the
			// first are out of use for others once the second is made.
			options.Xmux = &option.V2RayXHTTPXmuxOptions{CMaxReuseTimes: *rangeOf(1)}
			dialer := &openDialer{Dialer: N.SystemDialer}
			client := newXHTTPClient(t, dialer, newXHTTPServer(t, withMode(way.mode), way.alpn), options, way.alpn, false)
			var conns []net.Conn
			for range 2 {
				conn, err := client.DialContext(context.Background())
				require.NoError(t, err)
				defer conn.Close()
				require.NoError(t, echo(conn, 4))
				conns = append(conns, conn)
			}
			before, _ := dialer.counts()
			require.NoError(t, client.Close())
			for _, conn := range conns {
				_, err := conn.Read(make([]byte, 1))
				require.Error(t, err)
				conn.Close()
			}
			requireOpen(t, dialer, 0)

			conn, err := client.DialContext(context.Background())
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, echo(conn, 4))
			after, _ := dialer.counts()
			require.Greater(t, after, before)
		})
	}
}

func TestXHTTPClosesIdleConnections(t *testing.T) {
	t.Parallel()
	for _, way := range ways {
		t.Run(way.mode+" "+way.alpn, func(t *testing.T) {
			t.Parallel()
			dialer := &openDialer{Dialer: N.SystemDialer}
			client := newXHTTPClient(t, dialer, newXHTTPServer(t, withMode(way.mode), way.alpn), withMode(way.mode), way.alpn, false)
			client.(adapter.IdleConnectionKeeper).SetKeepIdleConnections(false)
			use := func(ctx context.Context) {
				conn, err := client.DialContext(ctx)
				require.NoError(t, err)
				require.NoError(t, echo(conn, 4))
				_, err = conn.Write([]byte("the last words"))
				require.NoError(t, err)
				require.NoError(t, conn.Close())
			}
			// The URL test keeps the session for its second measurement.
			use(adapter.ContextWithKeepSession(context.Background()))
			time.Sleep(200 * time.Millisecond)
			_, open := dialer.counts()
			require.NotZero(t, open)
			made, _ := dialer.counts()
			use(context.Background())
			requireOpen(t, dialer, 0)
			if client.(adapter.V2RayMultiplexClientTransport).MultiplexEnabled() {
				madeAfter, _ := dialer.counts()
				require.Equal(t, made, madeAfter)
			}
		})
	}
}

// An upload the server refused was lost without a word: the connection went on
// waiting for the answer to it.
func TestXHTTPEndsWhenAnUploadIsRefused(t *testing.T) {
	t.Parallel()
	for _, way := range ways {
		if way.alpn == "h3" || way.mode == "stream-one" {
			continue
		}
		t.Run(way.mode+" "+way.alpn, func(t *testing.T) {
			t.Parallel()
			address := newHandlerServer(t, way.alpn, func(writer http.ResponseWriter, request *http.Request) {
				if request.Method == http.MethodPost && !strings.HasSuffix(request.URL.Path, "/0") {
					http.Error(writer, "no", http.StatusBadGateway)
					return
				}
				if request.Method == http.MethodPost {
					io.Copy(io.Discard, request.Body)
					return
				}
				writer.WriteHeader(http.StatusOK)
				writer.Write([]byte("hi"))
				writer.(http.Flusher).Flush()
				<-request.Context().Done()
			})
			client := newXHTTPClient(t, N.SystemDialer, address, withMode(way.mode), way.alpn, false)
			conn, err := client.DialContext(context.Background())
			require.NoError(t, err)
			defer conn.Close()
			_, err = io.ReadFull(conn, make([]byte, 2))
			require.NoError(t, err)
			conn.Write([]byte("taken"))
			time.Sleep(100 * time.Millisecond)
			conn.Write([]byte("lost"))
			ended := make(chan error, 1)
			go func() {
				_, err := conn.Read(make([]byte, 1))
				ended <- err
			}()
			select {
			case err = <-ended:
				require.Error(t, err)
			case <-time.After(15 * time.Second):
				t.Fatal("the connection waits forever")
			}
		})
	}
}

// Nobody read the responses to uploads over HTTP/1.1. Once they had filled the
// window the server stopped, first writing them and then reading requests.
func TestXHTTPReadsTheResponsesToItsUploads(t *testing.T) {
	t.Parallel()
	options := withMode("packet-up")
	options.ScMinPostsIntervalMs = rangeOf(1)
	client := newXHTTPClient(t, smallWindow{N.SystemDialer}, newXHTTPServer(t, options, "http/1.1"), options, "http/1.1", false)
	conn, err := client.DialContext(context.Background())
	require.NoError(t, err)
	defer conn.Close()
	// Every response has about half a kilobyte of padding.
	for range 1500 {
		require.NoError(t, echo(conn, 1))
	}
}

type smallWindow struct{ N.Dialer }

func (d smallWindow) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err == nil {
		err = conn.(*net.TCPConn).SetReadBuffer(4096)
	}
	return conn, err
}

// While the first upload waited for its connection the next ones were sent, every
// one over a new connection: a burst of handshakes, and uploads out of order.
func TestXHTTPUploadsOverOneConnection(t *testing.T) {
	t.Parallel()
	for _, way := range ways {
		if way.mode != "packet-up" {
			continue
		}
		t.Run(way.mode+" "+way.alpn, func(t *testing.T) {
			t.Parallel()
			options := withMode(way.mode)
			options.ScMinPostsIntervalMs = rangeOf(1)
			dialer := &openDialer{Dialer: slowDialer{N.SystemDialer}}
			client := newXHTTPClient(t, dialer, newXHTTPServer(t, options, way.alpn), options, way.alpn, false)
			conn, err := client.DialContext(context.Background())
			require.NoError(t, err)
			defer conn.Close()
			for range 20 {
				_, err = conn.Write([]byte("x"))
				require.NoError(t, err)
				time.Sleep(10 * time.Millisecond)
			}
			_, err = io.ReadFull(conn, make([]byte, 20))
			require.NoError(t, err)
			expected := 1
			if way.alpn == "" || way.alpn == "http/1.1" {
				expected = 2 // the download has one to itself
			}
			made, _ := dialer.counts()
			require.Equal(t, expected, made)
		})
	}
}

type slowDialer struct{ N.Dialer }

func (d slowDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	time.Sleep(300 * time.Millisecond)
	return d.Dialer.DialContext(ctx, network, destination)
}

// The server answers an upload once it is taken. Those of other connections that
// had been written behind it waited for that, and their connections were ended.
func TestXHTTPIsNotHeldUpByAnotherConnection(t *testing.T) {
	t.Parallel()
	options := withMode("packet-up")
	options.ScMinPostsIntervalMs = rangeOf(1)
	client := newXHTTPClient(t, N.SystemDialer, newHandledXHTTPServer(t, options, "http/1.1", &stuckHandler{}), options, "http/1.1", false)
	stuck, err := client.DialContext(context.Background())
	require.NoError(t, err)
	defer stuck.Close()
	conn, err := client.DialContext(context.Background())
	require.NoError(t, err)
	defer conn.Close()
	for range 200 {
		stuck.Write([]byte("nobody reads this"))
		require.NoError(t, echo(conn, 4))
	}
}

// stuckHandler does nothing with its first connection.
type stuckHandler struct {
	echoHandler
	first atomic.Bool
}

func (h *stuckHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if h.first.CompareAndSwap(false, true) {
		return
	}
	h.echoHandler.NewConnectionEx(ctx, conn, source, destination, onClose)
}

// A server closes connections it has not heard from in a while. The upload that
// was written to one of them was lost.
func TestXHTTPSendsAnUploadAgainWhenItsConnectionWasClosed(t *testing.T) {
	t.Parallel()
	options := withMode("packet-up")
	dialer := &openDialer{Dialer: N.SystemDialer}
	address, closeUploads := closable(t, newXHTTPServer(t, options, ""))
	client := newXHTTPClient(t, dialer, address, options, "", false)
	conn, err := client.DialContext(context.Background())
	require.NoError(t, err)
	defer conn.Close()
	for range 20 {
		require.NoError(t, echo(conn, 4))
		closeUploads()
	}
	made, _ := dialer.counts()
	require.GreaterOrEqual(t, made, 20)
}

// closable passes connections on to address. The function it returns closes them,
// but for the first, which is the download.
func closable(t *testing.T, address string) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	var (
		access sync.Mutex
		conns  []net.Conn
	)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", address)
			if err != nil {
				conn.Close()
				return
			}
			access.Lock()
			conns = append(conns, conn)
			access.Unlock()
			go func() {
				io.Copy(conn, server)
				conn.Close()
			}()
			go func() {
				io.Copy(server, conn)
				server.Close()
			}()
		}
	}()
	return listener.Addr().String(), func() {
		access.Lock()
		defer access.Unlock()
		for _, conn := range conns[1:] {
			conn.Close()
		}
		conns = conns[:1]
	}
}

func TestXHTTPRefusesWhatItCannotDo(t *testing.T) {
	t.Parallel()
	small := withMode("packet-up")
	small.ScMaxEachPostBytes = rangeOf(1000)
	for _, options := range []option.V2RayXHTTPOptions{withMode("stream-down"), small} {
		_, err := xhttp.NewClient(context.Background(), N.SystemDialer, M.ParseSocksaddr("127.0.0.1:1"), options, nil)
		require.Error(t, err)
	}
}
