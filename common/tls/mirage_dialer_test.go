//go:build with_utls

package tls

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// mirageWire is the network between the dialer and a TLS server. It reads each
// ClientHello whole, record by record, and does with the n-th connection what
// rule says.
type mirageWire struct {
	listener net.Listener
	backend  func(conn net.Conn)
	rule     func(n int, firstRecord int) wireAction

	access sync.Mutex
	hellos []int // the length of the first record of each connection
	closed []chan struct{}
}

type wireAction int

const (
	wirePass wireAction = iota
	wireLate            // passes a moment after the silence limit
	wireSilence
	wireReset
	wireClose
	wireAlert
)

const (
	testSilence = 3 * time.Second // tf.mirageSilence
	testLate    = testSilence + 500*time.Millisecond
)

func newMirageWire(t *testing.T, backend func(net.Conn), rule func(n int, firstRecord int) wireAction) *mirageWire {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	wire := &mirageWire{listener: listener, backend: backend, rule: rule}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go wire.handle(conn)
		}
	}()
	return wire
}

func (w *mirageWire) handle(conn net.Conn) {
	defer conn.Close()
	stream, first := readHello(conn)
	if first == 0 {
		return
	}
	closed := make(chan struct{})
	w.access.Lock()
	n := len(w.hellos)
	w.hellos = append(w.hellos, first)
	w.closed = append(w.closed, closed)
	w.access.Unlock()
	switch w.rule(n, first) {
	case wireReset:
		conn.(*net.TCPConn).SetLinger(0)
		close(closed)
		return
	case wireClose:
		close(closed)
		return
	case wireAlert:
		conn.Write([]byte{21, 3, 3, 0, 2, 2, 50})
		close(closed)
		return
	case wireSilence:
		io.Copy(io.Discard, conn)
		close(closed)
		return
	case wireLate:
		time.Sleep(testLate)
	}
	near, far := net.Pipe()
	go w.backend(far)
	go near.Write(stream)
	go func() {
		io.Copy(conn, near)
		conn.Close()
	}()
	buffer := make([]byte, 4096)
	for {
		n, err := conn.Read(buffer)
		if err != nil {
			break
		}
		if _, err = near.Write(buffer[:n]); err != nil {
			break
		}
	}
	near.Close()
	close(closed)
}

// readHello returns the bytes of a whole ClientHello and the length of the
// first record it came in.
func readHello(conn net.Conn) (stream []byte, first int) {
	var handshake []byte
	for {
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			return nil, 0
		}
		payload := make([]byte, binary.BigEndian.Uint16(header[3:]))
		if _, err := io.ReadFull(conn, payload); err != nil {
			return nil, 0
		}
		if first == 0 {
			first = len(payload)
		}
		stream = append(append(stream, header...), payload...)
		handshake = append(handshake, payload...)
		if len(handshake) >= 4 && len(handshake) >= 4+(int(handshake[1])<<16|int(handshake[2])<<8|int(handshake[3])) {
			return stream, first
		}
	}
}

func (w *mirageWire) connections() []int {
	w.access.Lock()
	defer w.access.Unlock()
	return append([]int(nil), w.hellos...)
}

func (w *mirageWire) requireClosed(t *testing.T, n int) {
	t.Helper()
	w.access.Lock()
	require.Greater(t, len(w.closed), n)
	closed := w.closed[n]
	w.access.Unlock()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatalf("connection %d was left open", n)
	}
}

func echoAfterHandshake(conn net.Conn, handshake func(net.Conn) (net.Conn, error)) {
	defer conn.Close()
	tlsConn, err := handshake(conn)
	if err != nil {
		return
	}
	io.Copy(tlsConn, tlsConn)
}

func stdBackend(t *testing.T) func(net.Conn) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"www.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	config := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	return func(conn net.Conn) {
		echoAfterHandshake(conn, func(conn net.Conn) (net.Conn, error) {
			tlsConn := tls.Server(conn, config)
			return tlsConn, tlsConn.Handshake()
		})
	}
}

// realityBackend is a REALITY server whose borrowed site is a stdBackend.
func realityBackend(t *testing.T) (backend func(net.Conn), publicKey string) {
	t.Helper()
	site, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { site.Close() })
	serveSite := stdBackend(t)
	go func() {
		for {
			conn, err := site.Accept()
			if err != nil {
				return
			}
			go serveSite(conn)
		}
	}()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	address := M.SocksaddrFromNet(site.Addr())
	config, err := NewServer(context.Background(), log.NewNOPFactory().NewLogger(""), option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "www.example.com",
		Reality: &option.InboundRealityOptions{
			Enabled:    true,
			PrivateKey: base64.RawURLEncoding.EncodeToString(key.Bytes()),
			ShortID:    []string{"0123456789abcdef"},
			Handshake: option.InboundRealityHandshakeOptions{
				ServerOptions: option.ServerOptions{Server: address.AddrString(), ServerPort: address.Port},
			},
		},
	})
	require.NoError(t, err)
	return func(conn net.Conn) {
		echoAfterHandshake(conn, func(conn net.Conn) (net.Conn, error) {
			return ServerHandshake(context.Background(), conn, config)
		})
	}, base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
}

// watchedDialer keeps the context of every connection it makes.
type watchedDialer struct {
	N.Dialer
	access   sync.Mutex
	contexts []context.Context
}

func (d *watchedDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.access.Lock()
	d.contexts = append(d.contexts, ctx)
	d.access.Unlock()
	return d.Dialer.DialContext(ctx, network, destination)
}

func (d *watchedDialer) context(t *testing.T, n int) context.Context {
	t.Helper()
	d.access.Lock()
	defer d.access.Unlock()
	require.Greater(t, len(d.contexts), n)
	return d.contexts[n]
}

var testShapes atomic.Int32

// newMirageDialer returns a dialer with adaptive Mirage and the length of the
// first record it starts with. What a shape's success teaches is shared by every
// server that starts from the same configured shape, so each dialer gets one
// that no other has.
func newMirageDialer(t *testing.T, options option.OutboundTLSOptions) (dialer Dialer, offset int, watched *watchedDialer) {
	t.Helper()
	n := int(testShapes.Add(1))
	options.Mirage = true
	options.MirageAuto = true
	options.MirageOffset = 20 + n%60
	options.MirageRecords = 2 + n/60
	watched = &watchedDialer{Dialer: N.SystemDialer}
	return NewDialer(watched, newTestClient(t, options)), options.MirageOffset, watched
}

func (w *mirageWire) address() M.Socksaddr {
	return M.SocksaddrFromNet(w.listener.Addr())
}

func requireEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := conn.Write([]byte("ping"))
	require.NoError(t, err)
	answer := make([]byte, 4)
	_, err = io.ReadFull(conn, answer)
	require.NoError(t, err)
	require.Equal(t, "ping", string(answer))
}

func onlyFirst(action wireAction) func(int, int) wireAction {
	return func(n int, _ int) wireAction {
		if n == 0 {
			return action
		}
		return wirePass
	}
}

func TestMirageDialMakesASecondConnection(t *testing.T) {
	t.Parallel()
	uTLS := &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"}
	reality, publicKey := realityBackend(t)
	for _, tc := range []struct {
		name    string
		backend func(net.Conn)
		options option.OutboundTLSOptions
	}{
		{"std", stdBackend(t), option.OutboundTLSOptions{Insecure: true}},
		{"utls", stdBackend(t), option.OutboundTLSOptions{Insecure: true, UTLS: uTLS}},
		{"reality", reality, option.OutboundTLSOptions{UTLS: uTLS, Reality: &option.OutboundRealityOptions{Enabled: true, PublicKey: publicKey, ShortID: "0123456789abcdef"}}},
	} {
		for _, drop := range []struct {
			name   string
			action wireAction
			within time.Duration
		}{
			{"silence", wireSilence, testSilence + time.Second},
			{"reset", wireReset, time.Second},
			{"close", wireClose, time.Second},
			{"alert", wireAlert, time.Second},
		} {
			t.Run(tc.name+"/"+drop.name, func(t *testing.T) {
				t.Parallel()
				wire := newMirageWire(t, tc.backend, onlyFirst(drop.action))
				dialer, offset, watched := newMirageDialer(t, tc.options)
				started := time.Now()
				conn, err := dialer.DialTLSContext(context.Background(), wire.address())
				require.NoError(t, err)
				defer conn.Close()
				require.Less(t, time.Since(started), drop.within)
				requireEcho(t, conn)
				require.Equal(t, []int{offset, 5}, wire.connections(), "the second goes out in the next shape")
				wire.requireClosed(t, 0)
				require.NoError(t, watched.context(t, 1).Err(), "the connection may be tied to its context")
			})
		}
	}
}

func TestMirageDialTakesALateAnswer(t *testing.T) {
	t.Parallel()
	wire := newMirageWire(t, stdBackend(t), func(n int, _ int) wireAction {
		return []wireAction{wireLate, wireSilence, wirePass}[n]
	})
	dialer, offset, watched := newMirageDialer(t, option.OutboundTLSOptions{Insecure: true})
	started := time.Now()
	conn, err := dialer.DialTLSContext(context.Background(), wire.address())
	require.NoError(t, err)
	defer conn.Close()
	require.Less(t, time.Since(started), testLate+time.Second)
	requireEcho(t, conn)
	require.Equal(t, []int{offset, 5}, wire.connections())
	wire.requireClosed(t, 1)
	require.Error(t, watched.context(t, 1).Err())

	// The shape that was only slow is still the server's.
	next, err := dialer.DialTLSContext(context.Background(), wire.address())
	require.NoError(t, err)
	defer next.Close()
	require.Equal(t, []int{offset, 5, offset}, wire.connections())
}

func TestMirageDialMakesOneMoreConnectionAndNoOther(t *testing.T) {
	t.Parallel()
	wire := newMirageWire(t, stdBackend(t), func(int, int) wireAction { return wireReset })
	dialer, _, _ := newMirageDialer(t, option.OutboundTLSOptions{Insecure: true})
	_, err := dialer.DialTLSContext(context.Background(), wire.address())
	require.Error(t, err)
	require.Len(t, wire.connections(), 2)
}

// The second connection failed by itself: the first is all that is left, and its
// answer still counts.
func TestMirageDialOutlivesItsSecondConnection(t *testing.T) {
	t.Parallel()
	wire := newMirageWire(t, stdBackend(t), func(n int, _ int) wireAction {
		return []wireAction{wireLate, wireReset}[n]
	})
	dialer, _, _ := newMirageDialer(t, option.OutboundTLSOptions{Insecure: true})
	conn, err := dialer.DialTLSContext(context.Background(), wire.address())
	require.NoError(t, err)
	defer conn.Close()
	requireEcho(t, conn)
	require.Len(t, wire.connections(), 2)
}

func TestMirageDialEndsWithItsContext(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		patience    time.Duration
		connections int
	}{
		{"before the silence limit", time.Second, 1},
		{"with both connections waiting", testLate, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			wire := newMirageWire(t, stdBackend(t), func(int, int) wireAction { return wireSilence })
			dialer, _, _ := newMirageDialer(t, option.OutboundTLSOptions{Insecure: true})
			ctx, cancel := context.WithTimeout(context.Background(), tc.patience)
			defer cancel()
			started := time.Now()
			_, err := dialer.DialTLSContext(ctx, wire.address())
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Less(t, time.Since(started), tc.patience+500*time.Millisecond)
			for n := range tc.connections {
				wire.requireClosed(t, n)
			}
			time.Sleep(testLate - tc.patience)
			require.Len(t, wire.connections(), tc.connections, "none is made for a caller that has left")
		})
	}
}

// The server took the hello and the handshake failed for a reason of its own.
// Another shape changes nothing about that.
func TestMirageDialLeavesOtherFailuresAlone(t *testing.T) {
	t.Parallel()
	t.Run("at once", func(t *testing.T) {
		t.Parallel()
		wire := newMirageWire(t, stdBackend(t), func(int, int) wireAction { return wirePass })
		dialer, _, _ := newMirageDialer(t, option.OutboundTLSOptions{})
		_, err := dialer.DialTLSContext(context.Background(), wire.address())
		require.ErrorAs(t, err, new(*tls.CertificateVerificationError))
		require.Len(t, wire.connections(), 1)
	})
	t.Run("on the second connection", func(t *testing.T) {
		t.Parallel()
		wire := newMirageWire(t, stdBackend(t), onlyFirst(wireSilence))
		dialer, _, _ := newMirageDialer(t, option.OutboundTLSOptions{})
		started := time.Now()
		_, err := dialer.DialTLSContext(context.Background(), wire.address())
		require.ErrorAs(t, err, new(*tls.CertificateVerificationError))
		require.Less(t, time.Since(started), testSilence+time.Second)
		wire.requireClosed(t, 0)
		require.Len(t, wire.connections(), 2)
	})
}

func TestOnlyAdaptiveMirageMakesASecondConnection(t *testing.T) {
	t.Parallel()
	for _, options := range []option.OutboundTLSOptions{
		{Insecure: true},
		{Insecure: true, Mirage: true},
		{Insecure: true, RecordFragment: true},
	} {
		wire := newMirageWire(t, stdBackend(t), func(int, int) wireAction { return wireReset })
		_, err := NewDialer(N.SystemDialer, newTestClient(t, options)).DialTLSContext(context.Background(), wire.address())
		require.Error(t, err)
		require.Len(t, wire.connections(), 1)
	}
}
