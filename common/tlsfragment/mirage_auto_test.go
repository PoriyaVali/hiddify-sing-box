package tf

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func defaultShape() MirageShape { return mirageAutoCandidates[0] }

func indexOf(t *testing.T, book *MirageBook, shape MirageShape) int {
	t.Helper()
	for i, candidate := range book.candidates {
		if candidate == shape {
			return i
		}
	}
	t.Fatalf("%v is not a candidate", shape)
	return -1
}

func TestMirageBookRotatesAndRemembers(t *testing.T) {
	t.Parallel()
	book := newMirageBook(defaultShape())
	require.Len(t, book.candidates, len(mirageAutoCandidates))
	require.Equal(t, MirageShape{Off: true}, book.candidates[len(book.candidates)-1], "untouched is the last resort")

	// An unproven shape goes at its first failure.
	require.Equal(t, 0, book.pick("a"))
	book.report("a", 0, false)
	require.Equal(t, book.candidates[1], book.Current("a"))

	// A proven one needs two in a row; a success in between resets the count.
	require.Equal(t, 1, book.pick("a"))
	book.report("a", 1, true)
	book.report("a", 1, false)
	require.Equal(t, book.candidates[1], book.Current("a"))
	book.report("a", 1, true)
	book.report("a", 1, false)
	require.Equal(t, book.candidates[1], book.Current("a"))
	book.report("a", 1, false)
	require.Equal(t, book.candidates[2], book.Current("a"))

	// A server seen afterwards starts where the last success was.
	require.Equal(t, 1, book.pick("b"))
}

func TestMirageBookLogsWhatItLearns(t *testing.T) {
	type line struct {
		level mirageLevel
		text  string
	}
	var mu sync.Mutex
	var lines []line
	previous := mirageLog
	mirageLog = func(level mirageLevel, message string) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, line{level, message})
	}
	t.Cleanup(func() { mirageLog = previous })

	book := newMirageBook(defaultShape())
	first, second := book.candidates[0], book.candidates[1]

	// An unproven shape dropped at its first failure: a warning naming both.
	book.pick("srv|192.0.2.1:443")
	book.report("srv|192.0.2.1:443", 0, false)
	// The next shape gets through: said once, at the level apps log at.
	book.pick("srv|192.0.2.1:443")
	book.report("srv|192.0.2.1:443", 1, true)
	book.report("srv|192.0.2.1:443", 1, true)
	// One failure of a proven shape is below the limit: debug only.
	book.report("srv|192.0.2.1:443", 1, false)
	// A stale verdict about a shape it left says nothing.
	book.report("srv|192.0.2.1:443", 0, false)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []line{
		{mirageLevelWarn, fmt.Sprintf("[Mirage] srv|192.0.2.1:443: %s dropped after 1 failure(s); next: %s", first, second)},
		{mirageLevelWarn, fmt.Sprintf("[Mirage] srv|192.0.2.1:443: %s gets through", second)},
		{mirageLevelDebug, fmt.Sprintf("[Mirage] srv|192.0.2.1:443: %s failed (1 of 2)", second)},
	}, lines)
}

func TestMirageVerdictsGoToEveryRunningLog(t *testing.T) {
	// Not parallel: the sinks are the process's.
	first, second := &recordingLogger{}, &recordingLogger{}
	removeFirst := AddMirageLogger(first)
	removeSecond := AddMirageLogger(second)
	t.Cleanup(removeFirst)
	t.Cleanup(removeSecond)

	book := newMirageBook(defaultShape())
	book.pick("srv")
	book.report("srv", 0, false)
	require.Len(t, first.warnings, 1)
	require.Len(t, second.warnings, 1)

	// A box closing takes only its own log away; removing twice is harmless.
	removeFirst()
	removeFirst()
	book.pick("other")
	book.report("other", 0, false)
	require.Len(t, first.warnings, 1)
	require.Len(t, second.warnings, 2)

	removeSecond()
	book.pick("third")
	book.report("third", 0, false)
	require.Len(t, second.warnings, 2, "with no box running, verdicts are discarded")
	require.NotPanics(t, func() { AddMirageLogger(nil)() })
}

type recordingLogger struct {
	mu       sync.Mutex
	warnings []string
}

func (l *recordingLogger) Trace(...any) {}
func (l *recordingLogger) Debug(...any) {}
func (l *recordingLogger) Info(...any)  {}
func (l *recordingLogger) Warn(args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.warnings = append(l.warnings, fmt.Sprint(args...))
}
func (l *recordingLogger) Error(...any) {}
func (l *recordingLogger) Fatal(...any) {}
func (l *recordingLogger) Panic(...any) {}

func TestMirageBookIgnoresVerdictsAboutAShapeItLeft(t *testing.T) {
	t.Parallel()
	book := newMirageBook(defaultShape())
	// Three connections opened together, all with shape 0, all fail.
	for range 3 {
		require.Equal(t, 0, book.pick("a"))
	}
	for range 3 {
		book.report("a", 0, false)
	}
	require.Equal(t, book.candidates[1], book.Current("a"), "one burst must move the server one step, not three")
}

// A failure is taken back by a success of the same shape, whichever comes last:
// an answer slower than the silence limit, or one lost connection out of
// several opened together.
func TestMirageBookTakesAFailureBack(t *testing.T) {
	t.Parallel()
	book := newMirageBook(defaultShape())
	require.Equal(t, 0, book.pick("a"))
	book.report("a", 0, false)
	require.Equal(t, book.candidates[1], book.Current("a"))
	book.report("a", 0, true)
	require.Equal(t, defaultShape(), book.Current("a"))
	book.report("a", 0, false)
	require.Equal(t, defaultShape(), book.Current("a"), "it is a proven shape now")

	// Not once another shape has worked: that one is as good.
	book.report("a", 0, false)
	book.report("a", 1, true)
	book.report("a", 0, true)
	require.Equal(t, book.candidates[1], book.Current("a"))
}

// A server that does not take a ClientHello in several records answers each
// with an alert and ends on the untouched one. Others must not start there: it
// shows the name, and nothing says that their network needs it.
func TestMirageBookKeepsARefusalToItsServer(t *testing.T) {
	t.Parallel()
	book := newMirageBook(defaultShape())
	off := indexOf(t, book, MirageShape{Off: true})
	for index := book.pick("a"); index != off; index = book.pick("a") {
		book.refuse("a", index)
	}
	book.report("a", off, true)
	require.Equal(t, MirageShape{Off: true}, book.Current("a"))
	require.Equal(t, 0, book.pick("b"))

	// The network dropping every cut hello is another matter.
	for index := book.pick("b"); index != off; index = book.pick("b") {
		book.report("b", index, false)
	}
	book.report("b", off, true)
	require.Equal(t, off, book.pick("c"))
}

func TestMirageAnswer(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		first   []byte
		verdict mirageVerdict
	}{
		"server hello":                 {[]byte{22, 3, 3, 0, 122, 2, 0, 0, 118}, mirageThrough},
		"the first byte of one":        {[]byte{22}, mirageThrough},
		"warning before a hello":       {[]byte{21, 3, 3, 0, 2, 1, 112}, mirageThrough},
		"fatal alert":                  {[]byte{21, 3, 3, 0, 2, 2, 50}, mirageRefused},
		"a page put in by the network": {[]byte("HTTP/1.1 403 Forbidden\r\n"), mirageDropped},
	} {
		require.Equal(t, test.verdict, mirageAnswer(test.first), name)
	}
}

// Both cores have callers that close a connection after five seconds, counted
// from before the dial: mihomo's tunnel and the outbound monitor's URL test. A
// silence limit they never reach is no limit.
func TestMirageSilenceIsShorterThanItsCallersPatience(t *testing.T) {
	t.Parallel()
	require.LessOrEqual(t, mirageSilence+2*time.Second, 5*time.Second)
}

func TestMirageBookNeverRunsOut(t *testing.T) {
	t.Parallel()
	book := newMirageBook(defaultShape())
	seen := map[MirageShape]bool{}
	for i := 0; i < 2*len(book.candidates); i++ {
		index := book.pick("a")
		seen[book.candidates[index]] = true
		book.report("a", index, false)
	}
	require.Len(t, seen, len(book.candidates), "every candidate, untouched included, gets its turn")
	require.Equal(t, 0, book.pick("a"), "after the last candidate the cycle starts again")
}

func TestMirageBookPutsAConfiguredShapeFirst(t *testing.T) {
	t.Parallel()
	custom := newMirageBook(MirageShape{Offset: 64, Records: 2})
	require.Equal(t, MirageShape{Offset: 64, Records: 2}, custom.candidates[0])
	require.Len(t, custom.candidates, len(mirageAutoCandidates)+1)

	known := newMirageBook(MirageShape{Offset: 5, Records: 3})
	require.Equal(t, MirageShape{Offset: 5, Records: 3}, known.candidates[0])
	require.Len(t, known.candidates, len(mirageAutoCandidates), "a candidate is moved, not duplicated")

	require.Same(t, MirageAutoBook(5, 2, false), MirageAutoBook(0, 0, false), "zero values mean the default shape")
}

func TestMirageBookStaysBounded(t *testing.T) {
	t.Parallel()
	book := newMirageBook(defaultShape())
	for i := range mirageBookMaxEntries + 10 {
		book.pick(string(rune(i)))
	}
	require.LessOrEqual(t, len(book.entries), mirageBookMaxEntries)
}

// censor is a TCP proxy in front of a real TLS server. It reads the whole
// first ClientHello, keeping its TLS record boundaries, and either forwards
// the connection, resets it, or goes silent - the three things the carriers
// measured in 2026 do. It can also forward it late, or refuse it in the name of
// the server.
type censorVerdict int

const (
	censorPass censorVerdict = iota
	censorReset
	censorSilence
	censorLate
	censorAlert
)

const censorDelay = 500 * time.Millisecond

type censor struct {
	listener net.Listener
	backend  string
	rule     func(firstRecord []byte, records int) censorVerdict
	wg       sync.WaitGroup
	mu       sync.Mutex
	held     []net.Conn
}

func newCensor(t *testing.T, backend string, rule func([]byte, int) censorVerdict) *censor {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	c := &censor{listener: listener, backend: backend, rule: rule}
	c.wg.Add(1)
	go c.serve()
	t.Cleanup(func() {
		listener.Close()
		c.mu.Lock()
		for _, conn := range c.held {
			conn.Close()
		}
		c.mu.Unlock()
		c.wg.Wait()
	})
	return c
}

func (c *censor) serve() {
	defer c.wg.Done()
	for {
		conn, err := c.listener.Accept()
		if err != nil {
			return
		}
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			c.handle(conn)
		}()
	}
}

func (c *censor) handle(conn net.Conn) {
	var stream []byte
	var first []byte
	records := 0
	want := -1
	have := 0
	buf := make([]byte, 4096)
	for want < 0 || have < want {
		n, err := conn.Read(buf)
		if err != nil {
			conn.Close()
			return
		}
		stream = append(stream, buf[:n]...)
		// Re-walk the records collected so far. The handshake header can
		// itself be split across records (a first record of one byte).
		records, have, first = 0, 0, nil
		var handshake []byte
		for rest := stream; len(rest) >= 5; {
			size := int(binary.BigEndian.Uint16(rest[3:5]))
			if len(rest) < 5+size {
				break
			}
			payload := rest[5 : 5+size]
			if records == 0 {
				first = payload
			}
			handshake = append(handshake, payload...)
			records++
			have += size
			rest = rest[5+size:]
		}
		if len(handshake) >= 4 {
			want = 4 + (int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3]))
		}
	}
	switch c.rule(first, records) {
	case censorReset:
		if tcp, ok := conn.(*net.TCPConn); ok {
			tcp.SetLinger(0)
		}
		conn.Close()
		return
	case censorSilence:
		c.mu.Lock()
		c.held = append(c.held, conn)
		c.mu.Unlock()
		return
	case censorLate:
		time.Sleep(censorDelay)
	case censorAlert:
		conn.Write([]byte{21, 3, 3, 0, 2, 2, 50})
		conn.Close()
		return
	}
	backend, err := net.Dial("tcp", c.backend)
	if err != nil {
		conn.Close()
		return
	}
	backend.Write(stream)
	go func() {
		io.Copy(backend, conn)
		backend.Close()
	}()
	io.Copy(conn, backend)
	conn.Close()
}

func tlsBackend(t *testing.T) string {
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
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.(*tls.Conn).Handshake()
				io.Copy(io.Discard, conn)
			}()
		}
	}()
	return listener.Addr().String()
}

// handshakes runs n TLS handshakes in a row through the censor, as a user's
// connections would, and reports which ones completed.
func handshakes(t *testing.T, book *MirageBook, address string, n int, timeout time.Duration) []bool {
	t.Helper()
	results := make([]bool, n)
	for i := range n {
		raw, err := net.Dial("tcp", address)
		require.NoError(t, err)
		conn := NewAdaptiveMirageConn(raw, book, "www.example.com")
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		client := tls.Client(conn, &tls.Config{ServerName: "www.example.com", InsecureSkipVerify: true})
		results[i] = client.HandshakeContext(ctx) == nil
		cancel()
		client.Close()
	}
	return results
}

func testBook(silence time.Duration) *MirageBook {
	book := newMirageBook(defaultShape())
	book.silence = silence
	return book
}

func TestAdaptiveMirageKeepsAWorkingShape(t *testing.T) {
	t.Parallel()
	address := newCensor(t, tlsBackend(t), func([]byte, int) censorVerdict { return censorPass }).listener.Addr().String()
	book := testBook(time.Second)
	require.Equal(t, []bool{true, true, true}, handshakes(t, book, address, 3, 3*time.Second))
	require.Equal(t, defaultShape(), book.Current("www.example.com|"+address))
}

// Irancell-style: the censor resets any hello whose first record shows the
// name. The untouched hello is the only casualty, and it is left in one step.
func TestAdaptiveMirageLeavesAResetShape(t *testing.T) {
	t.Parallel()
	address := newCensor(t, tlsBackend(t), func(first []byte, _ int) censorVerdict {
		if bytes.Contains(first, []byte("www.example.com")) {
			return censorReset
		}
		return censorPass
	}).listener.Addr().String()
	book := testBook(time.Second)
	key := "www.example.com|" + address
	// Walk the server to the untouched hello, the one this censor resets.
	off := indexOf(t, book, MirageShape{Off: true})
	for book.pick(key) != off {
		book.report(key, book.pick(key), false)
	}
	require.Equal(t, []bool{false, true, true}, handshakes(t, book, address, 3, 3*time.Second))
	require.Equal(t, defaultShape(), book.Current(key), "after the untouched hello the cycle wraps to the first shape")
}

// A censor that has learned the default shape (first record of exactly five
// bytes) costs one connection.
func TestAdaptiveMirageLeavesALearnedShape(t *testing.T) {
	t.Parallel()
	address := newCensor(t, tlsBackend(t), func(first []byte, _ int) censorVerdict {
		if len(first) == 5 {
			return censorReset
		}
		return censorPass
	}).listener.Addr().String()
	book := testBook(time.Second)
	require.Equal(t, []bool{false, true, true, true}, handshakes(t, book, address, 4, 3*time.Second))
	require.Equal(t, MirageShape{Offset: 1, Records: 2}, book.Current("www.example.com|"+address))
}

// MCI-style silence against every fragmented form: each costs one connection,
// and the untouched hello - the last resort - still gets the user through.
func TestAdaptiveMirageOutlastsSilence(t *testing.T) {
	t.Parallel()
	address := newCensor(t, tlsBackend(t), func(_ []byte, records int) censorVerdict {
		if records > 1 {
			return censorSilence
		}
		return censorPass
	}).listener.Addr().String()
	silence := 200 * time.Millisecond
	book := testBook(silence)
	results := handshakes(t, book, address, len(book.candidates)+1, 3*silence)
	fragmented := len(book.candidates) - 1
	for i := range fragmented {
		require.False(t, results[i], "attempt %d", i)
	}
	require.True(t, results[fragmented], "the untouched hello must get through")
	require.True(t, results[fragmented+1], "and keep getting through")
	require.Equal(t, MirageShape{Off: true}, book.Current("www.example.com|"+address))
}

// A weak network can take longer than the silence limit. The connection is
// alive, so it completes, and its shape is the one that works.
func TestAdaptiveMirageHearsALateAnswer(t *testing.T) {
	t.Parallel()
	address := newCensor(t, tlsBackend(t), func([]byte, int) censorVerdict { return censorLate }).listener.Addr().String()
	book := testBook(censorDelay / 5)
	require.Equal(t, []bool{true, true}, handshakes(t, book, address, 2, 5*time.Second))
	require.Equal(t, defaultShape(), book.Current("www.example.com|"+address))
	require.Equal(t, defaultShape(), book.Current("another server"))
}

// Not every server takes a ClientHello in more than one record. It answers with
// an alert, which is no success: the untouched hello is.
func TestAdaptiveMirageLeavesARefusedShape(t *testing.T) {
	t.Parallel()
	address := newCensor(t, tlsBackend(t), func(_ []byte, records int) censorVerdict {
		if records > 1 {
			return censorAlert
		}
		return censorPass
	}).listener.Addr().String()
	book := testBook(time.Second)
	fragmented := len(book.candidates) - 1
	results := handshakes(t, book, address, fragmented+2, 3*time.Second)
	require.NotContains(t, results[:fragmented], true)
	require.Equal(t, []bool{true, true}, results[fragmented:])
	require.Equal(t, MirageShape{Off: true}, book.Current("www.example.com|"+address))
	require.Equal(t, defaultShape(), book.Current("another server"))
}

// A caller that gives up before the silence limit has learned nothing about
// the shape, so the shape must stay.
func TestAdaptiveMirageIgnoresCallersThatGiveUpEarly(t *testing.T) {
	t.Parallel()
	address := newCensor(t, tlsBackend(t), func([]byte, int) censorVerdict { return censorSilence }).listener.Addr().String()
	book := testBook(2 * time.Second)
	require.Equal(t, []bool{false, false}, handshakes(t, book, address, 2, 100*time.Millisecond))
	require.Equal(t, defaultShape(), book.Current("www.example.com|"+address))
}

// wireConn is a captureConn that can also be asked for its address and closed.
type wireConn struct{ captureConn }

func (c *wireConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443} }
func (c *wireConn) Close() error         { return nil }

func TestAdaptiveMirageReportsTheShapeItSent(t *testing.T) {
	t.Parallel()
	hello := makeClientHello("www.instagram.com")
	cap := &wireConn{}
	conn := NewAdaptiveMirageConn(cap, testBook(time.Second), "www.instagram.com")
	n, err := conn.Write(hello)
	require.NoError(t, err)
	require.Equal(t, len(hello), n)
	shape, ok := conn.AppliedShape()
	require.True(t, ok)
	require.Equal(t, defaultShape(), shape)
	require.Equal(t, 2, cap.writes, "the default shape is two records in two writes")
	conn.Close()

	// Non-TLS traffic is passed through and teaches nothing.
	cap = &wireConn{}
	conn = NewAdaptiveMirageConn(cap, testBook(time.Second), "x")
	_, err = conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	require.NoError(t, err)
	_, ok = conn.AppliedShape()
	require.False(t, ok)
	require.True(t, conn.ReaderReplaceable())
}
