package tf

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/logger"
)

// Adaptive Mirage (Doctor Mobile).
//
// A fixed shape is a bet on one carrier's censor. Two carriers measured in the
// same month disagreed (MCI drops the single-write form that Irancell accepts,
// and an August Irancell run found the opposite), and a censor can change its
// rule overnight. Choosing a shape from the app with separate probe
// connections had to pause 90 s between probes, because that censor punishes
// bursts, so it took about ten minutes to settle.
//
// Adaptive Mirage learns from the connections that are being made anyway, so
// it needs no probes. Each new ClientHello goes out in the shape that last
// worked for that server. The connection watches for the server's first reply: a
// TLS handshake record back means the shape got through; a reset, an early
// close, a TLS alert or silence means it did not, and the next connection to
// that server uses the next shape. A dial whose own hello is dropped makes that
// next connection itself, one and no more (see mirage_dialer.go in common/tls):
//
//   - A shape that has worked needs two failures in a row before it is dropped
//     (one stray timeout on a weak network must not move a good shape); a shape
//     that has not worked yet is dropped at its first failure, so a censor that
//     kills every connection in one shape is left behind within seconds.
//   - The shape that last worked anywhere is where servers seen afterwards
//     start, so after a network change one server's discovery spreads.
//   - It never runs out: after every fragmented form, the last candidate is the
//     untouched ClientHello - a network that drops every fragment but lets the
//     name through still connects, and so does a server that does not take a
//     hello in more than one record - and then the cycle starts again.
//
// Nothing here can make a dead server answer, and a server that refuses every
// shape will cycle through them; what it guarantees is that no single shape a
// carrier has learned to drop can strand the user.

// MirageShape is one form of the first ClientHello. Off sends it untouched.
type MirageShape struct {
	Offset   int
	Records  int
	Coalesce bool
	Off      bool
}

func (s MirageShape) String() string {
	if s.Off {
		return "off"
	}
	writes := "separate"
	if s.Coalesce {
		writes = "coalesced"
	}
	return fmt.Sprintf("offset=%d records=%d %s", s.Offset, s.Records, writes)
}

func (s MirageShape) normalized() MirageShape {
	if s.Off {
		return MirageShape{Off: true}
	}
	if s.Offset <= 0 {
		s.Offset = mirageDefaultOffset
	}
	if s.Records < 2 {
		s.Records = 2
	}
	if s.Records > 8 {
		s.Records = 8
	}
	return s
}

// mirageAutoCandidates is the app's MirageShape.candidates in the same order,
// then the untouched hello as the last resort.
var mirageAutoCandidates = []MirageShape{
	{Offset: 5, Records: 2},
	{Offset: 1, Records: 2},
	{Offset: 2, Records: 2},
	{Offset: 5, Records: 3},
	{Offset: 5, Records: 2, Coalesce: true},
	{Offset: 5, Records: 3, Coalesce: true},
	{Off: true},
}

const (
	// mirageSilence is how long a ClientHello may go unanswered before the
	// shape is counted as dropped. The connection itself keeps waiting; only
	// the next connections change shape. Real ServerHellos arrive within one
	// or two round trips, so three seconds of nothing is a drop, not latency.
	// It is also the line between a caller giving up on its own connection
	// (no verdict) and a drop.
	//
	// It has to be well below the patience of the callers. It was five
	// seconds, and five seconds are all mihomo gives a whole dial and the
	// outbound monitor a whole URL test: both always gave up first, counted
	// for nothing, and a shape met with silence was never left. Three leave two
	// for the dial before the hello. An answer that takes longer still is not
	// lost: it takes the verdict back (see report).
	mirageSilence        = 3 * time.Second
	mirageProvenFailures = 2
	mirageBookMaxEntries = 1024
)

// MirageBook remembers, per server, which candidate is in use.
type MirageBook struct {
	mu         sync.Mutex
	candidates []MirageShape
	entries    map[string]*mirageBookEntry
	hint       int
	silence    time.Duration
	clock      func() time.Time
}

type mirageBookEntry struct {
	index    int
	failures int
	proven   bool
	refused  bool // the server answered a cut hello with an alert
	used     time.Time
}

var mirageBooks sync.Map // MirageShape -> *MirageBook

// MirageAutoBook returns the process-wide book that starts from the configured
// shape. The configured shape is tried first; a shape that is not one of the
// candidates is put in front of them.
func MirageAutoBook(offset, records int, coalesce bool) *MirageBook {
	start := MirageShape{Offset: offset, Records: records, Coalesce: coalesce}.normalized()
	if book, ok := mirageBooks.Load(start); ok {
		return book.(*MirageBook)
	}
	book, _ := mirageBooks.LoadOrStore(start, newMirageBook(start))
	return book.(*MirageBook)
}

func newMirageBook(start MirageShape) *MirageBook {
	candidates := []MirageShape{start}
	for _, shape := range mirageAutoCandidates {
		if shape != start {
			candidates = append(candidates, shape)
		}
	}
	return &MirageBook{
		candidates: candidates,
		entries:    make(map[string]*mirageBookEntry),
		silence:    mirageSilence,
		clock:      time.Now,
	}
}

// Current reports the shape the next connection to key will use.
func (b *MirageBook) Current(key string) MirageShape {
	b.mu.Lock()
	defer b.mu.Unlock()
	if entry := b.entries[key]; entry != nil {
		return b.candidates[entry.index]
	}
	return b.candidates[b.hint]
}

func (b *MirageBook) pick(key string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	entry := b.entries[key]
	if entry == nil {
		if len(b.entries) >= mirageBookMaxEntries {
			b.evictOldest()
		}
		entry = &mirageBookEntry{index: b.hint}
		b.entries[key] = entry
	}
	entry.used = b.clock()
	return entry.index
}

func (b *MirageBook) evictOldest() {
	var oldestKey string
	var oldest time.Time
	for key, entry := range b.entries {
		if oldestKey == "" || entry.used.Before(oldest) {
			oldestKey, oldest = key, entry.used
		}
	}
	delete(b.entries, oldestKey)
}

// refuse is a failure that was the server's own: it read the hello and answered
// with an alert. Nothing about the network follows from that, so what this
// server settles on in the end is not where others start.
func (b *MirageBook) refuse(key string, index int) {
	b.mu.Lock()
	if entry := b.entries[key]; entry != nil && entry.index == index {
		entry.refused = true
	}
	b.mu.Unlock()
	b.report(key, index, false)
}

// report records the verdict for a connection that used candidate index. A
// failure of a shape the server has already moved off is ignored, so a burst
// of failures from connections opened together moves it only once. A success
// of one is not, unless another shape has worked since: it was the failure
// that said nothing about the shape - an answer that took longer than the
// silence limit, or one lost connection out of several - so the server goes
// back to it.
func (b *MirageBook) report(key string, index int, ok bool) {
	// The verdict is logged after the lock is released.
	var event func()
	b.mu.Lock()
	defer func() {
		b.mu.Unlock()
		if event != nil {
			event()
		}
	}()
	entry := b.entries[key]
	if entry == nil || entry.index != index && (!ok || entry.proven) {
		return
	}
	shape := b.candidates[index]
	if ok {
		first := !entry.proven
		entry.index = index
		entry.failures = 0
		entry.proven = true
		if !shape.Off {
			entry.refused = false
		}
		if !entry.refused {
			b.hint = index
		}
		if first {
			// A warning, though it is good news: apps run the core at warn,
			// and without this line a shape that works at once leaves no trace
			// of Mirage in the log. Once per server and shape.
			event = func() { mirageLog(mirageLevelWarn, fmt.Sprintf("[Mirage] %s: %s gets through", key, shape)) }
		}
		return
	}
	entry.failures++
	limit := 1
	if entry.proven {
		limit = mirageProvenFailures
	}
	failures := entry.failures
	if failures < limit {
		event = func() {
			mirageLog(mirageLevelDebug, fmt.Sprintf("[Mirage] %s: %s failed (%d of %d)", key, shape, failures, limit))
		}
		return
	}
	entry.index = (entry.index + 1) % len(b.candidates)
	entry.failures = 0
	entry.proven = false
	next := b.candidates[entry.index]
	event = func() {
		mirageLog(mirageLevelWarn, fmt.Sprintf("[Mirage] %s: %s dropped after %d failure(s); next: %s", key, shape, failures, next))
	}
}

type mirageLevel int

const (
	mirageLevelDebug mirageLevel = iota
	mirageLevelInfo
	mirageLevelWarn
)

// mirageSinks holds the logs adaptive Mirage's verdicts go to: one per
// running box. The book is shared by the whole process, so what it learns
// goes to every running box's log.
var mirageSinks struct {
	access  sync.Mutex
	next    uint64
	loggers map[uint64]logger.Logger
}

// AddMirageLogger sends adaptive Mirage's verdicts to l, until the returned
// func is called: a shape dropped and the one tried next, and a shape's first
// success, as warnings; a failure below the limit as debug.
//
// A box adds its log when it starts and removes it when it closes. A box that
// is only built and closed, as a config check is, never adds one, so it cannot
// take the verdicts away from the box that carries the traffic.
func AddMirageLogger(l logger.Logger) (remove func()) {
	if l == nil {
		return func() {}
	}
	mirageSinks.access.Lock()
	defer mirageSinks.access.Unlock()
	if mirageSinks.loggers == nil {
		mirageSinks.loggers = make(map[uint64]logger.Logger)
	}
	id := mirageSinks.next
	mirageSinks.next++
	mirageSinks.loggers[id] = l
	var once sync.Once
	return func() {
		once.Do(func() {
			mirageSinks.access.Lock()
			defer mirageSinks.access.Unlock()
			delete(mirageSinks.loggers, id)
		})
	}
}

// MirageLogSinks is how many logs adaptive Mirage's verdicts currently go to.
func MirageLogSinks() int {
	mirageSinks.access.Lock()
	defer mirageSinks.access.Unlock()
	return len(mirageSinks.loggers)
}

// mirageLog writes one verdict. Tests replace it.
var mirageLog = func(level mirageLevel, message string) {
	mirageSinks.access.Lock()
	loggers := make([]logger.Logger, 0, len(mirageSinks.loggers))
	for _, l := range mirageSinks.loggers {
		loggers = append(loggers, l)
	}
	mirageSinks.access.Unlock()
	for _, l := range loggers {
		switch level {
		case mirageLevelWarn:
			l.Warn(message)
		case mirageLevelInfo:
			l.Info(message)
		default:
			l.Debug(message)
		}
	}
}

const (
	mirageIdle int32 = iota
	mirageAwaiting
	mirageOverdue // counted as a failure for its silence; an answer changes that
	mirageSettled
)

type mirageVerdict int

const (
	mirageNoVerdict mirageVerdict = iota
	mirageDropped
	mirageRefused
	mirageThrough
)

// mirageAnswer is what the server's first bytes say about the hello. A server
// that took it answers with a handshake record. An alert is a refusal: not
// every server takes a ClientHello in more than one record, and counting its
// alert as an answer kept such a server on a shape that can never work. A
// warning (level 1, as unrecognized_name is) comes before a ServerHello, not
// instead of one.
func mirageAnswer(b []byte) mirageVerdict {
	switch {
	case b[0] == 22, b[0] == 21 && len(b) > 5 && b[5] == 1:
		return mirageThrough
	case b[0] == 21:
		return mirageRefused
	}
	return mirageDropped
}

// AdaptiveMirageConn sends the first ClientHello in the shape its book picks
// for the server and reports how the server answered.
type AdaptiveMirageConn struct {
	net.Conn
	book  *MirageBook
	key   string
	index int
	shape MirageShape

	writeMu      sync.Mutex
	firstWritten bool
	writeErr     error
	applied      bool

	onOverdue func()

	state     atomic.Int32
	verdictMu sync.Mutex    // keeps the reports of one conn in the order of its states
	verdict   mirageVerdict // guarded by verdictMu
	closed    atomic.Bool
	timer     atomic.Pointer[time.Timer]
	helloAt   atomic.Int64
}

// NewAdaptiveMirageConn wraps conn. serverName is part of the key because a
// censor decides on the name as much as on the address: two nodes behind one
// address (a CDN, or a local chain such as byedpi) keep separate verdicts.
func NewAdaptiveMirageConn(conn net.Conn, book *MirageBook, serverName string) *AdaptiveMirageConn {
	key := serverName
	if addr := conn.RemoteAddr(); addr != nil {
		key += "|" + addr.String()
	}
	return &AdaptiveMirageConn{Conn: conn, book: book, key: key}
}

// OnOverdue has f called, on a goroutine of its own, when the server has left the
// hello unanswered for the silence limit. It has to be set before the first
// write.
func (c *AdaptiveMirageConn) OnOverdue(f func()) { c.onOverdue = f }

// Dropped reports whether the hello has met a reset, a close, an alert or
// silence in place of an answer: a new connection to the server may do better.
func (c *AdaptiveMirageConn) Dropped() bool {
	c.verdictMu.Lock()
	defer c.verdictMu.Unlock()
	return c.verdict == mirageDropped || c.verdict == mirageRefused
}

// Answered reports whether the server has taken the hello.
func (c *AdaptiveMirageConn) Answered() bool {
	c.verdictMu.Lock()
	defer c.verdictMu.Unlock()
	return c.verdict == mirageThrough
}

func (c *AdaptiveMirageConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if len(b) == 0 {
		return 0, nil
	}
	if c.firstWritten {
		return c.Conn.Write(b)
	}
	c.firstWritten = true
	if !looksLikeClientHello(b) {
		// Not a hello: nothing to choose and nothing to learn from.
		c.state.Store(mirageSettled)
		return c.Conn.Write(b)
	}
	c.index = c.book.pick(c.key)
	c.shape = c.book.candidates[c.index]
	var (
		n   int
		err error
	)
	if c.shape.Off {
		n, err = c.Conn.Write(b)
		c.applied = err == nil
	} else if parts, fragments, ok := mirageParts(b, c.shape.Offset, c.shape.Records); ok {
		n, err = writeMirage(c.Conn, parts, fragments, c.shape.Coalesce)
		c.applied = err == nil
	} else {
		// A hello this codec cannot cut (no server name, say) says nothing
		// about the shape: send it untouched and keep no verdict.
		c.state.Store(mirageSettled)
		return c.Conn.Write(b)
	}
	c.helloAt.Store(time.Now().UnixNano())
	if err != nil {
		c.writeErr = err
		// A reset between records - the censor answering the first record -
		// shows up here as a failed write.
		if c.state.CompareAndSwap(mirageIdle, mirageAwaiting) {
			c.verdictOnError(err)
		}
		return n, err
	}
	if c.state.CompareAndSwap(mirageIdle, mirageAwaiting) {
		c.timer.Store(time.AfterFunc(c.book.silence, c.overdue))
	}
	return n, nil
}

func (c *AdaptiveMirageConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if state := c.state.Load(); state == mirageAwaiting || state == mirageOverdue {
		if n > 0 {
			c.settle(mirageAnswer(b[:n]))
		} else if err != nil {
			c.verdictOnError(err)
		}
	}
	return n, err
}

// verdictOnError decides what a failed read or write before the server's first
// byte says about the shape. A reset or close from the other end is a failure.
// Our own close or deadline is only a failure once the silence limit has
// passed: before that the caller simply gave up, which proves nothing.
// Classifying by who closed rather than by errno keeps this the same on every
// platform.
func (c *AdaptiveMirageConn) verdictOnError(err error) {
	local := c.closed.Load() || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded)
	if local && c.sinceHello() < c.book.silence {
		c.settle(mirageNoVerdict)
		return
	}
	c.settle(mirageDropped)
}

func (c *AdaptiveMirageConn) sinceHello() time.Duration {
	return time.Duration(time.Now().UnixNano() - c.helloAt.Load())
}

// overdue counts the server's silence as a failure and goes on listening.
func (c *AdaptiveMirageConn) overdue() {
	c.verdictMu.Lock()
	overdue := c.state.CompareAndSwap(mirageAwaiting, mirageOverdue)
	if overdue {
		c.verdict = mirageDropped
		c.book.report(c.key, c.index, false)
	}
	c.verdictMu.Unlock()
	if overdue && c.onOverdue != nil {
		c.onOverdue()
	}
}

// settle ends the watch over this connection with what it showed.
func (c *AdaptiveMirageConn) settle(verdict mirageVerdict) {
	c.verdictMu.Lock()
	defer c.verdictMu.Unlock()
	overdue := c.state.Load() == mirageOverdue
	if !overdue && !c.state.CompareAndSwap(mirageAwaiting, mirageSettled) {
		return
	}
	c.state.Store(mirageSettled)
	if timer := c.timer.Load(); timer != nil {
		timer.Stop()
	}
	if overdue && verdict != mirageThrough {
		return // Its silence has been counted already.
	}
	c.verdict = verdict
	switch verdict {
	case mirageThrough:
		c.book.report(c.key, c.index, true)
	case mirageDropped:
		c.book.report(c.key, c.index, false)
	case mirageRefused:
		c.book.refuse(c.key, c.index)
	}
}

func (c *AdaptiveMirageConn) Close() error {
	c.closed.Store(true)
	if c.state.Load() == mirageAwaiting && c.sinceHello() < c.book.silence {
		c.settle(mirageNoVerdict)
	}
	return c.Conn.Close()
}

// AppliedShape reports what this connection really sent.
func (c *AdaptiveMirageConn) AppliedShape() (shape MirageShape, ok bool) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.shape, c.applied
}

func (c *AdaptiveMirageConn) Upstream() any {
	return c.Conn
}

// Readers may only bypass this conn once the server's answer has been seen;
// before that the verdict depends on observing the first read.
func (c *AdaptiveMirageConn) ReaderReplaceable() bool {
	return c.state.Load() == mirageSettled
}

func (c *AdaptiveMirageConn) WriterReplaceable() bool {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.firstWritten && c.writeErr == nil
}

func looksLikeClientHello(b []byte) bool {
	return len(b) > 5 && b[0] == 22 && b[1] == 3 && b[5] == 1
}
