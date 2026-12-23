package xhttp

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	xnet "github.com/sagernet/sing-box/common/xray/net"
	"github.com/sagernet/sing-box/common/xray/signal/done"
	E "github.com/sagernet/sing/common/exceptions"
)

type splitConn struct {
	writer     io.WriteCloser
	reader     io.ReadCloser
	remoteAddr net.Addr
	localAddr  net.Addr
	onClose    func()
}

func (c *splitConn) Write(b []byte) (int, error) {
	return c.writer.Write(b)
}

func (c *splitConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

func (c *splitConn) Close() error {
	err := errors.Join(c.writer.Close(), c.reader.Close())
	if c.onClose != nil {
		c.onClose()
	}
	return err
}

func (c *splitConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *splitConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

// There are no deadlines on an HTTP body. As in the other HTTP transports, the
// caller is told so and brings its own for reading, instead of waiting for one
// that never comes.

func (c *splitConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *splitConn) SetReadDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *splitConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *splitConn) NeedAdditionalReadDeadline() bool {
	return true
}

// clientConn is a connection to the server, which its DefaultDialerClient
// closes when that is closed.
type clientConn struct {
	net.Conn
	forget func() bool
}

func (c *clientConn) Close() error {
	c.forget()
	return c.Conn.Close()
}

type httpServerConn struct {
	sync.Mutex
	*done.Instance
	io.Reader // no need to Close request.Body
	http.ResponseWriter
}

func (c *httpServerConn) Write(b []byte) (int, error) {
	c.Lock()
	defer c.Unlock()
	if c.Done() {
		return 0, io.ErrClosedPipe
	}
	n, err := c.ResponseWriter.Write(b)
	if err == nil {
		c.ResponseWriter.(http.Flusher).Flush()
	}
	return n, err
}

func (c *httpServerConn) Close() error {
	c.Lock()
	defer c.Unlock()
	return c.Instance.Close()
}

var errUploadConnClosed = E.New("xhttp: upload connection closed")

// h1Conn carries POST requests over HTTP/1.1, one behind the other without
// waiting for the responses in between.
type h1Conn struct {
	net.Conn
	writeAccess sync.Mutex
	access      sync.Mutex
	session     string         // the requests are part of
	pending     []chan<- error // of the requests whose response has not come yet
	err         error          // why it is closed
}

func newH1Conn(conn net.Conn) *h1Conn {
	uploadConn := &h1Conn{Conn: conn}
	go uploadConn.readResponses()
	return uploadConn
}

// waitsFor reports whether it has requests of session without a response.
func (c *h1Conn) waitsFor(session string) bool {
	c.access.Lock()
	defer c.access.Unlock()
	return len(c.pending) > 0 && c.session == session
}

// reserve makes room for a request, which is to be sent next, unless there are
// others of another session. What became of it is sent to response once that is
// there or the connection is closed.
func (c *h1Conn) reserve(session string, response chan<- error) bool {
	c.access.Lock()
	defer c.access.Unlock()
	if c.err != nil || len(c.pending) > 0 && c.session != session {
		return false
	}
	c.session = session
	c.pending = append(c.pending, response)
	return true
}

func (c *h1Conn) send(request []byte) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	// Nobody else ends a connection that has gone dead, or is no longer used.
	c.Conn.SetReadDeadline(time.Now().Add(xnet.ConnIdleTimeout))
	_, err := c.Conn.Write(request)
	if err != nil {
		c.closeWithError(err)
	}
}

// readResponses reads the responses as they come. Left alone they fill the
// receive window, and then the server stops reading requests.
func (c *h1Conn) readResponses() {
	reader := bufio.NewReader(c.Conn)
	for {
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			c.closeWithError(err)
			return
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		c.access.Lock()
		if len(c.pending) == 0 { // unasked for, such as a 408 before the close
			c.access.Unlock()
			c.closeWithError(E.New("xhttp: unexpected response: ", resp.Status))
			return
		}
		response := c.pending[0]
		c.pending[0] = nil
		c.pending = c.pending[1:]
		c.access.Unlock()
		if resp.StatusCode != http.StatusOK {
			response <- E.New("xhttp: unexpected status: ", resp.Status)
		} else {
			response <- nil
		}
		if err != nil || resp.Close {
			c.closeWithError(io.EOF)
			return
		}
	}
}

func (c *h1Conn) closeWithError(err error) {
	c.access.Lock()
	if c.err == nil {
		c.err = err
	}
	pending := c.pending
	c.pending = nil
	c.access.Unlock()
	c.Conn.Close()
	for _, response := range pending {
		response <- E.Errors(errUploadConnClosed, err)
	}
}

func (c *h1Conn) Close() error {
	c.closeWithError(net.ErrClosed)
	return nil
}

func (c *h1Conn) isClosed() bool {
	c.access.Lock()
	defer c.access.Unlock()
	return c.err != nil
}

// closeIdle closes the connection unless it waits for a response. It reports
// whether it is closed.
func (c *h1Conn) closeIdle() bool {
	c.access.Lock()
	idle := len(c.pending) == 0
	if idle && c.err == nil {
		c.err = net.ErrClosed
	}
	c.access.Unlock()
	if idle {
		c.Conn.Close()
	}
	return idle
}

// uploadLostTimeout is how long a connection that lost some of its upload may
// stay without receiving anything.
const uploadLostTimeout = 5 * time.Second

// responseBody is the body of a response that may not have arrived yet.
type responseBody struct {
	cancel   context.CancelFunc // ends the request
	access   sync.Mutex
	settled  bool
	ready    chan struct{} // closed once body and err are final
	body     io.ReadCloser
	err      error
	received atomic.Int64
}

// settle sets what there is to read, unless that is settled already.
func (b *responseBody) settle(body io.ReadCloser, err error) bool {
	b.access.Lock()
	defer b.access.Unlock()
	if b.settled {
		return false
	}
	b.settled = true
	b.body, b.err = body, err
	close(b.ready)
	return true
}

func (b *responseBody) Read(p []byte) (int, error) {
	<-b.ready
	if b.body == nil {
		return 0, b.err
	}
	n, err := b.body.Read(p)
	b.received.Add(int64(n))
	return n, err
}

func (b *responseBody) Close() error {
	defer b.cancel()
	if b.settle(nil, net.ErrClosed) || b.body == nil {
		return nil
	}
	return b.body.Close()
}

// uploadLost closes the body when nothing comes any more. What was uploaded is
// missing for good, and the server waits for it and we for the server. But it
// may have been refused because the server is done with the connection, and then
// the rest of what it sent is on the way.
func (b *responseBody) uploadLost() {
	for received := int64(-1); received != b.received.Load(); time.Sleep(uploadLostTimeout) {
		received = b.received.Load()
	}
	b.Close()
}
