package xhttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/v2rayhttp"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

// interface to abstract between use of browser dialer, vs net/http
type DialerClient interface {
	IsClosed() bool

	// ctx, url, body, uploadOnly
	OpenStream(context.Context, string, io.Reader, bool) (*responseBody, net.Addr, net.Addr, error)

	// ctx, session, url, payload
	PostPacket(context.Context, string, string, []byte) error
}

// implements xhttp.DialerClient in terms of direct network connections
type DefaultDialerClient struct {
	options        *option.V2RayXHTTPBaseOptions
	client         *http.Client
	closed         atomic.Bool
	httpVersion    string
	closeConns     context.CancelFunc
	dialUploadConn func(ctxInner context.Context) (net.Conn, error)
	uploadAccess   sync.Mutex
	uploadConns    []*h1Conn
}

func (c *DefaultDialerClient) IsClosed() bool {
	return c.closed.Load()
}

// Close ends the connections to the server and whatever they carry: the network
// they were made on is gone.
func (c *DefaultDialerClient) Close() error {
	c.closed.Store(true)
	c.closeConns()
	return common.Close(c.client.Transport) // of HTTP/3
}

// CloseIdleConnections closes the connections that carry nothing.
func (c *DefaultDialerClient) CloseIdleConnections() {
	c.uploadAccess.Lock()
	c.uploadConns = slices.DeleteFunc(c.uploadConns, (*h1Conn).closeIdle)
	c.uploadAccess.Unlock()
	v2rayhttp.CloseIdleConnections(c.client.Transport)
}

// OpenStream returns once there is a connection to the server to send the
// request on. It does not wait for the response: a CDN may hold that back until
// the server has something to say, and the server for our first bytes.
//
// The request does not end with ctx, which is the dial's. Whatever keeps the
// connection for others - a multiplexer, a DNS transport - cancels that as soon
// as it has the connection.
func (c *DefaultDialerClient) OpenStream(ctx context.Context, url string, body io.Reader, uploadOnly bool) (*responseBody, net.Addr, net.Addr, error) {
	requestCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	response := &responseBody{cancel: cancel, ready: make(chan struct{})}
	type dialResult struct {
		remoteAddr, localAddr net.Addr
		err                   error
	}
	dialed := make(chan dialResult, 1)
	report := func(result dialResult) {
		select {
		case dialed <- result:
		default: // Known already. A request that is sent again gets another connection.
		}
	}
	method := http.MethodGet // stream-down
	if body != nil {
		method = http.MethodPost // stream-up/one
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(requestCtx, &httptrace.ClientTrace{
		GotConn: func(connInfo httptrace.GotConnInfo) {
			report(dialResult{remoteAddr: connInfo.Conn.RemoteAddr(), localAddr: connInfo.Conn.LocalAddr()})
		},
	}), method, url, body)
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	req.Header = c.options.GetRequestHeader(url)
	if method == http.MethodPost && !c.options.NoGRPCHeader {
		req.Header.Set("Content-Type", "application/grpc")
	}
	go func() {
		resp, err := c.client.Do(req)
		if err != nil {
			if !uploadOnly && requestCtx.Err() == nil { // stream-down is enough
				c.closed.Store(true)
			}
			response.settle(nil, err)
			report(dialResult{err: err})
			return
		}
		if resp.StatusCode != http.StatusOK || uploadOnly { // stream-up
			_, err = io.Copy(io.Discard, resp.Body)
			resp.Body.Close() // if it is called immediately, the upload will be interrupted also
			if resp.StatusCode != http.StatusOK {
				err = E.New("xhttp: unexpected status: ", resp.Status)
			} else if err == nil {
				err = io.EOF
			}
			response.settle(nil, err)
			return
		}
		if !response.settle(resp.Body, nil) {
			resp.Body.Close()
		}
	}()
	// Requests share the connection that is being made. One that hangs would
	// hold up all of them until its TLS handshake times out, a minute later.
	timeout := time.NewTimer(C.TCPTimeout)
	defer timeout.Stop()
	select {
	case result := <-dialed:
		if result.err != nil {
			cancel()
			return nil, nil, nil, result.err
		}
		return response, result.remoteAddr, result.localAddr, nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-timeout.C:
		err = os.ErrDeadlineExceeded
	}
	response.Close()
	return nil, nil, nil, err
}

// PostPacket returns when the server has taken the payload, a part of session.
// That the request is written is told to the httptrace.ClientTrace of ctx.
func (c *DefaultDialerClient) PostPacket(ctx context.Context, session string, url string, payload []byte) error {
	// From a bytes.Reader the request can be sent again: a server that closes
	// its HTTP/2 connection after so many requests, as nginx does, refuses the
	// ones that were on their way.
	req, err := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header = c.options.GetRequestHeader(url)
	if c.httpVersion == "1.1" {
		return c.postPacketH1(req, session)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.closed.Store(true)
		return err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return E.New("xhttp: unexpected status: ", resp.Status)
	}
	return nil
}

func (c *DefaultDialerClient) postPacketH1(req *http.Request, session string) error {
	// stringify the entire HTTP/1.1 request so it can be
	// safely retried. if instead req.Write is called multiple
	// times, the body is already drained after the first
	// request
	requestBuff := new(bytes.Buffer)
	requestBuff.Grow(2048 + int(req.ContentLength))
	// Without the trace, which would be told that the request is written now.
	// The next ones were then sent while this one's connection was being made,
	// each over another new connection.
	err := req.WithContext(context.Background()).Write(requestBuff)
	if err != nil {
		return err
	}
	trace := httptrace.ContextClientTrace(req.Context())
	for dials := 0; ; {
		response := make(chan error, 1)
		uploadConn := c.reserveUploadConn(session, response)
		if uploadConn == nil {
			dials++
			conn, err := c.dialUploadConn(req.Context())
			if err != nil {
				if dials > 1 {
					return err
				}
				continue
			}
			uploadConn = newH1Conn(conn)
			uploadConn.reserve(session, response)
			c.uploadAccess.Lock()
			c.uploadConns = append(c.uploadConns, uploadConn)
			c.uploadAccess.Unlock()
		}
		uploadConn.send(requestBuff.Bytes())
		if trace != nil && trace.WroteRequest != nil {
			trace.WroteRequest(httptrace.WroteRequestInfo{})
		}
		err = <-response
		// A connection is closed when the server has not heard from it in a
		// while, and whether it saw the request is then unknown. It can be
		// sent again: by its number the server knows what it has already.
		if err == nil || !errors.Is(err, errUploadConnClosed) || dials > 1 {
			return err
		}
	}
}

// reserveUploadConn finds a connection for a request of session: the one that
// waits for responses to it already, or else one that waits for none.
//
// Requests of two sessions do not share one. The server answers a request once
// its destination has taken it, and those behind it on the connection are held
// up that long. Meanwhile the session they belong to sent its next ones over
// other connections, and more than a few of them out of order end it.
func (c *DefaultDialerClient) reserveUploadConn(session string, response chan<- error) *h1Conn {
	c.uploadAccess.Lock()
	defer c.uploadAccess.Unlock()
	c.uploadConns = slices.DeleteFunc(c.uploadConns, (*h1Conn).isClosed)
	for _, uploadConn := range c.uploadConns {
		if uploadConn.waitsFor(session) && uploadConn.reserve(session, response) {
			return uploadConn
		}
	}
	for _, uploadConn := range slices.Backward(c.uploadConns) {
		if uploadConn.reserve(session, response) {
			return uploadConn
		}
	}
	return nil
}
