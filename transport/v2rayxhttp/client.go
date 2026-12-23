package xhttp

import (
	"context"
	gotls "crypto/tls"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/common/xray/buf"
	"github.com/sagernet/sing-box/common/xray/net"
	"github.com/sagernet/sing-box/common/xray/pipe"
	"github.com/sagernet/sing-box/common/xray/uuid"
	"github.com/sagernet/sing-box/option"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	sHTTP "github.com/sagernet/sing/protocol/http"
	"github.com/sagernet/sing/service"
	"golang.org/x/net/http2"
)

var (
	_ adapter.V2RayMultiplexClientTransport = (*Client)(nil)
	_ adapter.IdleConnectionKeeper          = (*Client)(nil)
)

type Client struct {
	ctx            context.Context
	options        *option.V2RayXHTTPOptions
	httpVersion    string
	getRequestURL  func(sessionId string) url.URL
	getRequestURL2 func(sessionId string) url.URL
	getHTTPClient  func() (DialerClient, *XmuxClient)
	getHTTPClient2 func() (DialerClient, *XmuxClient)
	xmuxManagers   []*XmuxManager
	closeIdle      atomic.Bool
}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayXHTTPOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {
	switch options.Mode {
	case "", "auto":
		// Xray's choice. A server set to one mode refuses the others, and what a
		// link that names none leads to is what an Xray client would do.
		switch {
		case !tls.IsReality(tlsConfig):
			options.Mode = "packet-up"
		case options.Download == nil:
			options.Mode = "stream-one"
		default:
			options.Mode = "stream-up"
		}
	case "packet-up", "stream-up", "stream-one":
	default:
		return nil, E.New("unknown xhttp mode: ", options.Mode)
	}
	if options.Mode == "packet-up" && options.GetNormalizedScMaxEachPostBytes().From <= buf.Size {
		return nil, E.New("scMaxEachPostBytes must be more than ", buf.Size)
	}
	dest := serverAddr
	baseRequestURL, err := getBaseRequestURL(
		&options.V2RayXHTTPBaseOptions, dest, tlsConfig,
	)
	if err != nil {
		return nil, err
	}
	getRequestURL := func(sessionId string) url.URL {
		requestURL := baseRequestURL
		requestURL.Path += sessionId
		return requestURL
	}
	var xmuxOptions option.V2RayXHTTPXmuxOptions
	if options.Xmux != nil {
		xmuxOptions = *options.Xmux
	}
	httpVersion := decideHTTPVersion(tlsConfig)
	xmuxManager := NewXmuxManager(xmuxOptions, func() XmuxConn {
		return createHTTPClient(httpVersion, dest, dialer, &options.V2RayXHTTPBaseOptions, tlsConfig)
	})
	getHTTPClient := func() (DialerClient, *XmuxClient) {
		xmuxClient := xmuxManager.GetXmuxClient(ctx)
		return xmuxClient.XmuxConn.(DialerClient), xmuxClient
	}
	xmuxManagers := []*XmuxManager{xmuxManager}
	getRequestURL2 := getRequestURL
	getHTTPClient2 := getHTTPClient
	if options.Download != nil {
		options2 := options.Download
		dialer2 := dialer
		if options2.Detour != "" {
			var ok bool
			dialer2, ok = service.FromContext[adapter.OutboundManager](ctx).Outbound(options2.Detour)
			if !ok {
				return nil, E.New("outbound detour not found: ", options2.Detour)
			}
		}
		dest2 := options2.ServerOptions.Build()
		var tlsConfig2 tls.Config
		if options2.TLS != nil {
			tlsConfig2, err = tls.NewClient(ctx, logger.NOP(), options2.Server, common.PtrValueOrDefault(options2.TLS))
			if err != nil {
				return nil, err
			}
		}
		baseRequestURL2, err := getBaseRequestURL(&options2.V2RayXHTTPBaseOptions, dest2, tlsConfig2)
		if err != nil {
			return nil, err
		}
		getRequestURL2 = func(sessionId string) url.URL {
			requestURL2 := baseRequestURL2
			requestURL2.Path += sessionId
			return requestURL2
		}
		var xmuxOptions2 option.V2RayXHTTPXmuxOptions
		if options2.Xmux != nil {
			xmuxOptions2 = *options2.Xmux
		}
		httpVersion2 := decideHTTPVersion(tlsConfig2)
		xmuxManager2 := NewXmuxManager(xmuxOptions2, func() XmuxConn {
			return createHTTPClient(httpVersion2, dest2, dialer2, &options2.V2RayXHTTPBaseOptions, tlsConfig2)
		})
		xmuxManagers = append(xmuxManagers, xmuxManager2)
		getHTTPClient2 = func() (DialerClient, *XmuxClient) {
			xmuxClient2 := xmuxManager2.GetXmuxClient(ctx)
			return xmuxClient2.XmuxConn.(DialerClient), xmuxClient2
		}
	}
	return &Client{
		ctx:            ctx,
		options:        &options,
		httpVersion:    httpVersion,
		getHTTPClient:  getHTTPClient,
		getHTTPClient2: getHTTPClient2,
		getRequestURL:  getRequestURL,
		getRequestURL2: getRequestURL2,
		xmuxManagers:   xmuxManagers,
	}, nil
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	options := c.options
	mode := c.options.Mode
	sessionIdUuid := uuid.New()
	session := sessionIdUuid.String()
	requestURL := c.getRequestURL(session)
	requestURL2 := c.getRequestURL2(session)
	httpClient, xmuxClient := c.getHTTPClient()
	httpClient2, xmuxClient2 := c.getHTTPClient2()
	if xmuxClient != nil {
		xmuxClient.OpenUsage.Add(1)
	}
	if xmuxClient2 != nil && xmuxClient2 != xmuxClient {
		xmuxClient2.OpenUsage.Add(1)
	}
	keepSession := adapter.KeepSessionFromContext(ctx)
	// done is for when nothing of the connection is left, neither the download
	// nor what was written last, which may still be on its way once it is closed.
	done := sync.OnceFunc(func() {
		if xmuxClient != nil {
			xmuxClient.OpenUsage.Add(-1)
		}
		if xmuxClient2 != nil && xmuxClient2 != xmuxClient {
			xmuxClient2.OpenUsage.Add(-1)
		}
		if c.closeIdle.Load() && !keepSession {
			c.CloseIdleConnections()
			// HTTP/2 takes a request whose response had no body off its
			// connection in the background, maybe not before now.
			time.AfterFunc(time.Second, c.CloseIdleConnections)
		}
	})
	reader, writer := io.Pipe()
	if mode == "stream-one" {
		requestURL.Path = options.GetNormalizedPath()
		if xmuxClient != nil {
			xmuxClient.LeftRequests.Add(-1)
		}
		response, remoteAddr, localAddr, err := httpClient.OpenStream(ctx, requestURL.String(), reader, false)
		if err != nil {
			done()
			return nil, err
		}
		return &splitConn{writer: writer, reader: response, remoteAddr: remoteAddr, localAddr: localAddr, onClose: done}, nil
	}
	// stream-down
	if xmuxClient2 != nil {
		xmuxClient2.LeftRequests.Add(-1)
	}
	download, remoteAddr, localAddr, err := httpClient2.OpenStream(ctx, requestURL2.String(), nil, false)
	if err != nil {
		done()
		return nil, err
	}
	closed := make(chan struct{})
	closeOnce := sync.OnceFunc(func() { close(closed) })
	conn := &splitConn{writer: writer, reader: download, remoteAddr: remoteAddr, localAddr: localAddr, onClose: closeOnce}
	if mode == "stream-up" {
		if xmuxClient != nil {
			xmuxClient.LeftRequests.Add(-1)
		}
		upload, _, _, err := httpClient.OpenStream(ctx, requestURL.String(), reader, true)
		if err != nil {
			conn.Close()
			done()
			return nil, err
		}
		conn.onClose = func() {
			closeOnce()
			time.AfterFunc(uploadLostTimeout, func() { upload.Close() })
		}
		go func() {
			if _, err := upload.Read(nil); err != io.EOF {
				go download.uploadLost()
			}
			<-closed
			done()
		}()
		return conn, nil
	}
	scMinPostsIntervalMs := options.GetNormalizedScMinPostsIntervalMs()
	maxUploadSize := options.GetNormalizedScMaxEachPostBytes().Rand()
	// WithSizeLimit(0) will still allow single bytes to pass, and a lot of
	// code relies on this behavior. Subtract 1 so that together with
	// uploadWriter wrapper, exact size limits can be enforced
	// uploadPipeReader, uploadPipeWriter := pipe.New(pipe.WithSizeLimit(maxUploadSize - 1))
	uploadPipeReader, uploadPipeWriter := pipe.New(pipe.WithSizeLimit(maxUploadSize - buf.Size))
	conn.writer = uploadWriter{
		uploadPipeWriter,
		maxUploadSize,
	}
	go func() {
		// Uploads may move on to another client. The one that counts this
		// connection stays the same.
		httpClient, xmuxClient := httpClient, xmuxClient
		var posts sync.WaitGroup
		defer func() {
			posts.Wait()
			<-closed
			done()
		}()
		var seq int64
		var lastWrite time.Time
		for {
			wroteRequest := make(chan struct{})
			wrote := sync.OnceFunc(func() { close(wroteRequest) })
			ctx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				WroteRequest: func(httptrace.WroteRequestInfo) {
					wrote()
				},
			})
			// this intentionally makes a shallow-copy of the struct so we
			// can reassign Path (potentially concurrently)
			url := requestURL
			url.Path += "/" + strconv.FormatInt(seq, 10)
			seq += 1
			if scMinPostsIntervalMs.From > 0 {
				time.Sleep(time.Duration(scMinPostsIntervalMs.Rand())*time.Millisecond - time.Since(lastWrite))
			}
			// by offloading the uploads into a buffered pipe, multiple conn.Write
			// calls get automatically batched together into larger POST requests.
			// without batching, bandwidth is extremely limited.
			chunk, err := uploadPipeReader.ReadMultiBuffer()
			if err != nil {
				break
			}
			lastWrite = time.Now()
			if xmuxClient != nil && (xmuxClient.LeftRequests.Add(-1) <= 0 ||
				(xmuxClient.UnreusableAt != time.Time{} && lastWrite.After(xmuxClient.UnreusableAt))) {
				httpClient, xmuxClient = c.getHTTPClient()
			}
			payload := make([]byte, chunk.Len())
			chunk, _ = buf.SplitBytes(chunk, payload)
			buf.ReleaseMulti(chunk)
			posts.Add(1)
			go func(httpClient DialerClient) {
				err := httpClient.PostPacket(ctx, session, url.String(), payload)
				wrote()
				posts.Done()
				if err != nil {
					uploadPipeReader.Interrupt()
					download.uploadLost()
				}
			}(httpClient)
			if _, ok := httpClient.(*DefaultDialerClient); ok {
				<-wroteRequest
			}
		}
	}()
	return conn, nil
}

// Close closes the connections to the server. The client goes on to be used: it
// is called when the network has changed.
func (c *Client) Close() error {
	for _, xmuxManager := range c.xmuxManagers {
		xmuxManager.Reset()
	}
	return nil
}

func (c *Client) MultiplexEnabled() bool {
	return c.httpVersion != "1.1"
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	c.closeIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *Client) CloseIdleConnections() {
	for _, xmuxManager := range c.xmuxManagers {
		xmuxManager.CloseIdleConnections()
	}
}

// decideHTTPVersion settles which version of HTTP a node is spoken to in, as
// Xray does: 1.1 or 3 if the config offers nothing else, 2 otherwise. The
// config has to offer the server what will be spoken: a browser's ClientHello
// offers h2 of its own accord, and with no protocol configured HTTP/1.1 was then
// sent to a server that had chosen h2.
func decideHTTPVersion(tlsConfig tls.Config) string {
	if tlsConfig == nil {
		return "1.1"
	}
	nextProtos := tlsConfig.NextProtos()
	if len(nextProtos) == 1 && nextProtos[0] == http3.NextProtoH3 {
		return "3"
	}
	// h3 is not for a ClientHello over TCP.
	nextProtos = common.Filter(nextProtos, func(it string) bool {
		return it != http3.NextProtoH3
	})
	if len(nextProtos) == 0 {
		nextProtos = []string{http2.NextProtoTLS, "http/1.1"}
	}
	version := "2"
	if !common.Contains(nextProtos, http2.NextProtoTLS) {
		version = "1.1"
	}
	tlsConfig.SetNextProtos(nextProtos)
	return version
}

func getBaseRequestURL(options *option.V2RayXHTTPBaseOptions, dest M.Socksaddr, tlsConfig tls.Config) (url.URL, error) {
	var requestURL url.URL
	if tlsConfig == nil {
		requestURL.Scheme = "http"
	} else {
		requestURL.Scheme = "https"
	}
	requestURL.Host = options.Host
	if requestURL.Host == "" && tlsConfig != nil {
		requestURL.Host = tlsConfig.ServerName()
	}
	if requestURL.Host == "" {
		requestURL.Host = dest.AddrString()
	}
	requestURL.Path = options.Path
	if err := sHTTP.URLSetPath(&requestURL, options.Path); err != nil {
		return requestURL, E.New(err, "parse path")
	}
	if !strings.HasPrefix(requestURL.Path, "/") {
		requestURL.Path = "/" + requestURL.Path
	}
	requestURL.Path = options.GetNormalizedPath()
	requestURL.RawQuery = options.GetNormalizedQuery()
	return requestURL, nil
}

func createHTTPClient(httpVersion string, dest M.Socksaddr, dialer N.Dialer, options *option.V2RayXHTTPBaseOptions, tlsConfig tls.Config) DialerClient {
	// The TLS dialer closes the connection of a handshake that failed, tries
	// again with the ECH config a server sent back, and gives a ClientHello that
	// was dropped its second connection (adaptive Mirage).
	tcpDialer := dialer
	if httpVersion != "3" && tlsConfig != nil {
		tcpDialer = tls.NewDialer(dialer, tlsConfig)
	}
	connCtx, closeConns := context.WithCancel(context.Background())
	dialContext := func(ctxInner context.Context) (net.Conn, error) {
		conn, err := tcpDialer.DialContext(adapter.ContextForMultiplexSession(ctxInner), N.NetworkTCP, dest)
		if err != nil {
			return nil, err
		}
		return &clientConn{conn, context.AfterFunc(connCtx, func() { conn.Close() })}, nil
	}
	var keepAlivePeriod time.Duration
	if options.Xmux != nil {
		keepAlivePeriod = time.Duration(options.Xmux.HKeepAlivePeriod) * time.Second
	}
	var transport http.RoundTripper
	switch httpVersion {
	case "3":
		if keepAlivePeriod == 0 {
			keepAlivePeriod = net.QuicgoH3KeepAlivePeriod
		}
		if keepAlivePeriod < 0 {
			keepAlivePeriod = 0
		}
		quicConfig := &quic.Config{
			MaxIdleTimeout: net.ConnIdleTimeout,
			// these two are defaults of quic-go/http3. the default of quic-go (no
			// http3) is different, so it is hardcoded here for clarity.
			// https://github.com/quic-go/quic-go/blob/b8ea5c798155950fb5bbfdd06cad1939c9355878/http3/client.go#L36-L39
			MaxIncomingStreams: -1,
			KeepAlivePeriod:    keepAlivePeriod,
		}
		transport = &http3.Transport{
			QUICConfig: quicConfig,
			Dial: func(ctx context.Context, addr string, tlsCfg *gotls.Config, cfg *quic.Config) (*quic.Conn, error) {
				udpConn, err := dialer.DialContext(adapter.ContextForMultiplexSession(ctx), N.NetworkUDP, dest)
				if err != nil {
					return nil, err
				}
				quicConn, err := qtls.DialEarly(ctx, udpConn, tlsConfig, cfg)
				if err != nil {
					udpConn.Close()
					return nil, err
				}
				// quic-go does not take ownership of the socket: when the
				// connection ends it only stops reading from it.
				context.AfterFunc(quicConn.Context(), func() {
					udpConn.Close()
				})
				return quicConn, nil
			},
		}
	case "2":
		if keepAlivePeriod == 0 {
			keepAlivePeriod = net.ChromeH2KeepAlivePeriod
		}
		if keepAlivePeriod < 0 {
			keepAlivePeriod = 0
		}
		transport = &http2.Transport{
			DialTLSContext: func(ctxInner context.Context, network string, addr string, cfg *gotls.Config) (net.Conn, error) {
				return dialContext(ctxInner)
			},
			IdleConnTimeout: net.ConnIdleTimeout,
			ReadIdleTimeout: keepAlivePeriod,
		}
	default:
		httpDialContext := func(ctxInner context.Context, network string, addr string) (net.Conn, error) {
			return dialContext(ctxInner)
		}
		transport = &http.Transport{
			DialTLSContext:  httpDialContext,
			DialContext:     httpDialContext,
			IdleConnTimeout: net.ConnIdleTimeout,
			// chunked transfer download with KeepAlives is buggy with
			// http.Client and our custom dial context.
			DisableKeepAlives: true,
		}
	}
	client := &DefaultDialerClient{
		options: options,
		client: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse // not the server's: an error like any other status
			},
		},
		httpVersion:    httpVersion,
		closeConns:     closeConns,
		dialUploadConn: dialContext,
	}
	return client
}
