package wireguard

import (
	"context"
	"encoding/json"
	"math/rand"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/cloudflare"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func RegisterWARPEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.WireGuardWARPEndpointOptions](registry, C.TypeWARP, NewWARPEndpoint)
}

// WARPEndpoint is a WireGuard endpoint that registers itself at Cloudflare. It
// does so in the background, because the way there can be long: through a proxy,
// or over a network that is not there yet.
type WARPEndpoint struct {
	endpoint.Adapter
	ctx     context.Context
	router  adapter.Router
	logger  log.ContextLogger
	options option.WireGuardWARPEndpointOptions
	scope   *adapter.Scope //H: owns the inner endpoint once it is built

	created  chan struct{} // closed once there is an endpoint, or there will be none
	endpoint adapter.Endpoint
}

func NewWARPEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.WireGuardWARPEndpointOptions) (adapter.Endpoint, error) {
	var dependencies []string
	if options.Detour != "" {
		dependencies = append(dependencies, options.Detour)
	}
	if options.Profile.Detour != "" {
		dependencies = append(dependencies, options.Profile.Detour)
	}
	return &WARPEndpoint{
		Adapter: endpoint.NewAdapter(C.TypeWARP, tag, []string{N.NetworkTCP, N.NetworkUDP}, dependencies),
		ctx:     ctx,
		router:  router,
		logger:  logger,
		options: options,
		scope:   adapter.NewScope(ctx, logger),
		created: make(chan struct{}),
	}, nil
}

// create registers, if it has not done so in an earlier session, and starts the
// WireGuard endpoint with what it was given.
func (w *WARPEndpoint) create() {
	defer close(w.created)
	var config *C.WARPConfig
	for delay := 2 * time.Second; ; delay = min(2*delay, 5*time.Minute) {
		var err error
		if config, err = w.config(); err == nil {
			break
		}
		if w.scope.Context().Err() != nil {
			return
		}
		w.logger.ErrorContext(w.ctx, "register at WARP: ", err, ", trying again in ", delay)
		select {
		case <-w.scope.Context().Done():
			return
		case <-time.After(delay):
		}
	}
	options, err := w.wireGuardOptions(config)
	if err != nil {
		w.logger.ErrorContext(w.ctx, err)
		return
	}
	inner, err := NewEndpoint(w.ctx, w.router, w.logger, w.Tag(), options)
	if err != nil {
		w.logger.ErrorContext(w.ctx, err)
		return
	}
	for _, stage := range []adapter.StartStage{adapter.StartStateInitialize, adapter.StartStateStart, adapter.StartStatePostStart} {
		if err = w.scope.Start("endpoint/warp-inner["+w.Tag()+"]", inner, stage); err != nil {
			w.logger.ErrorContext(w.ctx, err)
			return
		}
	}
	w.endpoint = inner
}

// config is the saved registration, the one in the options, or a new one.
func (w *WARPEndpoint) config() (*C.WARPConfig, error) {
	uniqueId := w.options.UniqueIdentifier
	if uniqueId == "" {
		uniqueId = w.Tag()
	}
	cacheFile := service.FromContext[adapter.CacheFile](w.ctx)
	if cacheFile != nil && !cacheFile.StoreWARPConfig() {
		cacheFile = nil
	}
	if !w.options.Profile.Recreate && cacheFile != nil {
		if savedProfile := cacheFile.LoadBinary(uniqueId); savedProfile != nil {
			saved := new(C.WARPConfig)
			err := json.Unmarshal(savedProfile.Content, saved)
			if err == nil {
				_, err = w.wireGuardOptions(saved)
			}
			if err == nil {
				return saved, nil
			}
			w.logger.ErrorContext(w.ctx, "the saved WARP registration cannot be used: ", err)
		}
	}
	if w.options.WARPConfig != nil && w.options.WARPConfig.PrivateKey != "" {
		return w.options.WARPConfig, nil
	}
	profile, err := GetWarpProfile(w.scope.Context(), &w.options.Profile)
	if err != nil {
		return nil, err
	}
	if cacheFile != nil {
		content, err := json.Marshal(profile.Config)
		if err != nil {
			return nil, err
		}
		cacheFile.SaveBinary(uniqueId, &adapter.SavedBinary{
			LastUpdated: time.Now(),
			Content:     content,
		})
	}
	return &profile.Config, nil
}

// wireGuardOptions checks what it uses: a registration can come from a profile.
func (w *WARPEndpoint) wireGuardOptions(config *C.WARPConfig) (option.WireGuardEndpointOptions, error) {
	options := option.WireGuardEndpointOptions{
		System:                     w.options.System,
		Name:                       w.options.Name,
		ListenPort:                 w.options.ListenPort,
		UDPTimeout:                 w.options.UDPTimeout,
		Workers:                    w.options.Workers,
		PreallocatedBuffersPerPool: w.options.PreallocatedBuffersPerPool,
		DisablePauses:              w.options.DisablePauses,
		Noise:                      w.options.Noise,
		DialerOptions:              w.options.DialerOptions,
		PrivateKey:                 config.PrivateKey,
		MTU:                        w.options.MTU,
	}
	for _, address := range []string{config.Interface.Addresses.V4, config.Interface.Addresses.V6} {
		if address == "" {
			continue
		}
		addr, err := netip.ParseAddr(address)
		if err != nil {
			return options, E.Cause(err, "WARP address")
		}
		options.Address = append(options.Address, netip.PrefixFrom(addr, addr.BitLen()))
	}
	if config.PrivateKey == "" || len(options.Address) == 0 || len(config.Peers) == 0 {
		return options, E.New("a WARP registration needs a private key, an address and a peer")
	}
	peer := config.Peers[0]
	server, _, err := net.SplitHostPort(peer.Endpoint.Host)
	if err != nil {
		server = peer.Endpoint.Host
	}
	port := uint16(2408) // WARP's own
	if ports := peer.Endpoint.Ports; len(ports) > 0 {
		port = uint16(ports[rand.Intn(len(ports))])
	}
	if w.options.ServerOptions.Server != "" {
		server = w.options.ServerOptions.Server
	}
	if w.options.ServerOptions.ServerPort != 0 {
		port = w.options.ServerOptions.ServerPort
	}
	options.Peers = []option.WireGuardPeer{{
		Address:   server,
		Port:      port,
		PublicKey: peer.PublicKey,
		AllowedIPs: badoption.Listable[netip.Prefix]{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
	}}
	return options, nil
}

func GetWarpProfile(ctx context.Context, profile *option.WARPProfile) (*cloudflare.CloudflareProfile, error) {
	var dialer N.Dialer
	outmanager := service.FromContext[adapter.OutboundManager](ctx)
	if profile.Detour != "" && outmanager != nil {
		var ok bool
		dialer, ok = outmanager.Outbound(profile.Detour)
		if !ok {
			return nil, E.New("outbound detour not found: ", profile.Detour)
		}

	}
	cf, err := GetWarpProfileDialer(ctx, dialer, profile)
	if err == nil || outmanager == nil {
		return cf, err
	}

	for _, dialer := range outmanager.Outbounds() {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		if cf, err := GetWarpProfileDialer(ctx, dialer, profile); err == nil {
			return cf, nil
		}
	}
	return nil, err

}
func GetWarpProfileDialer(ctx context.Context, dialer N.Dialer, profile *option.WARPProfile) (*cloudflare.CloudflareProfile, error) {
	api := cloudflare.NewCloudflareApiDetour(dialer)
	if profile.AuthToken != "" && profile.ID != "" {
		return api.GetProfile(ctx, profile.AuthToken, profile.ID)

	} else {
		return api.CreateProfileLicense(ctx, profile.PrivateKey, profile.License)
	}
}

// current is the WireGuard endpoint, or nil if there is none so far. It does not
// wait: the app asks every node for its state when it lists them.
func (w *WARPEndpoint) current() adapter.Endpoint {
	select {
	case <-w.created:
		return w.endpoint
	default:
		return nil
	}
}

func (w *WARPEndpoint) IsReady() bool {
	inner := w.current()
	return inner != nil && inner.IsReady()
}

// InterfaceUpdated lets the tunnel follow the device to another network.
func (w *WARPEndpoint) InterfaceUpdated(ctx context.Context) {
	if listener, isListener := w.current().(adapter.InterfaceUpdateListener); isListener {
		listener.InterfaceUpdated(ctx)
	}
}

func (w *WARPEndpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStatePostStart {
		return nil
	}
	scope.Add(w.Close)
	go w.create()
	return nil
}

func (w *WARPEndpoint) Close() error {
	return w.scope.Close()
}

func (w *WARPEndpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	inner, err := w.inner(ctx)
	if err != nil {
		return nil, err
	}
	return inner.DialContext(ctx, network, destination)
}

func (w *WARPEndpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	inner, err := w.inner(ctx)
	if err != nil {
		return nil, err
	}
	return inner.ListenPacket(ctx, destination)
}

// inner waits for the endpoint, but not for as long as it may take to register.
func (w *WARPEndpoint) inner(ctx context.Context) (adapter.Endpoint, error) {
	timeout := time.NewTimer(C.TCPTimeout)
	defer timeout.Stop()
	select {
	case <-w.created:
	case <-timeout.C:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-w.scope.Context().Done():
		return nil, net.ErrClosed
	}
	if inner := w.current(); inner != nil {
		return inner, nil
	}
	return nil, E.New("endpoint not initialized")
}

func (w *WARPEndpoint) DisplayType() string {
	str := C.ProxyDisplayName(w.Type())
	if !w.IsReady() {
		str += " ⚠️ Connecting..."
	}
	return str
}
