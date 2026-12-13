package option

import (
	"net/netip"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/json/badoption"
)

type WireGuardEndpointOptions struct {
	System                     bool                             `json:"system,omitempty"`
	Name                       string                           `json:"name,omitempty"`
	MTU                        uint32                           `json:"mtu,omitempty"`
	Address                    badoption.Listable[netip.Prefix] `json:"address"`
	PrivateKey                 string                           `json:"private_key"`
	ListenPort                 uint16                           `json:"listen_port,omitempty"`
	Peers                      []WireGuardPeer                  `json:"peers,omitempty"`
	UDPTimeout                 badoption.Duration               `json:"udp_timeout,omitempty"`
	UDPMapping                 UDPNATBehavior                   `json:"udp_mapping,omitempty"`
	UDPFiltering               UDPNATBehavior                   `json:"udp_filtering,omitempty"`
	UDPNATMax                  uint32                           `json:"udp_nat_max,omitempty"`
	Workers                    int                              `json:"workers,omitempty"`
	PreallocatedBuffersPerPool uint32                           `json:"preallocated_buffers_per_pool,omitempty"` //H
	DisablePauses              bool                             `json:"disable_pauses,omitempty"`                //H
	DialerOptions

	Noise WireGuardNoiseOptions `json:"noise,omitempty"`
}

type WireGuardPeer struct {
	Address                     string                           `json:"address,omitempty"`
	Port                        uint16                           `json:"port,omitempty"`
	PublicKey                   string                           `json:"public_key,omitempty"`
	PreSharedKey                string                           `json:"pre_shared_key,omitempty"`
	AllowedIPs                  badoption.Listable[netip.Prefix] `json:"allowed_ips,omitempty"`
	PersistentKeepaliveInterval uint16                           `json:"persistent_keepalive_interval,omitempty"`
	Reserved                    []uint8                          `json:"reserved,omitempty"`
}

type WireGuardWARPEndpointOptions struct {
	System                     bool               `json:"system,omitempty"`
	Name                       string             `json:"name,omitempty"`
	ListenPort                 uint16             `json:"listen_port,omitempty"`
	UDPTimeout                 badoption.Duration `json:"udp_timeout,omitempty"`
	Workers                    int                `json:"workers,omitempty"`
	PreallocatedBuffersPerPool uint32             `json:"preallocated_buffers_per_pool,omitempty"`
	DisablePauses              bool               `json:"disable_pauses,omitempty"`
	Profile                    WARPProfile        `json:"profile,omitempty"`
	DialerOptions

	UniqueIdentifier string                `json:"unique_identifier,omitempty"` //h
	ServerOptions                          //H
	Noise            WireGuardNoiseOptions `json:"noise,omitempty"` //H
	*C.WARPConfig                          //H
	MTU              uint32                `json:"mtu,omitempty"`
}

type WARPProfile struct {
	ID         string `json:"id,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	AuthToken  string `json:"auth_token,omitempty"`
	Recreate   bool   `json:"recreate,omitempty"`
	Detour     string `json:"detour,omitempty"`
	License    string `json:"license,omitempty"`
}
