package ipinfo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/ioutil"
	"math/rand"
	"net"
	"net/http"
	"net/url"

	C "github.com/sagernet/sing-box/constant"

	"github.com/sagernet/sing-box/log"

	"time"

	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var providers = []Provider{
	NewFreeIpApiProvider(),
	NewIpApiCoProvider(),
	NewIpApiProvider(),
	NewIpInfoIoProvider(),
	NewIpSbProvider(),
	NewIpWhoIsProvider(),
	// NewCloudflareTraceProvider(),
	NewCountryIsProvider(),
	NewMyIPExpertProvider(),
	NewMyIPioProvider(),
	NewReallyFreeGeoIPProvider(),
}

var fallbackProviders = []Provider{
	NewMyIPProvider(),
	NewCountryIsProvider(),
	// NewCloudflareTraceProvider(),
}

func GetAllIPCheckerDomainsDomains() []string {
	var domains []string
	for _, provider := range providers {
		d, err := url.Parse(provider.GetName())
		if err == nil {
			if net.ParseIP(d.Hostname()) == nil {
				domains = append(domains, d.Hostname())
			}

		}
	}
	return domains
}

// Provider interface for all IP providers.
type Provider interface {
	GetIPInfo(ctx context.Context, dialer N.Dialer) (*IpInfo, uint16, error)
	GetName() string
}

// IpInfo stores the IP information from the API response.
type IpInfo struct {
	IP          string  `json:"ip"`
	CountryCode string  `json:"country_code"`
	Region      string  `json:"region,omitempty"`
	City        string  `json:"city,omitempty"`
	ASN         int     `json:"asn,omitempty"`
	Org         string  `json:"org,omitempty"`
	Latitude    float64 `json:"latitude,omitempty"`
	Longitude   float64 `json:"longitude,omitempty"`
	PostalCode  string  `json:"postal_code,omitempty"`
}

func (ip *IpInfo) String() string {
	return fmt.Sprintf("IP: %s, Country: %s, Region: %s, City: %s, ASN: %d, Org: %s, Latitude: %.6f, Longitude: %.6f, Postal Code: %s",
		ip.IP, ip.CountryCode, ip.Region, ip.City, ip.ASN, ip.Org, ip.Latitude, ip.Longitude, ip.PostalCode)
}

// BaseProvider struct to handle common logic (HTTP request).
type BaseProvider struct {
	URL       string
	UserAgent string
}

func (p *BaseProvider) GetName() string {
	return p.URL
}

// fetchData retrieves the data from the provider's URL with a custom user agent and dialer.
func (p *BaseProvider) fetchData(ctx context.Context, detour N.Dialer) (map[string]interface{}, uint16, error) {
	link := p.URL
	linkURL, err := url.Parse(link)
	if err != nil {
		return nil, 65535, err
	}
	hostname := linkURL.Hostname()
	port := linkURL.Port()
	if port == "" {
		switch linkURL.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}

	req, err := http.NewRequest(http.MethodGet, link, nil)
	if err != nil {
		return nil, 65535, err
	}
	userAgent := p.UserAgent // the provider is shared by lookups that run at the same time
	if userAgent == "" {
		userAgent = C.DefaultBrowserAgent
	}
	req.Header.Set("User-Agent", userAgent)
	start := time.Now()
	var client http.Client
	if detour != nil {
		instance, err := detour.DialContext(ctx, "tcp", M.ParseSocksaddrHostPortStr(hostname, port))
		if err != nil {
			return nil, 65535, err
		}
		defer instance.Close()
		if earlyConn, isEarlyConn := common.Cast[N.EarlyConn](instance); isEarlyConn && earlyConn.NeedHandshake() {
			start = time.Now()
		}

		client = http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return instance, nil
				},
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		client = http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return nil, 65535, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, 65535, fmt.Errorf("non-200 response from [%s]: %d", p.URL, resp.StatusCode)
	}
	body, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		return nil, 65535, fmt.Errorf("failed to read response from [%s]: %v", p.URL, err)
	}
	t := uint16(time.Since(start) / time.Millisecond)
	var jsonResponse map[string]interface{}
	err = json.Unmarshal(body, &jsonResponse)
	if err != nil {
		return nil, 65535, fmt.Errorf("failed to parse JSON from [%s]: %v", p.URL, err)
	}

	return jsonResponse, t, nil

}

// GetIpInfo asks one provider after another, starting with a random one, until
// one knows the address that detour goes out with, and its country.
func GetIpInfo(logger log.Logger, ctx context.Context, detour N.Dialer) (*IpInfo, uint16, error) {
	info, t, err := askProviders(logger, ctx, detour, providers)
	if err != nil && ctx.Err() == nil {
		var fallbackErr error
		info, t, fallbackErr = askProviders(logger, ctx, detour, fallbackProviders)
		if fallbackErr == nil {
			return info, t, nil
		}
	}
	if err != nil {
		return nil, 65535, fmt.Errorf("unable to retrieve IP info: %w", err)
	}
	return info, t, nil
}

func askProviders(logger log.Logger, ctx context.Context, detour N.Dialer, providers []Provider) (*IpInfo, uint16, error) {
	var lastErr error
	startIndex := rand.Intn(len(providers))
	for i := range providers {
		if ctx.Err() != nil {
			return nil, 65535, ctx.Err()
		}
		provider := providers[(i+startIndex)%len(providers)]
		testCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
		ipInfo, t, err := provider.GetIPInfo(testCtx, detour)
		cancel()
		if err == nil && ipInfo.CountryCode == "" {
			// "Too many requests" comes with status 200 from some of them. It
			// used to count as an answer, and a node is looked up only once: its
			// row stayed without a flag for the rest of the session.
			err = errors.New("the answer names no country")
		}
		if err != nil {
			logger.Warn("Failed try ", i, " to get IP info: ", provider.GetName(), " ", err)
			lastErr = err
			continue
		}
		return ipInfo, t, nil
	}
	return nil, 65535, lastErr
}

// func init() {
// 	// Instantiate the providers.

// 	for _, provider := range providers {
// 		x, _, err := provider.GetIPInfo(context.Background(), nil)
// 		fmt.Printf("%s:   %++v\n%++v\n", provider, x, err)
// 	}
// 	// Get IP information.

// 	os.Exit(0)
// }
