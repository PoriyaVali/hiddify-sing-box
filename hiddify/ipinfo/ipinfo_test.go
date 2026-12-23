package ipinfo

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

func serve(t *testing.T, answer string) (url string, requests *atomic.Int32) {
	requests = new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.UserAgent() == "" {
			http.Error(w, "no user agent", http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(server.Close)
	return server.URL, requests
}

// Four nodes are looked up at the same time, with the same providers.
func TestLookupsShareAProvider(t *testing.T) {
	t.Parallel()
	url, requests := serve(t, `{"ip":"203.0.113.7","country_code":"DE"}`)
	provider := &IpSbProvider{BaseProvider{URL: url}}
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			info, _, err := provider.GetIPInfo(t.Context(), nil)
			if err != nil || info.CountryCode != "DE" {
				t.Error(info, err)
			}
		})
	}
	group.Wait()
	require.EqualValues(t, 4, requests.Load())
}

func TestAnAnswerWithoutACountryIsNoAnswer(t *testing.T) {
	t.Parallel()
	limitedURL, limited := serve(t, `{"success":false,"message":"You've hit the monthly limit"}`)
	goodURL, _ := serve(t, `{"ip":"203.0.113.7","country_code":"DE"}`)
	refusing := &IpWhoIsProvider{BaseProvider{URL: limitedURL}}
	answering := &IpSbProvider{BaseProvider{URL: goodURL}}
	logger := log.NewNOPFactory().Logger()
	for range 20 { // it starts with a random one
		info, _, err := askProviders(logger, t.Context(), nil, []Provider{refusing, answering})
		require.NoError(t, err)
		require.Equal(t, "DE", info.CountryCode)
	}
	require.NotZero(t, limited.Load())

	_, _, err := askProviders(logger, t.Context(), nil, []Provider{refusing})
	require.Error(t, err)
}

func TestAnUnknownCountryIsNotACountryCode(t *testing.T) {
	t.Parallel()
	url, _ := serve(t, `{"userIp":"203.0.113.7","userCountryCode":"-"}`)
	info, _, err := (&MyIPExpertProvider{BaseProvider{URL: url}}).GetIPInfo(t.Context(), nil)
	require.NoError(t, err)
	require.Empty(t, info.CountryCode)
}
