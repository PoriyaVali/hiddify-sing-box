package urltest

import (
	"context"
	"crypto/tls"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-mux"
	"github.com/sagernet/sing-snell"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/common/observable"
)

type HistoryStorage struct {
	access       sync.RWMutex
	delayHistory map[string]*adapter.URLTestHistory
	updateHooks  []*observable.Subscriber[struct{}]
}

func NewHistoryStorage() *HistoryStorage {
	return &HistoryStorage{
		delayHistory: make(map[string]*adapter.URLTestHistory),
	}
}

func (s *HistoryStorage) AddUpdateHook(hook *observable.Subscriber[struct{}]) {
	s.access.Lock()
	defer s.access.Unlock()
	s.updateHooks = append(s.updateHooks, hook)
}

func (s *HistoryStorage) NotifyUpdated() {
	s.access.RLock()
	defer s.access.RUnlock()
	for _, updateHook := range s.updateHooks {
		updateHook.Emit(struct{}{})
	}
}

func (s *HistoryStorage) LoadURLTestHistory(tag string) *adapter.URLTestHistory {
	if s == nil {
		return nil
	}
	s.access.RLock()
	defer s.access.RUnlock()
	return s.delayHistory[tag]
}

// failedDelay is how the outbound monitor writes a failed test.
const failedDelay = 65535

func (s *HistoryStorage) DeleteURLTestHistory(tag string) {
	s.access.Lock()
	delete(s.delayHistory, tag)
	s.access.Unlock()
	s.NotifyUpdated()
}

// StoreURLTestHistory keeps the result of an outbound that answered. A failed
// test removes the entry, as upstream does: whoever finds one here takes the
// outbound for a working one. The URL-test group adds its tolerance to the
// delay it finds, and 65535 plus anything wraps around to almost nothing - the
// group chose the dead outbound as the fastest.
//
// Entries are replaced, never changed: readers hold them without the lock.
func (s *HistoryStorage) StoreURLTestHistory(tag string, history *adapter.URLTestHistory) *adapter.URLTestHistory {
	if history == nil || history.Delay >= failedDelay {
		s.DeleteURLTestHistory(tag)
		return history
	}
	s.access.Lock()
	if old := s.delayHistory[tag]; old != nil && history.IpInfo == nil && old.IpInfo != nil {
		merged := *history
		merged.IpInfo = old.IpInfo
		history = &merged
	}
	s.delayHistory[tag] = history
	s.access.Unlock()
	s.NotifyUpdated()
	return history
}

func (s *HistoryStorage) AddOnlyIpToHistory(tag string, history *adapter.URLTestHistory) {
	if history == nil {
		return
	}
	s.access.Lock()
	if old := s.delayHistory[tag]; old != nil {
		merged := *old
		merged.IpInfo = history.IpInfo
		history = &merged
	}
	s.delayHistory[tag] = history
	s.access.Unlock()
	s.NotifyUpdated()
}

func (s *HistoryStorage) UpdateURLTestHistory(stored map[string]*adapter.URLTestHistory, deleted []string) {
	s.access.Lock()
	defer s.access.Unlock()
	for _, tag := range deleted {
		delete(s.delayHistory, tag)
	}
	maps.Copy(s.delayHistory, stored)
}

func (s *HistoryStorage) Close() error {
	s.access.Lock()
	defer s.access.Unlock()
	s.updateHooks = nil
	return nil
}

func URLTest(ctx context.Context, link string, detour N.Dialer) (uint16, error) {
	return URLTestExpected(ctx, link, detour, 0)
}

// URLTestExpected preserves legacy reachability semantics when expected is zero.
// A requested status is enforced on THIS call, not inferred from shared history.
// It still measures connection latency, not Mirage shape or useful throughput.
func URLTestExpected(ctx context.Context, link string, detour N.Dialer, expected int) (uint16, error) {
	if expected != 0 && (expected < 100 || expected > 599) {
		return 0, fmt.Errorf("invalid expected HTTP status")
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if detour == nil {
		return 0, fmt.Errorf("urltest dialer is nil")
	}
	multiplexOutbound, isMultiplexOutbound := common.Cast[adapter.OutboundWithMultiplex](detour)
	if isMultiplexOutbound && multiplexOutbound.MultiplexEnabled() {
		warmContext := adapter.ContextWithKeepSession(ctx)
		warmContext = mux.ContextWithKeepSession(warmContext)
		warmContext = contextWithQUICKeepSession(warmContext)
		warmContext = snell.ContextWithKeepSession(warmContext)
		_, err := urlTest(warmContext, link, detour, expected)
		if err != nil {
			return 0, err
		}
	}
	return urlTest(ctx, link, detour, expected)
}

func urlTest(ctx context.Context, link string, detour N.Dialer, expected int) (t uint16, err error) {
	if link == "" {
		link = "https://www.gstatic.com/generate_204"
	}
	linkURL, err := url.Parse(link)
	if err != nil {
		return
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

	start := time.Now()
	instance, err := detour.DialContext(ctx, "tcp", M.ParseSocksaddrHostPortStr(hostname, port))
	if err != nil {
		return
	}
	defer instance.Close()
	if N.NeedHandshakeForWrite(instance) {
		start = time.Now()
	}
	req, err := http.NewRequest(http.MethodHead, link, nil)
	if err != nil {
		return
	}
	select {
	case <-ctx.Done():
		err = ctx.Err()
		return
	default:
	}
	client := http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return instance, nil
			},
			TLSClientConfig: &tls.Config{
				Time:    ntp.TimeFuncFromContext(ctx),
				RootCAs: adapter.RootPoolFromContext(ctx),
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: C.TCPTimeout,
	}
	defer client.CloseIdleConnections()
	select {
	case <-ctx.Done():
		err = ctx.Err()
		return
	default:
	}
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return
	}
	resp.Body.Close()
	if expected != 0 && resp.StatusCode != expected {
		return 0, fmt.Errorf("unexpected HTTP status: got %d, want %d", resp.StatusCode, expected)
	}

	t = uint16(time.Since(start) / time.Millisecond)

	if IsUnifiedDelayFromContext(ctx) {
		select {
		case <-ctx.Done():
			err = ctx.Err()
			return
		default:
		}
		second := time.Now()
		resp, err = client.Do(req.WithContext(ctx))
		if err != nil {
			return
		}
		resp.Body.Close()
		if expected != 0 && resp.StatusCode != expected {
			return 0, fmt.Errorf("unexpected HTTP status: got %d, want %d", resp.StatusCode, expected)
		}
		t = uint16(time.Since(second) / time.Millisecond) //to avid timeout in the second call
	}
	return
}
