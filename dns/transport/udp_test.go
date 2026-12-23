package transport

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// lossyServer answers a question only when it has heard it a number of times,
// and remembers when that was.
type lossyServer struct {
	net.PacketConn
	lose   int
	access sync.Mutex
	heard  map[string][]time.Time
}

func newLossyServer(t *testing.T, lose int) *lossyServer {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	s := &lossyServer{PacketConn: conn, lose: lose, heard: make(map[string][]time.Time)}
	t.Cleanup(func() { conn.Close() })
	go func() {
		packet := make([]byte, 2048)
		for {
			n, client, err := conn.ReadFrom(packet)
			if err != nil {
				return
			}
			query := new(mDNS.Msg)
			if query.Unpack(packet[:n]) != nil {
				continue
			}
			name := query.Question[0].Name
			s.access.Lock()
			s.heard[name] = append(s.heard[name], time.Now())
			isLost := len(s.heard[name]) <= s.lose
			s.access.Unlock()
			if isLost {
				continue
			}
			response := new(mDNS.Msg)
			response.SetReply(query)
			response.Answer = []mDNS.RR{&mDNS.A{Hdr: mDNS.RR_Header{Name: name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)}}
			content, _ := response.Pack()
			conn.WriteTo(content, client)
		}
	}()
	return s
}

func (s *lossyServer) times(name string) int {
	s.access.Lock()
	defer s.access.Unlock()
	return len(s.heard[name])
}

func (s *lossyServer) transport(t *testing.T) *UDPTransport {
	transport := NewUDPRaw(log.NewNOPFactory().Logger(), dns.NewTransportAdapter(C.DNSTypeUDP, "test", nil), N.SystemDialer, M.SocksaddrFromNet(s.LocalAddr()))
	t.Cleanup(func() { transport.multiplexer.Close() })
	return transport
}

func ask(transport *UDPTransport, name string, timeout time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	query := new(mDNS.Msg)
	query.SetQuestion(name, mDNS.TypeA)
	query.Id = 7
	started := time.Now()
	response, err := transport.Exchange(ctx, query)
	if err == nil && (response.Id != query.Id || response.Question[0].Name != name || len(response.Answer) != 1) {
		panic(response.String())
	}
	return time.Since(started), err
}

func TestLostDNSPacketIsSentAgain(t *testing.T) {
	t.Parallel()
	for lose, want := range []time.Duration{0, time.Second, 3 * time.Second} {
		t.Run(want.String(), func(t *testing.T) {
			t.Parallel()
			server := newLossyServer(t, lose)
			transport := server.transport(t)
			var group sync.WaitGroup
			for _, name := range []string{"a.example.", "b.example.", "c.example."} {
				group.Go(func() {
					took, err := ask(transport, name, C.DNSTimeout)
					require.NoError(t, err)
					require.InDelta(t, want.Seconds(), took.Seconds(), 0.7)
				})
			}
			group.Wait()
			time.Sleep(1500 * time.Millisecond)
			require.Equal(t, lose+1, server.times("a.example."), "nothing is sent once there is an answer")
		})
	}
}

func TestSilentDNSServerIsNotFlooded(t *testing.T) {
	t.Parallel()
	server := newLossyServer(t, 100)
	_, err := ask(server.transport(t), "a.example.", 3500*time.Millisecond)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	time.Sleep(4 * time.Second)
	require.Equal(t, 3, server.times("a.example."), "after 0, 1 and 3 seconds, and never again")
}

func TestUnreachableDNSServerIsToldAtOnce(t *testing.T) {
	t.Parallel()
	server := newLossyServer(t, 0)
	server.Close()
	transport := NewUDPRaw(log.NewNOPFactory().Logger(), dns.NewTransportAdapter(C.DNSTypeUDP, "test", nil), N.SystemDialer, M.SocksaddrFromNet(server.LocalAddr()))
	defer transport.multiplexer.Close()
	took, err := ask(transport, "a.example.", 5*time.Second)
	require.Error(t, err)
	require.Less(t, took, time.Second)
}
