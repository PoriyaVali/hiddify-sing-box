package balancer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

var strategies = []string{StrategyLowestDelay, StrategyRoundRobin, StrategyConsistentHashing, StrategyStickySessions}

func inLab(t *testing.T, name string, test func(t *testing.T)) {
	t.Run(name, func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, test)
	})
}

func fourNodes() []*testNode {
	return []*testNode{
		newNode("a", 60*time.Millisecond),
		newNode("b", 80*time.Millisecond),
		newNode("c", 100*time.Millisecond),
		newNode("d", 120*time.Millisecond),
	}
}

// A node goes away between two tests, which are minutes apart. No connection
// may pay for that with more than a few seconds, and none with more than one
// attempt on another node.
func TestADeadNodeCostsNoConnection(t *testing.T) {
	t.Parallel()
	for _, strategy := range strategies {
		for _, how := range []struct {
			name  string
			state nodeState
			most  time.Duration
			// tried is how often the dead node is tried again at most.
			tried int
		}{
			{"refusing", refusing, time.Second, 2},
			{"silent", silent, 5 * time.Second, 25},
		} {
			inLab(t, strategy+" "+how.name, func(t *testing.T) {
				l := newLab(t, strategy, fourNodes()...)
				require.NoError(t, ping(l.connect()))
				var dead *testNode
				for _, node := range l.nodes {
					if dials, _ := node.count(); dials > 0 {
						dead = node
					}
				}
				before := l.dials()
				dead.set(how.state, 0)

				const connections = 160
				results := make(chan time.Duration, connections)
				for range connections {
					go func() {
						started := time.Now()
						conn := l.connect()
						defer conn.Close()
						if ping(conn) != nil {
							results <- time.Hour
							return
						}
						results <- time.Since(started)
					}()
					time.Sleep(250 * time.Millisecond)
				}
				var slowest time.Duration
				for range connections {
					slowest = max(slowest, <-results)
				}
				require.Less(t, slowest, how.most, "a connection waited for the dead node, or failed")
				total := 0
				for tag, dials := range l.dials() {
					total += dials - before[tag]
				}
				tried := l.dials()[dead.tag] - before[dead.tag]
				require.LessOrEqual(t, tried, how.tried, "the dead node was tried again and again")
				require.LessOrEqual(t, total, connections+tried, "more than one other node was tried for a connection")
			})
		}
	}
}

// Results move up and down all the time. That decides where new connections go;
// it is no reason to break a download or a call on a node that works.
func TestResultsCutNoConnection(t *testing.T) {
	t.Parallel()
	for _, strategy := range strategies {
		inLab(t, strategy, func(t *testing.T) {
			l := newLab(t, strategy, fourNodes()...)
			var calls []net.Conn
			for range 12 {
				calls = append(calls, l.connect())
			}
			for round := range 6 {
				for i, node := range l.nodes {
					node.set(up, time.Duration(60+400*((round+i)%4))*time.Millisecond)
				}
				time.Sleep(10*time.Minute + time.Second)
				for _, call := range calls {
					require.NoError(t, ping(call))
				}
			}
			for _, node := range l.nodes {
				node.access.Lock()
				require.GreaterOrEqual(t, node.tests, 7, "%s was not tested in every interval", node.tag)
				node.access.Unlock()
			}
		})
	}
}

// When a node goes away, the connections that wait on it are closed as soon as
// that is certain, so that their apps open new ones. A connection whose node
// still delivers stays, whatever the test says, and so do those of other nodes.
func TestOnlyConnectionsThatADeadNodeLeftWaitingAreCut(t *testing.T) {
	t.Parallel()
	for _, how := range []struct {
		name  string
		state nodeState
	}{
		{"silent", silent},
		{"fails its tests", failsTests},
	} {
		inLab(t, how.name, func(t *testing.T) {
			l := newLab(t, StrategyRoundRobin, fourNodes()...)
			waiting, busy := map[*testNode]net.Conn{}, map[*testNode]net.Conn{}
			for range 2 * len(l.nodes) { // round robin: two for each node
				before := l.dials()
				conn := l.connect()
				require.NoError(t, ping(conn))
				for _, node := range l.nodes {
					if dials, _ := node.count(); dials > before[node.tag] {
						if waiting[node] == nil {
							waiting[node] = conn
						} else {
							busy[node] = conn
						}
					}
				}
			}
			require.Len(t, busy, len(l.nodes))

			dead := l.nodes[0]
			dead.set(how.state, 60*time.Millisecond)
			cut := func(conn net.Conn) bool {
				conn.SetReadDeadline(time.Now().Add(time.Millisecond))
				_, err := conn.Read(make([]byte, 1))
				return !errors.Is(err, os.ErrDeadlineExceeded)
			}
			for range 11 * 60 {
				time.Sleep(time.Second)
				for node, conn := range busy {
					if node != dead || how.state == failsTests {
						require.NoError(t, ping(conn), "a connection was cut although data still came in")
					} else {
						// A call goes on talking. The system has room for that,
						// with or without somebody at the other end.
						conn.Write([]byte("x"))
					}
				}
			}
			require.True(t, cut(waiting[dead]), "a connection was left waiting on a dead node")
			require.False(t, cut(waiting[l.nodes[1]]), "a connection was cut on a node that works")
			require.Equal(t, how.state == silent, cut(busy[dead]))
		})
	}
}

// Nothing comes back from the server before the end of an upload.
func TestAnUploadIsNoIdleConnection(t *testing.T) {
	t.Parallel()
	for _, how := range []struct {
		name  string
		state nodeState
	}{
		{"silent", silent},
		{"fails its tests", failsTests},
	} {
		inLab(t, how.name, func(t *testing.T) {
			l := newLab(t, StrategyLowestDelay, fourNodes()...)
			conn := l.connectTo(adapter.InboundContext{Destination: sinkServer})
			result := make(chan error, 1)
			go func() { // 320 KB/s for a minute
				for range 300 {
					if _, err := conn.Write(make([]byte, 64<<10)); err != nil {
						result <- err
						return
					}
					time.Sleep(200 * time.Millisecond)
				}
				result <- nil
			}()
			time.Sleep(10 * time.Second)
			require.Equal(t, 1, l.dials()["a"])
			l.nodes[0].set(how.state, 60*time.Millisecond)
			require.NoError(t, l.monitor.TestNow("a")) // others follow, as it fails
			time.Sleep(40 * time.Second)
			require.NotEqual(t, "a", l.group.Now())
			if how.state == silent {
				require.Len(t, result, 1, "an upload was left waiting on a dead node")
				require.Error(t, <-result)
			} else {
				require.Empty(t, result, "an upload was cut although the node took the data")
				require.NoError(t, <-result)
			}
		})
	}
}

// Everything is out of reach for a while: a lift, a tunnel. Then some of the
// nodes come back, and nothing but the user's own connections can tell.
func TestTheWayBackAfterAnOutage(t *testing.T) {
	t.Parallel()
	for _, strategy := range strategies {
		inLab(t, strategy, func(t *testing.T) {
			l := newLab(t, strategy, fourNodes()...)
			require.NoError(t, ping(l.connect()))
			for _, node := range l.nodes {
				node.set(refusing, 0)
			}
			for range 5 * 60 {
				conn := l.connect()
				require.Error(t, ping(conn))
				time.Sleep(time.Second)
			}
			// Each connection goes to one node only while all are known to be out.
			before := l.dials()
			for range 40 {
				require.Error(t, ping(l.connect()))
			}
			total := 0
			for tag, dials := range l.dials() {
				require.Equal(t, before[tag]+10, dials, "every node has the same chance to be the first that is back")
				total += dials - before[tag]
			}
			require.Equal(t, 40, total)

			l.nodes[2].set(up, 100*time.Millisecond)
			l.nodes[3].set(up, 120*time.Millisecond)
			failed := 0
			for ping(l.connect()) != nil {
				failed++
				require.Less(t, failed, 3)
			}
			time.Sleep(time.Second) // for the test that this asked for
			for range 20 {
				require.NoError(t, ping(l.connect()))
			}
		})
	}
}

// A connection fails because of where it goes. No node is to blame.
func TestADeadDestinationDisturbsNobody(t *testing.T) {
	t.Parallel()
	inLab(t, "two attempts and no more", func(t *testing.T) {
		l := newLab(t, StrategyLowestDelay, fourNodes()...)
		require.Equal(t, "a", l.group.Now())
		for i := range 10 {
			conn := l.connectTo(adapter.InboundContext{Destination: M.ParseSocksaddrHostPort("nowhere", 443)})
			require.Error(t, ping(conn))
			total := 0
			for _, dials := range l.dials() {
				total += dials
			}
			require.Equal(t, 2*(i+1), total)
			require.Equal(t, "a", l.group.Now())
		}
		require.NoError(t, ping(l.connect()))
	})
}

func TestTheOtherAttemptIsCleanedUp(t *testing.T) {
	t.Parallel()
	inLab(t, "the winner keeps its context", func(t *testing.T) {
		l := newLab(t, StrategyLowestDelay, fourNodes()...)
		l.nodes[0].set(silent, 0)
		ctx, cancel := context.WithCancel(l.ctx)
		conn, err := l.group.DialContext(ctx, N.NetworkTCP, echoServer)
		require.NoError(t, err)
		defer conn.Close()
		time.Sleep(time.Minute)
		// Some transports close a connection together with the context that it
		// was dialed with.
		require.Error(t, l.nodes[0].last.Err(), "the attempt that lost was left running")
		require.NoError(t, l.nodes[1].last.Err(), "the attempt that won was cancelled")
		require.NoError(t, ping(conn))
		cancel()
		synctest.Wait()
		require.Error(t, l.nodes[1].last.Err(), "the caller's context no longer ends the connection")
	})
	inLab(t, "a late connection is closed", func(t *testing.T) {
		l := newLab(t, StrategyLowestDelay, fourNodes()...)
		l.nodes[0].setDeaf(4500 * time.Millisecond) // a second attempt starts after 4.12 s
		conn, err := l.group.DialContext(l.ctx, N.NetworkTCP, echoServer)
		require.NoError(t, err)
		defer conn.Close()
		require.Equal(t, map[string]int{"a": 1, "b": 1, "c": 0, "d": 0}, l.dials())
		time.Sleep(time.Minute)
		_, open := l.nodes[0].count()
		require.Zero(t, open)
	})
	inLab(t, "the caller gives up", func(t *testing.T) {
		l := newLab(t, StrategyLowestDelay, fourNodes()...)
		for _, node := range l.nodes {
			node.setDeaf(9 * time.Second) // not every dialer looks at its context while it waits
		}
		ctx, cancel := context.WithTimeout(l.ctx, 6*time.Second)
		defer cancel()
		started := time.Now()
		_, err := l.group.DialContext(ctx, N.NetworkTCP, echoServer)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, 6*time.Second, time.Since(started))
		require.Equal(t, map[string]int{"a": 1, "b": 1, "c": 0, "d": 0}, l.dials())
		deadline, loaded := l.nodes[1].last.Deadline()
		require.True(t, loaded, "the node was not told how long the caller waits")
		require.Equal(t, started.Add(6*time.Second), deadline)
	})
}

// One failed test can be a coincidence. The second one follows after seconds.
func TestOneFailedTestCutsNothing(t *testing.T) {
	t.Parallel()
	inLab(t, "", func(t *testing.T) {
		l := newLab(t, StrategyLowestDelay, fourNodes()...)
		idle := l.connect()
		require.NoError(t, ping(idle))
		time.Sleep(time.Minute)
		l.nodes[0].set(silent, 0)
		require.NoError(t, l.monitor.TestNow("a"))
		time.Sleep(6 * time.Second)
		require.Equal(t, 1, l.monitor.OutboundsHistory("auto")["a"].Failures)
		require.Equal(t, "b", l.group.Now(), "new connections go elsewhere right away")
		l.nodes[0].set(up, 60*time.Millisecond)
		time.Sleep(time.Minute)
		require.Zero(t, l.monitor.OutboundsHistory("auto")["a"].Failures)
		require.NoError(t, ping(idle))
	})
}

// A bank asks for the password again when the address changes: a session that
// had to leave its node stays on the one it went to.
func TestASessionStaysWhereItWentTo(t *testing.T) {
	t.Parallel()
	inLab(t, "", func(t *testing.T) {
		l := newLab(t, StrategyStickySessions, fourNodes()...)
		carrier := func(session adapter.InboundContext) string {
			before := l.dials()
			require.NoError(t, ping(l.connectTo(session)))
			last := ""
			for _, node := range l.nodes {
				if state, _ := node.current(); state == up && l.dials()[node.tag] > before[node.tag] {
					last = node.tag
				}
			}
			return last
		}
		sessions := make([]adapter.InboundContext, 40)
		var left []adapter.InboundContext
		for i := range sessions {
			sessions[i] = adapter.InboundContext{Source: M.ParseSocksaddrHostPort("10.0.0.1", 1), Destination: echoServer}
			sessions[i].Source.Addr = netip.AddrFrom4([4]byte{10, 0, 1, byte(i)})
			if carrier(sessions[i]) == "a" {
				left = append(left, sessions[i])
			}
		}
		require.NotEmpty(t, left)
		l.nodes[0].set(refusing, 0)
		first := carrier(left[0]) // it fails on a, which makes a suspect
		for range 10 {
			require.Equal(t, first, carrier(left[0]))
		}
	})
}

// The first connections come before the first test has a result.
func TestAGroupStartsWithWhatTheLastSessionFound(t *testing.T) {
	t.Parallel()
	for _, strategy := range strategies {
		inLab(t, strategy, func(t *testing.T) {
			l := startLab(t, strategy, delays("a", dead, "b", dead, "c", 100, "d", dead), fourNodes()...)
			for range 5 {
				require.NoError(t, ping(l.connect()))
			}
			require.Equal(t, map[string]int{"a": 0, "b": 0, "c": 5, "d": 0}, l.dials())
		})
	}
}

func TestPackets(t *testing.T) {
	t.Parallel()
	inLab(t, "another node", func(t *testing.T) {
		l := newLab(t, StrategyLowestDelay, fourNodes()...)
		l.nodes[0].set(refusing, 0)
		conn, err := l.group.ListenPacket(l.ctx, echoServer)
		require.NoError(t, err)
		buffer := make([]byte, 10)
		_, err = conn.WriteTo([]byte("hello"), echoServer)
		require.NoError(t, err)
		n, _, err := conn.ReadFrom(buffer)
		require.NoError(t, err)
		require.Equal(t, "hello", string(buffer[:n]))
		require.Equal(t, 1, l.group.links.len())
		require.NoError(t, conn.Close())
	})
	inLab(t, "nodes that carry packets", func(t *testing.T) {
		nodes := fourNodes()
		nodes[0].networks = []string{N.NetworkTCP}
		nodes[1].networks = []string{N.NetworkTCP}
		l := newLab(t, StrategyLowestDelay, nodes...)
		require.NoError(t, ping(l.connect()))
		conn, err := l.group.ListenPacket(l.ctx, echoServer)
		require.NoError(t, err)
		defer conn.Close()
		require.Equal(t, map[string]int{"a": 1, "b": 0, "c": 1, "d": 0}, l.dials())
	})
	inLab(t, "none does", func(t *testing.T) {
		nodes := fourNodes()
		for _, node := range nodes {
			node.networks = []string{N.NetworkTCP}
		}
		l := newLab(t, StrategyRoundRobin, nodes...)
		_, err := l.group.ListenPacket(l.ctx, echoServer)
		require.Error(t, err)
		require.Equal(t, map[string]int{"a": 0, "b": 0, "c": 0, "d": 0}, l.dials())
	})
}
