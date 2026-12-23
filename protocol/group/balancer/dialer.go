package balancer

import (
	"context"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// defaultSilentAfter is how long a node may take to open a connection before a
// second node is asked as well. It is longer than adaptive Mirage takes to
// leave a shape that a carrier drops (3 s) and to get through with the next
// one: that connection should not start another.
const defaultSilentAfter = 4 * time.Second

// nodeDialer opens one connection for the group: through the node picked for it
// and, if that one fails or stays silent, through one other - never more. The
// connection manager uses it in the place of an outbound.
type nodeDialer struct {
	adapter.Outbound // the node picked first; it names the connection in the log
	group            *Balancer
	metadata         *adapter.InboundContext
	link             *link
}

var _ dialer.ParallelNetworkDialer = (*nodeDialer)(nil)

func (d *nodeDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return open(ctx, d, network, func(ctx context.Context, node adapter.Outbound) (net.Conn, error) {
		return node.DialContext(ctx, network, destination)
	})
}

func (d *nodeDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return open(ctx, d, N.NetworkUDP, func(ctx context.Context, node adapter.Outbound) (net.PacketConn, error) {
		return node.ListenPacket(ctx, destination)
	})
}

func (d *nodeDialer) DialParallelNetwork(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy, fallbackDelay time.Duration) (net.Conn, error) {
	return open(ctx, d, network, func(ctx context.Context, node adapter.Outbound) (net.Conn, error) {
		if parallelDialer, isParallel := node.(dialer.ParallelNetworkDialer); isParallel {
			return parallelDialer.DialParallelNetwork(ctx, network, destination, destinationAddresses, strategy, fallbackDelay)
		} else if len(destinationAddresses) > 0 {
			return N.DialSerial(ctx, node, network, destination, destinationAddresses)
		}
		return node.DialContext(ctx, network, destination)
	})
}

type packetConnWithDestination struct {
	net.PacketConn
	destination netip.Addr
}

func (d *nodeDialer) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	conn, err := open(ctx, d, N.NetworkUDP, func(ctx context.Context, node adapter.Outbound) (result packetConnWithDestination, err error) {
		if parallelDialer, isParallel := node.(dialer.ParallelNetworkDialer); isParallel {
			result.PacketConn, result.destination, err = parallelDialer.ListenSerialNetworkPacket(ctx, destination, destinationAddresses, strategy)
		} else if len(destinationAddresses) > 0 {
			result.PacketConn, result.destination, err = N.ListenSerial(ctx, node, destination, destinationAddresses)
		} else if packetDialer, withDestination := node.(dialer.PacketDialerWithDestination); withDestination {
			result.PacketConn, result.destination, err = packetDialer.ListenPacketWithDestination(ctx, destination)
		} else {
			result.PacketConn, err = node.ListenPacket(ctx, destination)
		}
		return
	})
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return conn.PacketConn, conn.destination, nil
}

type attempt[T io.Closer] struct {
	node    adapter.Outbound
	conn    T
	err     error
	release func() // lets go of the attempt's context without ending it
}

// attemptContext is the context of one attempt: it ends with the caller's, and
// has the caller's deadline.
type attemptContext struct {
	context.Context
	parent context.Context
}

func (c attemptContext) Deadline() (time.Time, bool) {
	return c.parent.Deadline()
}

// open runs dial on the picked node and, when that is no use, on one other.
func open[T io.Closer](ctx context.Context, d *nodeDialer, network string, dial func(ctx context.Context, node adapter.Outbound) (T, error)) (conn T, err error) {
	results := make(chan attempt[T], 2)
	start := func(node adapter.Outbound) (cancel context.CancelFunc) {
		// Some transports tie a connection to the context it was dialed with,
		// so the context of the attempt that succeeds must stay as it is for
		// as long as the connection is open; only the other one's is ended.
		nodeCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		stop := context.AfterFunc(ctx, cancel)
		go func() {
			conn, err := dial(attemptContext{nodeCtx, ctx}, node)
			if err != nil {
				cancel()
			}
			results <- attempt[T]{node, conn, err, func() { stop() }}
		}()
		return cancel
	}
	picked := d.Outbound
	started := time.Now()
	cancelPicked := start(picked)
	silent := time.NewTimer(d.group.silentAfter(picked))
	defer silent.Stop()

	var (
		other       adapter.Outbound
		cancelOther context.CancelFunc
		waiting     = 1
		failures    []error
	)
	second := func() bool {
		if other != nil || ctx.Err() != nil {
			return false
		}
		other = d.group.strategyFn.Other(*d.metadata, network, picked.Tag())
		if other == nil {
			return false
		}
		cancelOther = start(other)
		waiting++
		return true
	}
	for {
		select {
		case <-ctx.Done():
			// Not every dialer looks at its context while it waits.
			go closeLate(results, waiting)
			return conn, ctx.Err()
		case <-silent.C:
			if second() {
				d.group.logger.DebugContext(ctx, "no answer from ", picked.Tag(), " in ", time.Since(started).Round(time.Millisecond), ", also trying ", other.Tag())
			}
			continue
		case result := <-results:
			waiting--
			if result.err != nil {
				result.release()
				if result.node == other {
					result.err = E.Cause(result.err, "then using outbound/", other.Type(), "[", other.Tag(), "]")
				}
				failures = append(failures, result.err)
				if result.node == picked && second() {
					d.group.logger.DebugContext(ctx, picked.Tag(), " failed, trying ", other.Tag(), ": ", result.err)
				}
				if waiting > 0 {
					continue
				}
				if !E.IsClosedOrCanceled(result.err) && ctx.Err() == nil {
					// Nobody got through. Perhaps nobody can.
					d.group.monitor.RequestTest(picked.Tag())
				}
				return conn, E.Errors(failures...)
			}
			if waiting > 0 {
				// Whoever is late is closed.
				if result.node == picked {
					cancelOther()
				} else {
					cancelPicked()
				}
				go closeLate(results, waiting)
			}
			d.link.carriedBy(result.node.Tag(), result.conn, result.release)
			d.group.opened(d.metadata, network, picked, result.node, failures)
			return result.conn, nil
		}
	}
}

func closeLate[T io.Closer](results <-chan attempt[T], waiting int) {
	for range waiting {
		late := <-results
		late.release()
		if late.err == nil {
			late.conn.Close()
		}
	}
}
