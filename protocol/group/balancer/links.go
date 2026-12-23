package balancer

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// uploadStep is how much a node has to take before that counts as a sign of
// life. A large upload may get no answer before its end; a node that is gone
// takes nothing, but the system goes on accepting data for it for a while.
const uploadStep = 256 << 10

// links are the group's open connections. Each knows the node that carries it
// and when that node last showed signs of life, so that when a node stops
// working its connections can be cut - and no others.
type links struct {
	access sync.Mutex
	open   map[*link]struct{}
}

type link struct {
	group    *links
	external bool
	alive    atomic.Int64 // when data last came from the node, since clock
	taken    atomic.Int64 // how much it took since then

	inbound io.Closer // the user's side, nil if the group was asked to dial

	// Guarded by the group's lock.
	remote  io.Closer // the node's side
	node    string
	release func()
	closed  bool
}

var clock = time.Now()

// carriedBy says which node opened the connection, and puts it among the open
// ones. Until then it cannot be cut: the attempt on another node may be what
// saves it. release is called once, when the connection is closed.
func (i *link) carriedBy(node string, remote io.Closer, release func()) {
	i.received(0)
	i.group.access.Lock()
	if i.closed {
		i.group.access.Unlock()
		release()
		return
	}
	defer i.group.access.Unlock()
	i.node, i.remote, i.release = node, remote, release
	if i.group.open == nil {
		i.group.open = make(map[*link]struct{})
	}
	i.group.open[i] = struct{}{}
}

func (i *link) remove() {
	i.group.access.Lock()
	release := i.release
	i.release = nil
	i.closed = true
	delete(i.group.open, i)
	i.group.access.Unlock()
	if release != nil {
		release()
	}
}

func (i *link) received(int64) {
	i.taken.Store(0)
	i.alive.Store(int64(time.Since(clock)))
}

func (i *link) sent(n int64) {
	if i.taken.Add(n) >= uploadStep {
		i.received(0)
	}
}

// interrupt closes the connections of nodes that stopped working, except those
// on which data moved within the last idle: whatever the test says, their node
// is still there.
func (l *links) interrupt(stopped map[string]bool, idle time.Duration, external bool) (closed int) {
	now := time.Since(clock)
	var closers []io.Closer
	l.access.Lock()
	for item := range l.open {
		if !stopped[item.node] || item.external && !external || now-time.Duration(item.alive.Load()) < idle {
			continue
		}
		delete(l.open, item)
		closed++
		// Both sides: with an upload under way, whoever copies the data waits
		// for the node, and does not notice that the user's side is closed.
		closers = append(closers, item.inbound, item.remote)
	}
	l.access.Unlock()
	for _, closer := range closers {
		if closer != nil {
			// A connection through a dead node can wait for its peer to close.
			go closer.Close()
		}
	}
	return
}

func (l *links) len() int {
	l.access.Lock()
	defer l.access.Unlock()
	return len(l.open)
}

// inboundConn is the user's side of a routed connection: what is written to it
// came from the node.
func (i *link) inboundConn(conn net.Conn) net.Conn {
	return &linkedConn{bufio.NewCounterConn(conn, []N.CountFunc{i.sent}, []N.CountFunc{i.received}), i}
}

// outboundConn is the node's side of a connection the group was asked to dial.
func (i *link) outboundConn(conn net.Conn) net.Conn {
	return &linkedConn{bufio.NewCounterConn(conn, []N.CountFunc{i.received}, []N.CountFunc{i.sent}), i}
}

// Packets that were sent prove nothing: there is always room for another one.
func (i *link) inboundPacketConn(conn N.PacketConn) N.PacketConn {
	return &linkedPacketConn{bufio.NewCounterPacketConn(conn, nil, []N.CountFunc{i.received}), i}
}

func (i *link) outboundPacketConn(conn net.PacketConn) net.PacketConn {
	return &linkedNetPacketConn{bufio.NewPacketConn(conn), i}
}

type linkedConn struct {
	*bufio.CounterConn
	link *link
}

func (c *linkedConn) Close() error {
	c.link.remove()
	return c.CounterConn.Close()
}

func (c *linkedConn) Upstream() any {
	return c.CounterConn
}

type linkedPacketConn struct {
	*bufio.CounterPacketConn
	link *link
}

func (c *linkedPacketConn) Close() error {
	c.link.remove()
	return c.CounterPacketConn.Close()
}

func (c *linkedPacketConn) Upstream() any {
	return c.CounterPacketConn
}

type linkedNetPacketConn struct {
	N.NetPacketConn
	link *link
}

func (c *linkedNetPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, addr, err = c.NetPacketConn.ReadFrom(p)
	if err == nil {
		c.link.received(int64(n))
	}
	return
}

func (c *linkedNetPacketConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	destination, err = c.NetPacketConn.ReadPacket(buffer)
	if err == nil {
		c.link.received(int64(buffer.Len()))
	}
	return
}

func (c *linkedNetPacketConn) UnwrapPacketReader() (N.PacketReader, []N.CountFunc) {
	return c.NetPacketConn, []N.CountFunc{c.link.received}
}

func (c *linkedNetPacketConn) Close() error {
	c.link.remove()
	return c.NetPacketConn.Close()
}

func (c *linkedNetPacketConn) WriterReplaceable() bool {
	return true
}

func (c *linkedNetPacketConn) Upstream() any {
	return c.NetPacketConn
}
