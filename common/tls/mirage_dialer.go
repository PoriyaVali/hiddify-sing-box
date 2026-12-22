package tls

import (
	"context"
	"net"
	"sync"

	tf "github.com/sagernet/sing-box/common/tlsfragment"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Adaptive Mirage inside a dial (Doctor Mobile).
//
// Moving a server to the next ClientHello shape helps the connections opened
// after that. The one that found out went on waiting for an answer that was not
// coming, up to the end of the handshake timeout - a minute - with somebody's
// page behind it.
//
// So a dial whose hello is dropped makes one more connection, in the shape the
// server is on by then: at once when the first was reset, closed or refused, and
// beside the first when it is met with silence, because its answer may only be
// late. Whichever completes its handshake first is the result.
//
// One more, not one for every shape: the censor measured on MCI in September
// 2026 answered six fragmented attempts in a row by refusing every connection
// for most of a minute. It is what a reload of the page would have done.

// adaptiveMirageConfig is a config that may send its ClientHello through
// adaptive Mirage.
type adaptiveMirageConfig interface {
	// adaptiveMirage wraps conn, or returns nil when adaptive Mirage is off.
	adaptiveMirage(conn net.Conn) *tf.AdaptiveMirageConn
}

// adaptiveMirageConn returns the conn a config sends its hello through when it
// uses adaptive Mirage, nil when it does not. A conn that is one already stays:
// the dialer wraps it first, to watch it, and the config's client gets it next.
func adaptiveMirageConn(config Config, conn net.Conn) *tf.AdaptiveMirageConn {
	switch wrapper := config.(type) {
	case *KTLSClientConfig:
		return adaptiveMirageConn(wrapper.Config, conn)
	case *ECHClientConfig:
		return adaptiveMirageConn(wrapper.ECHCapableConfig, conn)
	}
	adaptive, ok := config.(adaptiveMirageConfig)
	if !ok {
		return nil
	}
	if mirageConn, wrapped := conn.(*tf.AdaptiveMirageConn); wrapped {
		return mirageConn
	}
	return adaptive.adaptiveMirage(conn)
}

// dialMirage finishes a dial whose first connection is made.
func (d *defaultDialer) dialMirage(ctx context.Context, destination M.Socksaddr, config Config, first *tf.AdaptiveMirageConn) (Conn, error) {
	var race mirageRace
	first.OnOverdue(func() {
		secondCtx, started := race.start(ctx)
		if !started {
			return
		}
		conn, answered, err := d.dialMirageAgain(secondCtx, destination, config)
		if race.finish(conn, answered, err) {
			first.Close()
		} else if conn != nil {
			conn.Close()
		}
	})
	conn, err := clientHandshake(ctx, first, config)
	if err == nil {
		if race.win() {
			return conn, nil
		}
		conn.Close()
		return race.conn, race.err
	}
	if race.wait() {
		return race.conn, race.err
	}
	if !race.started && first.Dropped() && ctx.Err() == nil {
		conn, _, err = d.dialMirageAgain(ctx, destination, config)
		return conn, err
	}
	return nil, err
}

// dialMirageAgain makes the second connection of a dial. answered reports
// whether its server took the hello, whatever became of the handshake.
func (d *defaultDialer) dialMirageAgain(ctx context.Context, destination M.Socksaddr, config Config) (tlsConn Conn, answered bool, err error) {
	conn, err := d.dialer.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		return nil, false, err
	}
	second := adaptiveMirageConn(config, conn)
	tlsConn, err = clientHandshake(ctx, second, config)
	return tlsConn, second.Answered(), err
}

// mirageRace is between the two connections of a dial whose first was met with
// silence. The second is made on another goroutine.
type mirageRace struct {
	access  sync.Mutex
	over    bool // the first has ended the dial
	started bool
	done    chan struct{} // closed once the second has ended
	cancel  func()        // ends the second
	release func()        // lets the second outlive the dial

	// The outcome of the second, once done is closed.
	decided bool // it is the dial's
	conn    Conn
	err     error
}

// start is called when the first has been met with silence. It returns the
// context for the second, unless the first has ended the dial meanwhile.
//
// The context follows the dial's until the race is over and not after that. It
// cannot be cancelled when the dial returns, because a detour may tie the
// connection to it.
func (r *mirageRace) start(dial context.Context) (context.Context, bool) {
	r.access.Lock()
	defer r.access.Unlock()
	if r.over {
		return nil, false
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(dial))
	unlink := context.AfterFunc(dial, cancel)
	r.started = true
	r.done = make(chan struct{})
	r.release = func() { unlink() }
	r.cancel = func() {
		unlink()
		cancel()
	}
	return ctx, true
}

// win is called when the first has completed. It reports whether it is the
// result, which it is unless the second was before it.
func (r *mirageRace) win() bool {
	r.access.Lock()
	defer r.access.Unlock()
	if r.decided {
		return false
	}
	r.over = true
	if r.cancel != nil {
		r.cancel()
	}
	return true
}

// finish is called with the outcome of the second and reports whether it is
// that of the dial. A failure is when the server took the hello and the
// handshake failed for another reason: the first would get no further.
func (r *mirageRace) finish(conn Conn, answered bool, err error) bool {
	r.access.Lock()
	defer r.access.Unlock()
	defer close(r.done)
	if !r.over && (err == nil || answered) {
		r.decided, r.conn, r.err = true, conn, err
		r.release()
	} else {
		r.cancel()
	}
	return r.decided
}

// wait is called when the first has failed. If there is a second it waits for
// it, and reports whether that one decides the dial.
func (r *mirageRace) wait() bool {
	r.access.Lock()
	if !r.started {
		r.over = true
		r.access.Unlock()
		return false
	}
	r.access.Unlock()
	<-r.done
	return r.decided
}
