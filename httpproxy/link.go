package httpproxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// link is a network connection that counts its bytes and can be watched while
// nobody reads from it. Both sides of the proxy use it.
type link struct {
	net.Conn
	read, written atomic.Int64

	onArrival func() // if set, runs once when bytes arrive
	// stallTimeout, if set, limits each write, unless a deadline was set from
	// outside, as TLS does before it closes.
	stallTimeout time.Duration
	hasDeadline  atomic.Bool

	readMu          sync.Mutex
	readStall       time.Duration // see limitReads
	hasReadDeadline bool          // set from outside

	early    [1]byte // what arrived while watching
	hasEarly bool
	err      error // why watching ended, if the connection is gone
}

// Read reads from the connection.
func (l *link) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if l.hasEarly {
		l.hasEarly = false
		p[0] = l.early[0]
		return 1, nil
	}
	if l.err != nil {
		return 0, l.err
	}
	l.readMu.Lock()
	if l.readStall > 0 && !l.hasReadDeadline {
		l.Conn.SetReadDeadline(time.Now().Add(l.readStall))
	}
	l.readMu.Unlock()
	n, err := l.Conn.Read(p)
	l.read.Add(int64(n))
	if n > 0 && l.onArrival != nil {
		l.onArrival()
		l.onArrival = nil
	}
	return n, err
}

// Write writes to the connection.
func (l *link) Write(p []byte) (int, error) {
	if l.stallTimeout > 0 && !l.hasDeadline.Load() {
		l.Conn.SetWriteDeadline(time.Now().Add(l.stallTimeout))
	}
	n, err := l.Conn.Write(p)
	l.written.Add(int64(n))
	return n, err
}

// SetWriteDeadline replaces the limit for each write, until it is called with the
// zero time.
func (l *link) SetWriteDeadline(t time.Time) error {
	l.hasDeadline.Store(!t.IsZero())
	return l.Conn.SetWriteDeadline(t)
}

// SetReadDeadline replaces the limit of limitReads, until it is called with the
// zero time.
func (l *link) SetReadDeadline(t time.Time) error {
	l.readMu.Lock()
	defer l.readMu.Unlock()
	l.hasReadDeadline = !t.IsZero()
	return l.Conn.SetReadDeadline(t)
}

// limitReads limits how long each read waits for data. Zero means no limit.
func (l *link) limitReads(timeout time.Duration) {
	l.readMu.Lock()
	defer l.readMu.Unlock()
	l.readStall = timeout
	if timeout == 0 && !l.hasReadDeadline {
		l.Conn.SetReadDeadline(time.Time{})
	}
}

// CloseWrite tells the other side that nothing more will come.
func (l *link) CloseWrite() error { return closeWrite(l.Conn) }

// watch waits for ready and then calls gone if the other side disconnects.
// Nothing else may read from the link until the returned stop has been called.
func (l *link) watch(ready <-chan struct{}, gone func()) (stop func()) {
	quit, exited := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(exited)
		select {
		case <-ready:
		case <-quit:
			return
		}
		// Reading is the only portable way to notice a disconnect.
		n, err := l.Conn.Read(l.early[:])
		l.read.Add(int64(n))
		l.hasEarly = n > 0
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			l.err = err
			gone()
		}
	}()
	return func() {
		close(quit)
		l.SetReadDeadline(time.Unix(1, 0)) // interrupts the read
		<-exited
		l.SetReadDeadline(time.Time{})
	}
}

// deadline returns the end of a timeout that starts now. Zero means none.
func deadline(timeout time.Duration) time.Time {
	if timeout == 0 {
		return time.Time{}
	}
	return time.Now().Add(timeout)
}

// closeGently lets the client read the last response although it is still
// sending. Closing at once would make the system discard that response.
func (l *link) closeGently() {
	if closeWrite(l) == nil {
		l.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		io.Copy(io.Discard, l.Conn) // ends at the deadline
	}
	l.Close()
}

// closeWrite tells the other side of w that nothing more will come.
func closeWrite(w io.Writer) error {
	if half, ok := w.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.New("httpproxy: connection cannot be half closed")
}

// bufferedLink is a link of which some bytes were already read into a buffer.
type bufferedLink struct {
	*link
	r *bufio.Reader // reads from the link
}

func (l *bufferedLink) Read(p []byte) (int, error) { return l.r.Read(p) }
