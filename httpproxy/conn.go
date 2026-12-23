package httpproxy

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// Conn is one client connection. It can carry many exchanges, and with HTTP/2
// several at the same time.
type Conn struct {
	ID         uint64 // unique within one Proxy
	RemoteAddr net.Addr
	Started    time.Time

	link *link // below any TLS
	data sync.Map

	// Guarded by Proxy.mu.
	idle  bool
	http2 *http.Server // if the client uses HTTP/2
}

// BytesRead returns how many bytes the client has sent so far. TLS in a tunnel
// counts as it is. If the listener removes TLS, only what was inside counts, and
// nothing of HTTP/2.
func (c *Conn) BytesRead() int64 { return c.link.read.Load() }

// BytesWritten returns how many bytes were sent to the client so far. They are
// counted like those of BytesRead.
func (c *Conn) BytesWritten() int64 { return c.link.written.Load() }

// Set stores a value for the whole connection.
func (c *Conn) Set(key, value any) { c.data.Store(key, value) }

// Get returns the value that Set stored, or nil.
func (c *Conn) Get(key any) any {
	value, _ := c.data.Load(key)
	return value
}
