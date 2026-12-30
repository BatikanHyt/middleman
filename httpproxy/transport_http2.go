package httpproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/batikanhyt/middleman/message"
)

// http2Conn is one HTTP/2 connection to a server.
type http2Conn struct {
	*http.ClientConn
	server Server
	route  route

	// sending has a value while a request has reserved room but its head is not sent.
	// There must be only one: net/http sends one head at a time, and if the server
	// lowers its limit, that one waits until the reservations of others are gone.
	sending chan struct{}

	// Transport.mu guards these.
	active    int    // requests that are not over
	idleSince uint64 // the Transport.turn when it became idle, or 0
}

// unused reports whether nobody needs cc. InFlight alone is not enough: it counts a
// cancelled request until the server answers a ping. active alone is not either: a
// request counts there until its response body is closed or its context is done.
// InFlight also misses a request that waits to be sent. The caller holds Transport.mu.
func (cc *http2Conn) unused() bool {
	return cc.active == 0 || len(cc.sending) == 0 && cc.InFlight() == 0
}

func (t *Transport) newHTTP2(to route, conn *serverConn) (*http2Conn, error) {
	single := &http.Transport{
		DialTLSContext:     func(context.Context, string, string) (net.Conn, error) { return conn.Conn, nil },
		Protocols:          onlyHTTP2,
		DisableCompression: true, // bodies stay as the server sent them
		IdleConnTimeout:    t.idleTimeout(),

		MaxResponseHeaderBytes: int64(http2HeadLimit(t.MaxHeadBytes)),
		ResponseHeaderTimeout:  t.responseTimeout(),
		HTTP2:                  &http.HTTP2Config{WriteByteTimeout: t.stallTimeout()},
	}
	cc, err := single.NewClientConn(context.Background(), "https", to.address)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &http2Conn{ClientConn: cc, server: conn.server, route: to, sending: make(chan struct{}, 1)}, nil
}

// closeAfterUse closes cc once its reserved request is done.
func closeAfterUse(cc *http2Conn) {
	cc.SetStateHook(func(*http.ClientConn) {
		if cc.InFlight() == 0 {
			cc.Close()
		}
	})
}

// addHTTP2 makes cc available for all requests until it ends, or has been idle for
// longest while there are too many.
func (t *Transport) addHTTP2(cc *http2Conn) {
	t.mu.Lock()
	if t.http2 == nil {
		t.http2 = make(map[route][]*http2Conn)
	}
	t.http2[cc.route] = append(t.http2[cc.route], cc)
	t.mu.Unlock()
	// In a goroutine, because cc also calls this while t.mu is held.
	cc.SetStateHook(func(*http.ClientConn) { go t.checkHTTP2(cc) })
	t.checkHTTP2(cc)
}

// checkHTTP2 runs when cc may have become idle or ended. It closes cc if it has
// ended, or the longest idle connection if there are too many now.
func (t *Transport) checkHTTP2(cc *http2Conn) {
	t.mu.Lock()
	var remove *http2Conn
	switch {
	case !slices.Contains(t.http2[cc.route], cc):
	case cc.Err() != nil:
		remove = cc
	case cc.idleSince == 0 && cc.unused():
		t.turn++
		cc.idleSince = t.turn
		remove = t.excessHTTP2(cc.route)
	}
	if remove != nil {
		t.removeHTTP2(remove)
	}
	t.mu.Unlock()
	if remove != nil {
		remove.Close()
	}
}

// excessHTTP2 returns the connection to close now that another one to the server
// became idle, or nil. The limits are those of put. The caller holds t.mu.
func (t *Transport) excessHTTP2(to route) *http2Conn {
	var oldest *http2Conn
	idle := 0
	count := func(list []*http2Conn) {
		for _, cc := range list {
			if cc.idleSince == 0 {
				continue
			}
			idle++
			if oldest == nil || cc.idleSince < oldest.idleSince {
				oldest = cc
			}
		}
	}
	if count(t.http2[to]); idle > maxIdlePerHost {
		return oldest
	}
	oldest, idle = nil, 0
	for _, list := range t.http2 {
		count(list)
	}
	if idle > maxIdle {
		return oldest
	}
	return nil
}

// removeHTTP2 forgets cc. The caller holds t.mu.
func (t *Transport) removeHTTP2(cc *http2Conn) {
	list := slices.DeleteFunc(t.http2[cc.route], func(other *http2Conn) bool { return other == cc })
	if len(list) == 0 {
		delete(t.http2, cc.route)
	} else {
		t.http2[cc.route] = list
	}
}

// reserveHTTP2 returns a connection with room for another request, or nil. The
// caller must call sendHTTP2, for which others wait.
func (t *Transport) reserveHTTP2(ctx context.Context, to route) *http2Conn {
	ctx, cancel := withLimit(ctx, t.dialTimeout())
	defer cancel()
	t.mu.Lock()
	list := slices.Clone(t.http2[to])
	t.mu.Unlock()
	for _, cc := range list {
		if cc.Available() == 0 {
			continue
		}
		select {
		case cc.sending <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		if t.use(cc) {
			return cc
		}
		<-cc.sending
	}
	return nil
}

// use reserves room on cc, if it has any. It holds t.mu, so that nobody closes the
// connection as idle in between.
func (t *Transport) use(cc *http2Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !slices.Contains(t.http2[cc.route], cc) || cc.Reserve() != nil {
		return false
	}
	cc.active++
	cc.idleSince = 0
	return true
}

// releaseHTTP2 runs once for each request that active counts.
func (t *Transport) releaseHTTP2(cc *http2Conn) {
	t.mu.Lock()
	cc.active--
	over := cc.active == 0 && !slices.Contains(t.http2[cc.route], cc) // nobody can use it again
	t.mu.Unlock()
	if over {
		cc.Close()
		return
	}
	t.checkHTTP2(cc)
}

// errNoRoom means that a server lowered its limit just before a request was sent,
// and that no other request ended in time.
var errNoRoom = errors.New("httpproxy: the server allows no more requests on this connection")

// sendHTTP2 sends r on a connection that has reserved room for it.
func (t *Transport) sendHTTP2(ctx context.Context, cc *http2Conn, r *message.Request) (*message.Response, error) {
	sendCtx, cancel := context.WithCancelCause(ctx)
	release := sync.OnceFunc(func() {
		cancel(nil)
		t.releaseHTTP2(cc)
	})
	headSent := make(chan struct{})
	sent := sync.OnceFunc(func() {
		close(headSent)
		<-cc.sending
	})
	if timeout := t.dialTimeout(); timeout > 0 {
		go func() {
			ticker := time.NewTicker(timeout)
			defer ticker.Stop()
			for {
				select {
				case <-headSent:
					return
				case <-ticker.C:
					// If there is room, the network is slow. StallTimeout is for that.
					if cc.Available() == 0 && !isClosed(headSent) {
						cancel(errNoRoom)
						return
					}
				}
			}
		}()
	}
	sendCtx = httptrace.WithClientTrace(sendCtx, &httptrace.ClientTrace{WroteHeaders: sent})
	req := &http.Request{
		Method: r.Method,
		URL:    r.URL,
		Host:   r.Header.Get("Host"),
		Header: http.Header{"User-Agent": nil}, // do not add one
	}
	copyHeader(req.Header, &r.Header)
	req.Header.Del("Trailer") // net/http sends it for req.Trailer
	if r.Body != nil {
		req.ContentLength = -1
		if n, err := strconv.ParseInt(r.Header.Get("Content-Length"), 10, 64); err == nil {
			req.ContentLength = n
		}
		for _, names := range r.Header.Values("Trailer") {
			for name := range strings.SplitSeq(names, ",") {
				if req.Trailer == nil {
					req.Trailer = make(http.Header)
				}
				req.Trailer[http.CanonicalHeaderKey(strings.TrimSpace(name))] = nil
			}
		}
		req.Body = newPipedBody(&watchedBody{r.Body, func() { setTrailer(req.Trailer, &r.Trailer) }}, req.ContentLength)
	}
	res, err := cc.RoundTrip(req.WithContext(sendCtx))
	sent() // it may have failed before, and release looks at it
	if err != nil {
		if context.Cause(sendCtx) == errNoRoom {
			err = errNoRoom
		}
		if req.Body != nil {
			req.Body.Close() // net/http does not do it if it finds the request invalid
		}
		release()
		return nil, err
	}
	stop := context.AfterFunc(ctx, release)
	response := fromHTTPResponse(res)
	switch {
	case response.Body != nil:
		response.Body = &releasedBody{response.Body, func() { stop(); release() }}
	case r.Body == nil: // otherwise the upload may go on
		stop()
		release()
	}
	return response, nil
}

// releasedBody calls release when it is closed.
type releasedBody struct {
	io.ReadCloser
	release func()
}

func (b *releasedBody) Close() error {
	defer b.release()
	return b.ReadCloser.Close()
}

// refusedUnseen reports whether the server has promised that it did not process a
// request, so that even a POST can be sent again. Servers do so when they end a
// connection that was used for a while. net/http only has texts for that case.
func refusedUnseen(err error) bool {
	const refusedStream = 7
	if reset, ok := errors.AsType[streamError](err); ok {
		return reset.Code == refusedStream
	}
	text := err.Error()
	return text == "http2: Transport received Server's graceful shutdown GOAWAY" || text == "http2: client conn not usable"
}

// streamError has the fields that net/http asks for to fill in its own error.
type streamError struct {
	StreamID uint32
	Code     uint32
	Cause    error
}

func (streamError) Error() string { return "stream error" }

// keepBody reads a small body into memory. The returned function puts it back
// after it was sent, and reports whether it could.
func keepBody(r *message.Request) (again func() bool) {
	const limit = 64 << 10
	if r.Body == nil {
		return func() bool { return true }
	}
	length, err := strconv.ParseInt(r.Header.Get("Content-Length"), 10, 64)
	if err != nil || length > limit || r.Header.Has("Expect") {
		return func() bool { return false }
	}
	data, err := r.ReadBody(limit)
	return func() bool {
		r.Body = io.NopCloser(bytes.NewReader(data))
		return err == nil
	}
}

// setTrailer fills in the announced names. net/http sends no others.
func setTrailer(to http.Header, from *message.Header) {
	for name, value := range from.All() {
		name = http.CanonicalHeaderKey(name)
		if _, announced := to[name]; announced {
			to[name] = append(to[name], value)
		}
	}
}

// pipedBody is a request body for net/http, which closes it while reading it, and
// then waits for that read. Most bodies cannot stand the first, and a client that
// pauses its upload would make the second last. So a goroutine reads body, closes
// it and catches its panics. It starts with the first read, because until then
// net/http uses the Trailer that the end of body fills in.
type pipedBody struct {
	body   io.ReadCloser
	length int64     // or -1
	once   sync.Once // starts the goroutine, or closes a body that was never read
	r      *io.PipeReader
	w      *io.PipeWriter
}

func newPipedBody(body io.ReadCloser, length int64) *pipedBody {
	r, w := io.Pipe()
	return &pipedBody{body: body, length: length, r: r, w: w}
}

func (b *pipedBody) Read(p []byte) (int, error) {
	b.once.Do(func() { go b.copy() })
	return b.r.Read(p)
}

func (b *pipedBody) Close() error {
	b.once.Do(func() { catch(b.body.Close) })
	return b.r.Close()
}

func (b *pipedBody) copy() {
	size := int64(32 << 10)
	if 0 <= b.length && b.length < size {
		size = b.length + 1
	}
	b.w.CloseWithError(catch(func() error {
		_, err := io.CopyBuffer(b.w, b.body, make([]byte, size))
		return err
	}))
	catch(b.body.Close)
}
