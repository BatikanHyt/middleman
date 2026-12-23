package httpproxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/batikanhyt/middleman/message"
)

func (t *Transport) newHTTP2(to route, conn net.Conn) (*http.ClientConn, error) {
	maxHead := limit(t.MaxHeadBytes, defaultMaxHead)
	if maxHead == 0 {
		maxHead = hugeHead
	}
	single := &http.Transport{
		DialTLSContext:     func(context.Context, string, string) (net.Conn, error) { return conn, nil },
		Protocols:          onlyHTTP2,
		DisableCompression: true, // bodies stay as the server sent them
		IdleConnTimeout:    limit(t.IdleTimeout, defaultIdle),

		MaxResponseHeaderBytes: int64(maxHead),
		ResponseHeaderTimeout:  limit(t.ResponseTimeout, defaultStall),
		HTTP2:                  &http.HTTP2Config{WriteByteTimeout: limit(t.StallTimeout, defaultStall)},
	}
	cc, err := single.NewClientConn(context.Background(), "https", to.address)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return cc, nil
}

// addHTTP2 makes cc available for all requests until it ends.
func (t *Transport) addHTTP2(to route, cc *http.ClientConn) {
	t.keepHTTP2(to, cc)
	cc.SetStateHook(func(cc *http.ClientConn) {
		if cc.Err() != nil {
			t.dropHTTP2(to, cc)
		}
	})
}

func (t *Transport) keepHTTP2(to route, cc *http.ClientConn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.http2 == nil {
		t.http2 = make(map[route][]*http.ClientConn)
	}
	t.http2[to] = append(t.http2[to], cc)
}

func (t *Transport) dropHTTP2(to route, cc *http.ClientConn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	list := slices.DeleteFunc(t.http2[to], func(other *http.ClientConn) bool { return other == cc })
	if len(list) == 0 {
		delete(t.http2, to)
	} else {
		t.http2[to] = list
	}
}

// reserveHTTP2 returns a connection with room for another request, or nil.
func (t *Transport) reserveHTTP2(to route) *http.ClientConn {
	t.mu.Lock()
	list := slices.Clone(t.http2[to])
	t.mu.Unlock()
	for _, cc := range list {
		if cc.Reserve() == nil {
			return cc
		}
	}
	return nil
}

// sendHTTP2 sends r on a connection that has reserved room for it.
func sendHTTP2(ctx context.Context, cc *http.ClientConn, r *message.Request) (*message.Response, error) {
	req := &http.Request{
		Method: r.Method,
		URL:    r.URL,
		Host:   r.Header.Get("Host"),
		Header: http.Header{"User-Agent": nil}, // do not add one
	}
	copyHeader(req.Header, &r.Header)
	req.Header.Del("Trailer") // net/http sends it for req.Trailer
	var body *sentBody
	if r.Body != nil {
		body = &sentBody{body: &watchedBody{r.Body, func() { setTrailer(req.Trailer, &r.Trailer) }}}
		req.Body = body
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
	}
	res, err := cc.RoundTrip(req.WithContext(ctx))
	if err != nil {
		if body != nil {
			body.Close() // net/http does not do it if it finds the request invalid
		}
		return nil, err
	}
	return fromHTTPResponse(res), nil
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

// sentBody is a request body for net/http, which reads it in its own goroutine
// and may close it during a read. The body can come from a hook, so this catches
// its panics, and closes it once and only between reads.
type sentBody struct {
	body io.ReadCloser

	mu                       sync.Mutex
	reading, closing, closed bool
}

func (b *sentBody) Read(p []byte) (n int, err error) {
	b.mu.Lock()
	if b.closing {
		b.mu.Unlock()
		return 0, http.ErrBodyReadAfterClose
	}
	b.reading = true
	b.mu.Unlock()

	err = catch(func() (err error) {
		n, err = b.body.Read(p)
		return err
	})

	b.mu.Lock()
	b.reading = false
	b.mu.Unlock()
	b.closeIdle()
	return n, err
}

func (b *sentBody) Close() error {
	b.mu.Lock()
	b.closing = true
	b.mu.Unlock()
	return b.closeIdle()
}

// closeIdle closes the body if that was asked for and nothing is reading it.
func (b *sentBody) closeIdle() error {
	b.mu.Lock()
	ready := b.closing && !b.reading && !b.closed
	b.closed = b.closed || ready
	b.mu.Unlock()
	if !ready {
		return nil
	}
	return catch(b.body.Close)
}
