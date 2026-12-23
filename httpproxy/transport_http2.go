package httpproxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/batikanhyt/middleman/message"
)

func (t *Transport) newHTTP2(to route, conn net.Conn) (*http.ClientConn, error) {
	single := &http.Transport{
		DialTLSContext:     func(context.Context, string, string) (net.Conn, error) { return conn, nil },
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
	return cc, nil
}

// closeAfterUse closes cc once its reserved request is done.
func closeAfterUse(cc *http.ClientConn) {
	cc.SetStateHook(func(cc *http.ClientConn) {
		if cc.InFlight() == 0 {
			cc.Close()
		}
	})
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
		req.Body = pipeBody(&watchedBody{r.Body, func() { setTrailer(req.Trailer, &r.Trailer) }}, req.ContentLength)
	}
	res, err := cc.RoundTrip(req.WithContext(ctx))
	if err != nil {
		if req.Body != nil {
			req.Body.Close() // net/http does not do it if it finds the request invalid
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

// pipeBody returns a reader for net/http that gives the bytes of body. net/http
// closes a request body while it reads it, and then waits for that read. Most
// bodies cannot stand the first, and a client that pauses its upload would make
// the second last. So body is read and closed in a goroutine of its own, which
// also catches its panics.
func pipeBody(body io.ReadCloser, length int64) *io.PipeReader {
	size := int64(32 << 10)
	if length >= 0 {
		size = min(size, length+1)
	}
	r, w := io.Pipe()
	go func() {
		w.CloseWithError(catch(func() error {
			_, err := io.CopyBuffer(w, body, make([]byte, size))
			return err
		}))
		catch(body.Close)
	}()
	return r
}
