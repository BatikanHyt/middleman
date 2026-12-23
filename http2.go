package middleman

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/batikanhyt/middleman/message"
)

// HTTP/2 is left to net/http. This file converts between its types and ours.

var onlyHTTP2 = func() *http.Protocols {
	p := new(http.Protocols)
	p.SetHTTP2(true)
	return p
}()

// serveHTTP2 serves a client whose TLS handshake chose HTTP/2.
func (c *client) serveHTTP2(conn *tls.Conn) {
	var handlers sync.WaitGroup
	closed := make(chan struct{})
	listener := &oneConn{conn: conn, done: make(chan struct{})}
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlers.Add(1)
			defer handlers.Done()
			c.handleHTTP2(w, r)
		}),
		Protocols:      onlyHTTP2,
		IdleTimeout:    orDefault(c.proxy.config.IdleTimeout, 90*time.Second),
		MaxHeaderBytes: c.proxy.config.MaxHeadBytes,
		HTTP2:          &http.HTTP2Config{WriteByteTimeout: limit(c.proxy.config.StallTimeout, defaultStall)},
		BaseContext:    func(net.Listener) context.Context { return c.proxy.ctx },
		ErrorLog:       log.New(io.Discard, "", 0),
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				listener.Close()
				close(closed)
			}
		},
	}
	if !c.proxy.setHTTP2(c.Conn, server) {
		conn.Close()
		return
	}
	server.Serve(listener)
	if !listener.used {
		conn.Close()
		return
	}
	<-closed // Serve returns earlier on a graceful shutdown
	handlers.Wait()
}

// oneConn is a listener that has a single connection.
type oneConn struct {
	conn net.Conn
	used bool
	done chan struct{}
	once sync.Once
}

func (l *oneConn) Accept() (net.Conn, error) {
	if !l.used {
		l.used = true
		return l.conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConn) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *oneConn) Addr() net.Addr { return l.conn.LocalAddr() }

func (c *client) handleHTTP2(w http.ResponseWriter, r *http.Request) {
	req := fromHTTPRequest(r)
	x := c.newExchange(req)
	out := &http2Answer{w: w, x: x}
	user, refusal := c.authorize(req)
	if refusal == nil {
		refusal = c.direct(x.Exchange)
	}
	if refusal != nil {
		x.Response = refusal
		out.send()
		return
	}
	x.User = user
	var cancel context.CancelFunc
	x.ctx, cancel = context.WithCancel(context.WithValue(r.Context(), clientKey{}, c))
	defer cancel()
	sent := x.run(out)
	x.complete()
	if !sent && out.started() {
		panic(http.ErrAbortHandler) // tells the client that the body is incomplete
	}
}

// http2Answer sends a response to an HTTP/2 client.
type http2Answer struct {
	w         http.ResponseWriter
	x         *exchange
	hasHeader bool
}

func (a *http2Answer) started() bool { return a.hasHeader }

func (a *http2Answer) send() error {
	res := a.x.Response
	if res.Body != nil {
		defer res.Body.Close()
	}
	if _, err := res.Header.AppendTo(nil); err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode > 999 {
		return message.ErrInvalidField
	}
	header := a.w.Header()
	header["Date"], header["Content-Type"] = nil, nil // do not add them
	copyHeader(header, &res.Header)
	a.hasHeader = true
	a.w.WriteHeader(res.StatusCode)
	control := http.NewResponseController(a.w)
	stall := limit(a.x.proxy.config.StallTimeout, defaultStall)
	if err := control.Flush(); err != nil {
		return err
	}
	if res.Body == nil || a.x.method == "HEAD" || res.StatusCode == 204 || res.StatusCode == 304 {
		return nil
	}
	buf := make([]byte, 16<<10)
	for {
		n, err := res.Body.Read(buf)
		if n > 0 {
			if stall > 0 {
				control.SetWriteDeadline(time.Now().Add(stall))
			}
			if _, err := a.w.Write(buf[:n]); err != nil {
				return err
			}
			if err := control.Flush(); err != nil {
				return err
			}
			control.SetWriteDeadline(time.Time{}) // the server may be quiet for longer
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	for name, value := range res.Trailer.All() {
		header.Add(http.TrailerPrefix+name, value)
	}
	return nil
}

// addHTTP2 makes conn available for requests.
func (t *Transport) addHTTP2(to route, conn net.Conn) (*http.ClientConn, error) {
	single := &http.Transport{
		DialTLSContext:     func(context.Context, string, string) (net.Conn, error) { return conn, nil },
		Protocols:          onlyHTTP2,
		DisableCompression: true, // bodies stay as the server sent them
		IdleConnTimeout:    orDefault(t.IdleTimeout, 90*time.Second),

		ResponseHeaderTimeout: limit(t.ResponseTimeout, defaultStall),
		HTTP2:                 &http.HTTP2Config{WriteByteTimeout: limit(t.StallTimeout, defaultStall)},
	}
	cc, err := single.NewClientConn(context.Background(), "https", to.address)
	if err != nil {
		conn.Close()
		return nil, err
	}
	t.keepHTTP2(to, cc)
	cc.SetStateHook(func(cc *http.ClientConn) {
		if cc.Err() != nil {
			t.dropHTTP2(to, cc)
		}
	})
	return cc, nil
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

func sendHTTP2(ctx context.Context, cc *http.ClientConn, r *message.Request) (*message.Response, error) {
	if _, err := r.Header.AppendTo(nil); err != nil {
		cc.Release()
		return nil, err
	}
	req := &http.Request{
		Method: r.Method,
		URL:    r.URL,
		Host:   r.Header.Get("Host"),
		Header: http.Header{"User-Agent": nil}, // do not add one
	}
	copyHeader(req.Header, &r.Header)
	req.Header.Del("Trailer") // net/http sends it for req.Trailer
	if r.Body != nil {
		body := &sentBody{ReadCloser: r.Body, from: &r.Trailer}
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
		body.to = req.Trailer
	}
	res, err := cc.RoundTrip(req.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	return fromHTTPResponse(res), nil
}

// sentBody fills the trailer of a request once its body has ended. It is read by a
// goroutine of net/http, so it must catch the panics of a body from a hook.
type sentBody struct {
	io.ReadCloser
	from *message.Header
	to   http.Header // has the announced names; net/http sends no others
}

func (b *sentBody) Read(p []byte) (n int, err error) {
	err = catch(func() (err error) {
		n, err = b.ReadCloser.Read(p)
		return err
	})
	if err == io.EOF {
		for name := range b.to {
			b.to[name] = b.from.Values(name)
		}
	}
	return n, err
}

func fromHTTPRequest(r *http.Request) *message.Request {
	target := *r.URL
	req := &message.Request{Method: r.Method, URL: &target}
	req.Proto = "HTTP/2.0"
	req.Header.Add("Host", r.Host)
	addHeader(&req.Header, r.Header)
	if len(r.Trailer) > 0 { // net/http has moved the announcement there
		req.Header.Add("Trailer", strings.Join(slices.Sorted(maps.Keys(r.Trailer)), ", "))
	}
	if r.ContentLength != 0 {
		req.Body = &trailerBody{r.Body, &r.Trailer, &req.Trailer}
	}
	return req
}

func fromHTTPResponse(r *http.Response) *message.Response {
	res := &message.Response{StatusCode: r.StatusCode}
	res.Proto = "HTTP/2.0"
	addHeader(&res.Header, r.Header)
	if r.Body != http.NoBody {
		res.Body = &trailerBody{r.Body, &r.Trailer, &res.Trailer}
	}
	return res
}

// trailerBody copies the trailer once the body has ended, because net/http only
// knows it then.
type trailerBody struct {
	io.ReadCloser
	from *http.Header
	to   *message.Header
}

func (b *trailerBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF && b.from != nil {
		addHeader(b.to, *b.from)
		b.from = nil
	}
	return n, err
}

// addHeader adds the fields sorted by name, because net/http loses their order.
func addHeader(to *message.Header, from http.Header) {
	for _, name := range slices.Sorted(maps.Keys(from)) {
		for _, value := range from[name] {
			to.Add(name, value)
		}
	}
}

// copyHeader leaves out what only makes sense in HTTP/1.
func copyHeader(to http.Header, from *message.Header) {
	for name, value := range from.All() {
		switch strings.ToLower(name) {
		case "host", "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade":
		default:
			to.Add(name, value)
		}
	}
}

// asHTTP1 returns a copy of an HTTP/2 request for a server without HTTP/2.
func asHTTP1(r *message.Request) *message.Request {
	c := *r
	c.Proto = "HTTP/1.1"
	c.Header = r.Header.Clone()
	if c.Body != nil && !c.Header.Has("Content-Length") {
		c.Header.Set("Transfer-Encoding", "chunked")
	}
	return &c
}
