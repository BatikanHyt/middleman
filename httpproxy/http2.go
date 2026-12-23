package httpproxy

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/batikanhyt/middleman/http1"
	"github.com/batikanhyt/middleman/internal/ascii"
	"github.com/batikanhyt/middleman/message"
)

// HTTP/2 is left to net/http. This file converts between its types and ours.

var onlyHTTP2 = func() *http.Protocols {
	p := new(http.Protocols)
	p.SetHTTP2(true)
	return p
}()

// http2HeadLimit returns the value of a MaxHeadBytes setting for net/http, where
// zero does not mean that there is no limit.
func http2HeadLimit(setting int) int {
	if n := limit(setting, defaultMaxHead); n > 0 {
		return n
	}
	return 1 << 30
}

// serveHTTP2 serves a client whose TLS handshake chose HTTP/2.
func (c *client) serveHTTP2(conn *tls.Conn) {
	var mu sync.Mutex
	ended := false
	var handlers sync.WaitGroup
	closed := make(chan struct{})
	listener := &oneConn{conn: conn, done: make(chan struct{})}
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			if ended { // net/http started this too late for OnDisconnect
				mu.Unlock()
				return
			}
			handlers.Add(1)
			mu.Unlock()
			defer handlers.Done()
			c.handleHTTP2(w, r)
		}),
		Protocols:      onlyHTTP2,
		IdleTimeout:    c.proxy.config.IdleTimeout,
		MaxHeaderBytes: http2HeadLimit(c.proxy.config.MaxHeadBytes),
		HTTP2:          &http.HTTP2Config{WriteByteTimeout: c.proxy.config.StallTimeout},
		BaseContext:    func(net.Listener) context.Context { return c.proxy.ctx },
		ErrorLog:       log.New(io.Discard, "", 0),
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				mu.Lock()
				ended = true
				mu.Unlock()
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
	if stall := c.proxy.config.StallTimeout; stall > 0 {
		body := &stallingBody{ReadCloser: r.Body, control: http.NewResponseController(w), timeout: stall}
		defer body.leave()
		r.Body = body
	}
	req := fromHTTPRequest(r)
	if r.ContentLength != 0 {
		req.Body = &watchedBody{ReadCloser: r.Body}
	}
	x := c.newExchange(req)
	if body, ok := req.Body.(*watchedBody); ok {
		trailer := &req.Trailer
		x.trailerTo = func(h *message.Header) { trailer = h }
		body.atEnd = func() {
			addHeader(trailer, r.Trailer)
			close(x.bodyRead)
		}
	}
	out := &http2Answer{w: w, x: x}
	var user string
	var refusal *message.Response
	if err := http1.Check(&req.Message, c.proxy.config.AllowProblems); err != nil {
		refusal = message.NewResponse(400, err.Error()+"\n")
	} else {
		user, refusal = c.authorize(req)
	}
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
	x.noteBody()
	x.complete()
	if !sent {
		panic(http.ErrAbortHandler) // otherwise the client sees a complete response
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
	if _, err := res.Header.AppendTo(nil); err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode > 999 {
		return message.ErrInvalidField
	}
	if err := http1.Check(&res.Message, slices.Concat(res.Problems, a.x.proxy.config.AllowProblems)); err != nil {
		return err
	}
	header := a.w.Header()
	header["Date"], header["Content-Type"] = nil, nil // do not add them
	copyHeader(header, &res.Header)
	a.hasHeader = true
	if res.Body == nil || a.x.method == "HEAD" || res.StatusCode == 204 || res.StatusCode == 304 {
		if !res.Header.Has("Content-Length") {
			header["Content-Length"] = nil // do not add one
		}
		a.w.WriteHeader(res.StatusCode)
		return nil // without Flush, so that the head ends the response, as gRPC clients expect
	}
	a.w.WriteHeader(res.StatusCode)
	control := http.NewResponseController(a.w)
	stall := a.x.proxy.config.StallTimeout
	if err := control.Flush(); err != nil {
		return err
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

func fromHTTPRequest(r *http.Request) *message.Request {
	target := *r.URL
	req := &message.Request{Method: r.Method, URL: &target}
	req.Proto = "HTTP/2.0"
	req.Header.Add("Host", r.Host)

	// HTTP/1 servers may read these in different ways, and net/http lets them
	// pass.
	others := slices.DeleteFunc(r.Header["Host"], func(host string) bool { return host == r.Host })
	if len(others) > 0 {
		req.AddProblem(message.DuplicateHost)
		r.Header["Host"] = others
	} else {
		delete(r.Header, "Host")
	}

	if r.Host != "" && !ascii.IsHost(r.Host) {
		req.AddProblem(message.BadHost)
	}

	addHeader(&req.Header, r.Header)
	if len(r.Trailer) > 0 { // net/http has moved the announcement there
		req.Header.Add("Trailer", strings.Join(slices.Sorted(maps.Keys(r.Trailer)), ", "))
	}
	return req
}

func fromHTTPResponse(r *http.Response) *message.Response {
	res := &message.Response{StatusCode: r.StatusCode}
	res.Proto = "HTTP/2.0"
	addHeader(&res.Header, r.Header)
	// Go 1.26 has another value than http.NoBody here, but then also sets a length
	// of 0 that the server did not send.
	ended := r.Body == http.NoBody || r.ContentLength == 0 && r.Header.Get("Content-Length") == ""
	if !ended {
		res.Body = &watchedBody{r.Body, func() { addHeader(&res.Trailer, r.Trailer) }}
	}
	return res
}

// watchedBody calls atEnd once, before the reader learns that the body has ended.
// The trailer is only known then.
type watchedBody struct {
	io.ReadCloser
	atEnd func()
}

func (b *watchedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF && b.atEnd != nil {
		b.atEnd()
		b.atEnd = nil
	}
	return n, err
}

// stallingBody limits how long each read waits for the client.
type stallingBody struct {
	io.ReadCloser
	timeout time.Duration

	mu      sync.Mutex
	control *http.ResponseController // nil once the handler has returned
}

func (b *stallingBody) Read(p []byte) (int, error) {
	b.setDeadline(time.Now().Add(b.timeout))
	defer b.setDeadline(time.Time{}) // the reader may pause
	return b.ReadCloser.Read(p)
}

func (b *stallingBody) setDeadline(deadline time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.control != nil {
		b.control.SetReadDeadline(deadline)
	}
}

// leave must run before the handler returns. The request may still be on its way
// to the server then, but net/http uses the writer for others. It ends the body
// itself.
func (b *stallingBody) leave() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.control = nil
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
	if c.Body == nil {
		return &c
	}
	c.Body = &watchedBody{r.Body, func() { c.Trailer = r.Trailer }}
	if c.Header.Has("Trailer") {
		c.Header.Del("Content-Length") // only chunks can have a trailer
	}
	if !c.Header.Has("Content-Length") {
		c.Header.Set("Transfer-Encoding", "chunked")
	}
	return &c
}
