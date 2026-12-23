package middleman

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/batikanhyt/middleman/http1"
	"github.com/batikanhyt/middleman/internal/ascii"
	"github.com/batikanhyt/middleman/message"
)

const (
	maxIdlePerHost = 32
	maxIdle        = 256
	// writeGrace is how long a finished response waits for the end of its
	// request. Usually both end together and the connections stay usable.
	writeGrace   = 50 * time.Millisecond
	defaultStall = 5 * time.Minute
)

// RoundTripper sends a request to the server that Request.URL names, and
// returns the response once its head has arrived. The response body is still
// streaming then, and cancelling ctx ends it. The request body may still be in
// use too, so callers must not touch it again.
//
// A 101 response has a Body that is also an io.Writer. It is the connection to
// the server, which now speaks the other protocol.
type RoundTripper interface {
	RoundTrip(ctx context.Context, r *message.Request) (*message.Response, error)
}

// Transport is the default RoundTripper. It keeps idle connections for later
// requests. HTTP/1 requests are sent with HTTP/1. HTTP/2 requests are sent with
// HTTP/2 if the server supports it.
//
// The zero value is ready to use. Its fields must not change after the first
// request.
type Transport struct {
	TLS         *tls.Config   // for https; nil means the usual certificate checks
	DialTimeout time.Duration // for TCP, and again for TLS; default 10 s
	IdleTimeout time.Duration // default 90 s

	// ResponseTimeout is how long a server may take to start its answer once it
	// has the whole request. StallTimeout is how long it may take none of the
	// data that is ready for it. Both are 5 minutes by default, and a negative
	// value means no limit.
	ResponseTimeout time.Duration
	StallTimeout    time.Duration // for HTTP/2, this counts for the whole connection

	// Dial opens the TCP connections, for example through another proxy or only
	// to some addresses. The default is a net.Dialer. DialTimeout applies to both.
	Dial func(ctx context.Context, address string) (net.Conn, error)

	// AllowMalformed accepts responses that break the rules of HTTP/1. See
	// Config.AllowMalformed.
	AllowMalformed bool

	mu    sync.Mutex
	idle  map[route][]*upstream // most recently used last
	count int
	http2 map[route][]*http.ClientConn // also those in use
}

// route is what a connection must have in common with a request to carry it.
type route struct {
	scheme, address string
	serverName      string // for TLS
}

func (r route) String() string { return r.scheme + "://" + r.address }

// upstream is one HTTP/1 connection to a server.
type upstream struct {
	*link
	route     route
	reader    *http1.Reader
	stopWatch func()      // set while idle
	expiry    *time.Timer // set while idle

	refusedHTTP2 bool // the server was asked for HTTP/2 but chose HTTP/1.1
	// loggedIn means that the server may take every request on this connection
	// for one of the same user. Only the client connection owner may use it then.
	loggedIn bool
	owner    *Conn
}

// RoundTrip implements RoundTripper.
func (t *Transport) RoundTrip(ctx context.Context, r *message.Request) (*message.Response, error) {
	to, err := routeTo(ctx, r.URL)
	if err != nil {
		return nil, err
	}

	// The server may close an idle connection just as we use it. Then a request
	// that is safe to repeat gets one new connection.
	wantsHTTP2 := r.Proto == "HTTP/2.0" && to.scheme == "https"
	if wantsHTTP2 {
		if cc := t.reserveHTTP2(to); cc != nil {
			res, err := sendHTTP2(ctx, cc, r)
			if err == nil || cc.Err() == nil || ctx.Err() != nil || !repeatable(r) {
				return res, err
			}
		}
	}
	if u := t.take(to, clientConn(ctx)); u != nil && len(r.Problems) > 0 {
		t.put(u) // a malformed request could spoil the connection for others
	} else if u != nil {
		before := u.read.Load()
		res, err := t.send(ctx, u, r)
		if err == nil || u.read.Load() != before || ctx.Err() != nil || !repeatable(r) {
			return res, err
		}
	}

	protocols := []string{"http/1.1"}
	if wantsHTTP2 {
		protocols = []string{"h2", "http/1.1"}
	}
	conn, protocol, err := t.dial(ctx, to, protocols)
	if err != nil {
		return nil, err
	}
	if protocol == "h2" {
		cc, err := t.addHTTP2(to, conn)
		if err != nil {
			return nil, err
		}
		return sendHTTP2(ctx, cc, r)
	}
	u := t.newUpstream(to, conn)
	u.refusedHTTP2 = wantsHTTP2
	return t.send(ctx, u, r)
}

// ready returns the protocol of a connection that is ready for another request,
// or "". It is the protocol that the server would choose from protocols.
func (t *Transport) ready(to route, protocols []string) string {
	wantsHTTP2 := slices.Contains(protocols, "h2")
	t.mu.Lock()
	defer t.mu.Unlock()
	if wantsHTTP2 && slices.ContainsFunc(t.http2[to], func(cc *http.ClientConn) bool { return cc.Available() > 0 }) {
		return "h2"
	}
	if slices.ContainsFunc(t.idle[to], func(u *upstream) bool {
		return !u.loggedIn && (u.refusedHTTP2 || !wantsHTTP2)
	}) {
		return "http/1.1"
	}
	return ""
}

// connect opens a connection for later requests and returns its protocol.
func (t *Transport) connect(ctx context.Context, to route, protocols []string) (string, error) {
	conn, protocol, err := t.dial(ctx, to, protocols)
	if err != nil {
		return "", err
	}
	if protocol == "h2" {
		_, err := t.addHTTP2(to, conn)
		return protocol, err
	}
	u := t.newUpstream(to, conn)
	u.refusedHTTP2 = slices.Contains(protocols, "h2")
	t.put(u)
	return "http/1.1", nil
}

// CloseIdleConnections closes the connections that no request uses.
func (t *Transport) CloseIdleConnections() {
	t.mu.Lock()
	idle, http2 := t.idle, t.http2
	t.idle, t.count, t.http2 = nil, 0, nil
	t.mu.Unlock()
	for _, list := range idle {
		for _, u := range list {
			u.leaveIdle()
			u.Close()
		}
	}
	for to, list := range http2 {
		for _, cc := range list {
			if cc.InFlight() == 0 {
				cc.Close()
			} else {
				t.keepHTTP2(to, cc)
			}
		}
	}
}

// clientKey is the context key for the *client that a request is from.
type clientKey struct{}

func clientConn(ctx context.Context) *Conn {
	if c, _ := ctx.Value(clientKey{}).(*client); c != nil {
		return c.Conn
	}
	return nil
}

func routeTo(ctx context.Context, u *url.URL) (route, error) {
	var port string
	switch {
	case u == nil || u.Hostname() == "":
		return route{}, errors.New("middleman: request URL has no host")
	case u.Scheme == "http":
		port = "80"
	case u.Scheme == "https":
		port = "443"
	default:
		return route{}, fmt.Errorf("middleman: unsupported URL scheme %q", u.Scheme)
	}
	if u.Port() != "" {
		port = u.Port()
	}
	to := route{scheme: u.Scheme, address: net.JoinHostPort(u.Hostname(), port)}
	if u.Scheme == "https" {
		to.serverName = u.Hostname()
		// The client may have asked for another TLS server name than the host it
		// connects to.
		c, _ := ctx.Value(clientKey{}).(*client)
		if c != nil && c.origin != nil && c.origin.host == u.Host && c.origin.serverName != "" {
			to.serverName = c.origin.serverName
		}
	}
	return to, nil
}

func repeatable(r *message.Request) bool {
	return r.Body == nil && slices.Contains([]string{"GET", "HEAD", "OPTIONS", "TRACE"}, r.Method)
}

func (t *Transport) dialTCP(ctx context.Context, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, orDefault(t.DialTimeout, 10*time.Second))
	defer cancel()
	dial := t.Dial
	if dial == nil {
		dial = func(ctx context.Context, address string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", address)
		}
	}
	conn, err := dial(ctx, address)
	if err != nil {
		return nil, err
	}
	if p, _ := ctx.Value(proxyKey{}).(*Proxy); p != nil {
		if err := p.refuseSelf(conn); err != nil {
			conn.Close()
			return nil, err
		}
	}
	return &link{Conn: conn, stallTimeout: limit(t.StallTimeout, defaultStall)}, nil
}

// dial connects to a server, for https with TLS. The protocol is one of
// protocols, or empty if the server did not choose.
func (t *Transport) dial(ctx context.Context, to route, protocols []string) (net.Conn, string, error) {
	conn, err := t.dialTCP(ctx, to.address)
	if err != nil || to.scheme != "https" {
		return conn, "", err
	}
	config := &tls.Config{}
	if t.TLS != nil {
		config = t.TLS.Clone()
	}
	if config.ServerName == "" {
		config.ServerName = to.serverName
	}
	config.NextProtos = protocols
	secure := tls.Client(conn, config)
	ctx, cancel := context.WithTimeout(ctx, orDefault(t.DialTimeout, 10*time.Second))
	defer cancel()
	if err := secure.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, "", fmt.Errorf("middleman: TLS with %s: %w", to.address, err)
	}
	return secure, secure.ConnectionState().NegotiatedProtocol, nil
}

func (t *Transport) newUpstream(to route, conn net.Conn) *upstream {
	l := &link{Conn: conn}
	reader := http1.NewReader(l, http1.Options{AllowMalformed: t.AllowMalformed})
	return &upstream{link: l, route: to, reader: reader}
}

// send writes the request and reads the response head. From then on, the end of
// the response body decides what happens to the connection.
func (t *Transport) send(ctx context.Context, u *upstream, r *message.Request) (*message.Response, error) {
	if r.Proto == "HTTP/2.0" {
		r = asHTTP1(r)
	}
	stopCancel := context.AfterFunc(ctx, func() { u.Close() })
	if loginStays(r) {
		u.loggedIn, u.owner = true, clientConn(ctx)
	}

	// The server has limited time to answer once it has the whole request.
	var mu sync.Mutex
	answered, brokenOff := false, false
	limitAnswer := func() {
		mu.Lock()
		defer mu.Unlock()
		if timeout := limit(t.ResponseTimeout, defaultStall); timeout > 0 && !answered {
			u.SetReadDeadline(time.Now().Add(timeout))
		}
	}

	// A server may answer before it has read the whole request, so a body is
	// sent in parallel.
	var writeErr error
	written := make(chan struct{})
	write := func() {
		defer close(written)
		writeErr = catch(func() error { return http1.WriteRequest(u, r, true) })
		limitAnswer()
		var network *net.OpError
		if writeErr != nil && !(errors.As(writeErr, &network) && network.Op == "write") {
			// An answer to half a request is worthless, and closing can cause one.
			mu.Lock()
			brokenOff = true
			mu.Unlock()
			u.Close()
		}
	}
	if r.Body == nil {
		write()
	} else {
		go write()
	}

	res, err := u.readResponse(r)
	mu.Lock()
	answered = true
	u.SetReadDeadline(time.Time{})
	if brokenOff {
		err = writeErr
	}
	mu.Unlock()
	if err != nil {
		stopCancel()
		u.Close()
		if ctx.Err() != nil {
			err = ctx.Err()
		} else if endsSoon(written) && writeErr != nil {
			err = writeErr
		}
		return nil, fmt.Errorf("middleman: no response from %s: %w", u.route, err)
	}
	if res.StatusCode == 101 {
		res.Body = &upgraded{u.reader.Rest(), u.link}
		return res, nil
	}

	reusable := keepsAlive(&r.Message) && keepsAlive(&res.Message) &&
		len(r.Problems)+len(res.Problems) == 0 && !http1.EndsWithConnection(res, r.Method)
	u.reader.OnBody(nil, func(complete bool) {
		complete = endsSoon(written) && writeErr == nil && complete
		if stopCancel() && complete && reusable && u.reader.Buffered() == 0 {
			t.put(u)
		} else {
			u.Close()
		}
	})
	return res, nil
}

// endsSoon waits for written, but not for long: the client may be slow to send
// the rest of a request that the server has already answered.
func endsSoon(written <-chan struct{}) bool {
	select {
	case <-written:
		return true
	default:
	}
	select {
	case <-written:
		return true
	case <-time.After(writeGrace):
		return false
	}
}

// readResponse skips interim responses. The proxy sends its own 100 Continue.
func (u *upstream) readResponse(r *message.Request) (*message.Response, error) {
	for {
		res, err := u.reader.ReadResponse(r.Method)
		if err != nil {
			return nil, err
		}
		if res.StatusCode == 101 && !r.Header.Has("Upgrade") {
			return nil, errors.New("server switched protocols without being asked")
		}
		if res.StatusCode >= 200 || res.StatusCode == 101 {
			return res, nil
		}
	}
}

// upgraded is a connection after a 101 response.
type upgraded struct {
	reader interface{ Read([]byte) (int, error) } // has bytes that arrived early
	*link
}

func (u *upgraded) Read(p []byte) (int, error) { return u.reader.Read(p) }

// put keeps u for a later request.
func (t *Transport) put(u *upstream) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.count >= maxIdle || len(t.idle[u.route]) >= maxIdlePerHost || u.loggedIn && u.owner == nil {
		u.Close()
		return
	}
	if t.idle == nil {
		t.idle = make(map[route][]*upstream)
	}
	t.idle[u.route] = append(t.idle[u.route], u)
	t.count++
	u.stopWatch = u.watch(closedChan, func() { t.drop(u) })
	u.expiry = time.AfterFunc(orDefault(t.IdleTimeout, 90*time.Second), func() { t.drop(u) })
}

// loginStays reports whether r logs in the whole connection, as Windows logins
// do, and not only this request.
func loginStays(r *message.Request) bool {
	for _, value := range r.Header.Values("Authorization") {
		scheme, _, _ := strings.Cut(value, " ")
		if ascii.EqualFold(scheme, "NTLM") || ascii.EqualFold(scheme, "Negotiate") {
			return true
		}
	}
	return false
}

// take returns an idle connection that still works and that client may use, or
// nil. It prefers one on which the client has logged in.
func (t *Transport) take(to route, client *Conn) *upstream {
	for {
		t.mu.Lock()
		var u *upstream
		for _, other := range t.idle[to] {
			if other.loggedIn && other.owner == client || !other.loggedIn && (u == nil || !u.loggedIn) {
				u = other
			}
		}
		if u == nil {
			t.mu.Unlock()
			return nil
		}
		t.remove(u)
		t.mu.Unlock()

		u.leaveIdle()
		if u.err == nil && !u.hasEarly {
			return u
		}
		u.Close()
	}
}

// drop closes u if it is still idle.
func (t *Transport) drop(u *upstream) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.remove(u) {
		u.Close()
	}
}

func (t *Transport) remove(u *upstream) bool {
	list := t.idle[u.route]
	i := slices.Index(list, u)
	if i < 0 {
		return false
	}
	t.count--
	if len(list) == 1 {
		delete(t.idle, u.route)
	} else {
		t.idle[u.route] = slices.Delete(list, i, i+1)
	}
	return true
}

func (u *upstream) leaveIdle() {
	u.expiry.Stop()
	u.stopWatch()
}

var closedChan = func() chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}()

// keepsAlive reports whether the sender of m wants to keep its connection.
func keepsAlive(m *message.Message) bool {
	if hasToken(m, "close") {
		return false
	}
	return m.Proto != "HTTP/1.0" || hasToken(m, "keep-alive")
}

// hasToken reports whether the Connection header contains token.
func hasToken(m *message.Message, token string) bool {
	for name, value := range m.Header.All() {
		if !ascii.EqualFold(name, "Connection") && !ascii.EqualFold(name, "Proxy-Connection") {
			continue
		}
		if ascii.HasListItem(value, token) {
			return true
		}
	}
	return false
}

// limit is orDefault for limits that a negative value turns off.
func limit(d, fallback time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	return orDefault(d, fallback)
}

func orDefault(d, fallback time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return fallback
}
