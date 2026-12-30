package httpproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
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
	writeGrace = 50 * time.Millisecond

	defaultMaxHead = 256 << 10
	defaultDial    = 10 * time.Second
	defaultHead    = 30 * time.Second
	defaultIdle    = 90 * time.Second
	defaultStall   = 5 * time.Minute
)

// RoundTripper sends a request to the server that Request.URL names, and
// returns the response once its head has arrived. The response body is still
// streaming then, and cancelling ctx ends it.
//
// A RoundTripper must close the request body, also after an error. It may still
// use the request after it has returned, so callers must not touch that again.
//
// A RoundTripper that wraps a Transport should pass ctx on to it, because that is
// how Exchange.Server is filled in.
//
// A 101 response has a Body that is also an io.Writer. It is the connection to
// the server, which now speaks the other protocol. A Transport only returns one if
// the Upgrade headers of the request and the response name the same single
// protocol, and otherwise an error.
type RoundTripper interface {
	RoundTrip(ctx context.Context, r *message.Request) (*message.Response, error)
}

// Transport is the default RoundTripper. It keeps idle connections for later
// requests: up to 32 for one server and 256 in total, counted separately for
// HTTP/1 and HTTP/2. When there are more, it closes the one that has been idle for
// longest. HTTP/1 requests are sent with HTTP/1. HTTP/2 requests are sent with HTTP/2
// if the server supports it.
//
// It sends a request again if a reused connection turns out to be closed and the
// method is GET, HEAD, OPTIONS or TRACE without a body. An HTTP/2 server can also
// refuse a request unseen. Then it is sent again with any method, unless the body
// has more than 64 KB or no Content-Length.
//
// The zero value is ready to use. Its fields must not change after the first
// request.
type Transport struct {
	TLS *tls.Config // for https; nil means the usual certificate checks

	// In the limits below, zero means the default, and a negative value means no
	// limit.

	MaxHeadBytes int           // of a response head; default 256 KB
	DialTimeout  time.Duration // for TCP, again for TLS, and to wait for a busy HTTP/2 connection; default 10 s
	IdleTimeout  time.Duration // of a connection without requests; default 90 s

	// ResponseTimeout is how long a server may take to start its answer once it
	// has the whole request. StallTimeout is how long it may take none of the
	// data that is ready for it. Both are 5 minutes by default. Once an answer
	// has started, its server may be silent without a limit, as event streams
	// are, until the client leaves.
	ResponseTimeout time.Duration
	StallTimeout    time.Duration // for HTTP/2, this counts for the whole connection

	// Dial opens the TCP connections, for example through another proxy or only
	// to some addresses. The default is a net.Dialer. DialTimeout applies to both.
	Dial func(ctx context.Context, address string) (net.Conn, error)

	// AllowProblems accepts responses with these problems, and requests whose
	// length headers were made wrong after they were received. See
	// Config.AllowProblems.
	AllowProblems []message.Problem

	mu    sync.Mutex
	idle  map[route][]*upstream // most recently used last
	count int
	http2 map[route][]*http2Conn // also those in use
	turn  uint64                 // counts how often a connection became idle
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
	server    Server
	route     route
	reader    *http1.Reader
	idleSince uint64      // the Transport.turn when it became idle
	stopWatch func()      // set while idle
	expiry    *time.Timer // set while idle, unless that has no limit

	refusedHTTP2 bool // the server was asked for HTTP/2 but chose HTTP/1.1
	// loggedIn means that the server may take every request on this connection
	// for one of the same user. Only the client connection owner may use it then.
	loggedIn bool
	owner    *Conn
}

// In these, zero means no limit.
func (t *Transport) dialTimeout() time.Duration     { return limit(t.DialTimeout, defaultDial) }
func (t *Transport) idleTimeout() time.Duration     { return limit(t.IdleTimeout, defaultIdle) }
func (t *Transport) responseTimeout() time.Duration { return limit(t.ResponseTimeout, defaultStall) }
func (t *Transport) stallTimeout() time.Duration    { return limit(t.StallTimeout, defaultStall) }

// RoundTrip implements RoundTripper.
func (t *Transport) RoundTrip(ctx context.Context, r *message.Request) (*message.Response, error) {
	to, err := t.check(ctx, r)
	if err != nil {
		closeBody(r)
		return nil, err
	}
	again := func() bool { return false }
	if usesHTTP2(to, r) {
		again = keepBody(r)
	}
	for try := 1; ; try++ {
		res, sent, err := t.sendIdle(ctx, to, r)
		if !sent {
			res, err = t.sendNew(ctx, to, r)
		}
		if err == nil || try == 3 || ctx.Err() != nil {
			return res, err
		}
		if noRoom := err == errNoRoom && repeatable(r); !noRoom && (!refusedUnseen(err) || !again()) {
			return res, err
		}
	}
}

// check refuses a request that cannot be sent, before it costs a connection.
func (t *Transport) check(ctx context.Context, r *message.Request) (route, error) {
	to, err := routeTo(ctx, r.URL)
	if err != nil {
		return route{}, err
	}
	if err := http1.Check(&r.Message, slices.Concat(r.Problems, t.AllowProblems)); err != nil {
		return route{}, err
	}
	if usesHTTP2(to, r) {
		_, err = r.Header.AppendTo(nil) // net/http would accept some that are not valid
	}
	return to, err
}

func usesHTTP2(to route, r *message.Request) bool {
	return r.Proto == "HTTP/2.0" && to.scheme == "https"
}

// closeBody closes the body of a request that is not sent.
func closeBody(r *message.Request) {
	if r.Body != nil {
		catch(r.Body.Close)
	}
}

// sendIdle uses a connection that is open already. If sent is false, the request
// needs a new one: the server may close an idle connection just as we use it, and
// then a request that is safe to repeat gets a second try.
func (t *Transport) sendIdle(ctx context.Context, to route, r *message.Request) (res *message.Response, sent bool, err error) {
	if len(r.Problems) > 0 {
		return nil, false, nil // it could spoil the connection for others
	}
	if usesHTTP2(to, r) {
		if cc := t.reserveHTTP2(ctx, to); cc != nil {
			noteReused(ctx, cc.server)
			res, err := t.sendHTTP2(ctx, cc, r)
			if err == nil || cc.Err() == nil || ctx.Err() != nil || !repeatable(r) {
				return res, true, err
			}
		}
	}
	if u := t.take(to, clientConn(ctx)); u != nil {
		noteReused(ctx, u.server)
		before := u.read.Load()
		res, err := t.send(ctx, u, r)
		if err == nil || u.read.Load() != before || ctx.Err() != nil || !repeatable(r) {
			return res, true, err
		}
	}
	return nil, false, nil
}

// sendNew opens a connection for r.
func (t *Transport) sendNew(ctx context.Context, to route, r *message.Request) (*message.Response, error) {
	protocols := []string{"http/1.1"}
	if usesHTTP2(to, r) {
		protocols = []string{"h2", "http/1.1"}
	}
	conn, err := t.dial(ctx, to, protocols)
	if err != nil {
		closeBody(r)
		return nil, err
	}
	if conn.protocol() == "h2" {
		cc, err := t.newHTTP2(to, conn)
		if err != nil {
			closeBody(r)
			return nil, err
		}
		cc.sending <- struct{}{}
		cc.Reserve() // before others can take all the room
		cc.active++
		if len(r.Problems) > 0 {
			closeAfterUse(cc)
		} else {
			t.addHTTP2(cc)
		}
		return t.sendHTTP2(ctx, cc, r)
	}
	u := t.newUpstream(to, conn)
	u.refusedHTTP2 = usesHTTP2(to, r)
	return t.send(ctx, u, r)
}

// ready returns the protocol of a connection that is ready for another request,
// or "". It is the protocol that the server would choose from protocols.
func (t *Transport) ready(to route, protocols []string) string {
	wantsHTTP2 := slices.Contains(protocols, "h2")
	t.mu.Lock()
	defer t.mu.Unlock()
	if wantsHTTP2 && slices.ContainsFunc(t.http2[to], func(cc *http2Conn) bool { return cc.Available() > 0 }) {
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
	conn, err := t.dial(ctx, to, protocols)
	if err != nil {
		return "", err
	}
	if conn.protocol() == "h2" {
		cc, err := t.newHTTP2(to, conn)
		if err == nil {
			t.addHTTP2(cc)
		}
		return "h2", err
	}
	u := t.newUpstream(to, conn)
	u.refusedHTTP2 = slices.Contains(protocols, "h2")
	t.put(u)
	return "http/1.1", nil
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
		return route{}, errors.New("httpproxy: request URL has no host")
	case u.Scheme == "http":
		port = "80"
	case u.Scheme == "https":
		port = "443"
	default:
		return route{}, fmt.Errorf("httpproxy: unsupported URL scheme %q", u.Scheme)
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
	ctx, cancel := withLimit(ctx, t.dialTimeout())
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
	return &link{Conn: conn, stallTimeout: t.stallTimeout()}, nil
}

// serverConn is a new connection to a server.
type serverConn struct {
	net.Conn
	server Server
}

// protocol returns the one that the server chose in the TLS handshake, or "".
func (c *serverConn) protocol() string {
	if c.server.TLS == nil {
		return ""
	}
	return c.server.TLS.NegotiatedProtocol
}

// dial connects to a server, for https with TLS. It offers the server protocols.
func (t *Transport) dial(ctx context.Context, to route, protocols []string) (*serverConn, error) {
	noteServer(ctx, nil) // an idle connection may have failed before
	started := time.Now()
	conn, err := t.dialTCP(ctx, to.address)
	if err != nil {
		return nil, err
	}
	server := Server{Addr: conn.RemoteAddr(), ConnectTime: time.Since(started)}
	if to.scheme == "https" {
		started = time.Now()
		secure, err := t.handshake(ctx, to, conn, protocols)
		if err != nil {
			noteServer(ctx, &server)
			return nil, err
		}
		state := secure.ConnectionState()
		conn, server.TLS, server.TLSTime = secure, &state, time.Since(started)
	}
	noteServer(ctx, &server)
	return &serverConn{conn, server}, nil
}

func (t *Transport) handshake(ctx context.Context, to route, conn net.Conn, protocols []string) (*tls.Conn, error) {
	config := &tls.Config{}
	if t.TLS != nil {
		config = t.TLS.Clone()
	}
	if config.ServerName == "" {
		config.ServerName = to.serverName
	}
	config.NextProtos = protocols
	secure := tls.Client(conn, config)
	ctx, cancel := withLimit(ctx, t.dialTimeout())
	defer cancel()
	if err := secure.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, fmt.Errorf("httpproxy: TLS with %s: %w", to.address, err)
	}
	return secure, nil
}

func (t *Transport) newUpstream(to route, conn *serverConn) *upstream {
	l := &link{Conn: conn.Conn}
	reader := http1.NewReader(l, http1.Options{MaxHeadBytes: t.MaxHeadBytes, AllowProblems: t.AllowProblems})
	return &upstream{link: l, server: conn.server, route: to, reader: reader}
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
	answered := false
	limitAnswer := func() {
		mu.Lock()
		defer mu.Unlock()
		if timeout := t.responseTimeout(); timeout > 0 && !answered {
			u.SetReadDeadline(time.Now().Add(timeout))
		}
	}

	// A server may answer before it has read the whole request, so a body is
	// sent in parallel.
	var writeErr error
	written := make(chan struct{})
	write := func() {
		writeErr = catch(func() error { return http1.WriteRequest(u, r, true) })
		limitAnswer()
		close(written) // before the connection, so that the reader learns why that ended
		if brokeOff(writeErr) {
			u.Close()
		}
		closeBody(r)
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
	mu.Unlock()
	if isClosed(written) && brokeOff(writeErr) {
		err = writeErr // an answer to half a request is worthless, and closing can cause one
	}
	if err != nil {
		stopCancel()
		u.Close()
		if ctx.Err() != nil {
			err = ctx.Err()
		} else if endsSoon(written) && writeErr != nil {
			err = writeErr
		}
		return nil, fmt.Errorf("httpproxy: no response from %s: %w", u.route, err)
	}
	if res.StatusCode == 101 {
		res.Body = &bufferedLink{u.link, u.reader.Rest()}
		return res, nil
	}

	reusable := keepsAlive(&r.Message) && keepsAlive(&res.Message) &&
		len(r.Problems)+len(res.Problems) == 0 && !http1.EndsWithConnection(res, r.Method)
	requestBody, responseBody := r.Body, res.Body // hooks may replace them
	u.reader.OnBody(nil, func(complete bool) {
		complete = complete && endsSoon(written) && writeErr == nil
		badChunk := http1.HasBadChunk(responseBody)
		if badChunk {
			res.AddProblem(message.BadChunk)
		}
		badChunk = badChunk || http1.HasBadChunk(requestBody)
		if stopCancel() && complete && reusable && !badChunk && u.reader.Rest().Buffered() == 0 {
			t.put(u)
		} else {
			u.Close()
		}
	})
	return res, nil
}

// brokeOff reports whether sending a request failed for another reason than the
// connection to the server, such as its body.
func brokeOff(err error) bool {
	var network *net.OpError
	return err != nil && !(errors.As(err, &network) && network.Op == "write")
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
		if res.StatusCode == 101 {
			asked := onlyUpgrade(&r.Header)
			if asked == "" || !ascii.EqualFold(onlyUpgrade(&res.Header), asked) {
				return nil, errors.New("server switched to a protocol that it was not asked for")
			}
		}
		if res.StatusCode/100 != 1 || res.StatusCode == 101 {
			return res, nil
		}
	}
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
	return hasListItem(&m.Header, "Connection", token) || hasListItem(&m.Header, "Proxy-Connection", token)
}

// hasListItem reports whether one of the fields called name lists item.
func hasListItem(h *message.Header, name, item string) bool {
	return slices.ContainsFunc(h.Values(name), func(list string) bool { return ascii.HasListItem(list, item) })
}

// onlyUpgrade returns the protocol in the Upgrade header, or "" if there is not
// exactly one. With several, the other side could choose one that nobody checked.
func onlyUpgrade(h *message.Header) string {
	values := h.Values("Upgrade")
	if len(values) != 1 || strings.Contains(values[0], ",") {
		return ""
	}
	return values[0]
}

// limit returns the value of a setting. Zero means no limit.
func limit[T int | time.Duration](value, fallback T) T {
	switch {
	case value < 0:
		return 0
	case value == 0:
		return fallback
	default:
		return value
	}
}

// withLimit is context.WithTimeout, except that zero means no limit.
func withLimit(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout == 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, timeout)
}
