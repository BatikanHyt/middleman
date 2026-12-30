package httpproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/batikanhyt/middleman/http1"
	"github.com/batikanhyt/middleman/internal/ascii"
	"github.com/batikanhyt/middleman/message"
)

// maxDiscard is how much of an unwanted request body is read.
const maxDiscard = 256 << 10

// client serves one client connection, or the inside of a tunnel on it.
type client struct {
	*Conn
	proxy  *Proxy
	stream *link // the connection, or the TLS inside it
	reader *http1.Reader
	origin *origin // the server behind the tunnel, or nil

	// A client that sent "Expect: 100-continue" waits for permission to send
	// the body. The goroutine that sends the request asks for it.
	mu           sync.Mutex
	wantContinue bool
}

// origin is where the requests inside a tunnel go.
type origin struct {
	scheme, host string
	serverName   string // that the client asked for in TLS
	user         string
}

func newClient(p *Proxy, conn net.Conn) *client {
	l := &link{Conn: conn, stallTimeout: p.config.StallTimeout}
	c := &Conn{
		ID:         p.connIDs.Add(1),
		RemoteAddr: conn.RemoteAddr(),
		Started:    time.Now(),
		link:       l,
		idle:       true,
	}
	return p.clientOn(c, l, l, nil)
}

// clientOn makes a client that reads from r, which reads from stream.
func (p *Proxy) clientOn(c *Conn, stream *link, r io.Reader, o *origin) *client {
	options := http1.Options{MaxHeadBytes: p.config.MaxHeadBytes, AllowProblems: p.config.AllowProblems}
	return &client{Conn: c, proxy: p, stream: stream, reader: http1.NewReader(r, options), origin: o}
}

func (c *client) serve() {
	defer func() {
		c.link.Close()
		for _, hook := range c.proxy.onDisconnect {
			c.proxy.catch(func() error { hook(c.Conn); return nil })
		}
	}()
	for _, hook := range c.proxy.onConnect {
		if err := c.proxy.catch(func() error { return hook(c.Conn) }); err != nil {
			c.proxy.log.Info("client refused", "conn", c.ID, "err", err)
			return
		}
	}
	if conn, ok := c.link.Conn.(*tls.Conn); ok { // the listener uses TLS
		ctx, cancel := withLimit(c.proxy.ctx, c.proxy.config.HeadTimeout)
		err := conn.HandshakeContext(ctx)
		cancel()
		if err != nil {
			return
		}
		if conn.ConnectionState().NegotiatedProtocol == "h2" {
			c.serveHTTP2(conn)
			return
		}
	}
	c.serveHTTP1()
}

func (c *client) serveHTTP1() {
	for c.proxy.setIdle(c.Conn, true) {
		req, err := c.readRequest()
		if err != nil {
			c.refuse(err)
			return
		}
		c.proxy.setIdle(c.Conn, false)
		if !c.handle(req) {
			c.stream.closeGently()
			return
		}
	}
}

func (c *client) readRequest() (*message.Request, error) {
	config := &c.proxy.config
	c.stream.onArrival = func() { c.stream.SetReadDeadline(deadline(config.HeadTimeout)) }
	c.stream.SetReadDeadline(deadline(config.IdleTimeout))
	req, err := c.reader.ReadRequest()
	c.stream.onArrival = nil
	c.stream.SetReadDeadline(time.Time{})
	return req, err
}

// refuse answers a request that could not be read. Other errors mean that the
// client has left or was silent for too long.
func (c *client) refuse(err error) {
	status := 400
	var malformed *http1.MalformedError
	switch {
	case errors.Is(err, http1.ErrHeadTooLarge):
		status = 431
	case !errors.As(err, &malformed) && !errors.Is(err, message.ErrStartLine):
		return
	}
	c.answerAndClose(status, err.Error()+"\n")
}

func (c *client) answerAndClose(status int, text string) {
	res := message.NewResponse(status, text)
	res.Header.Add("Connection", "close")
	if http1.WriteResponse(c.stream, res, "") == nil {
		c.stream.closeGently()
	}
}

// handle serves one request. It reports whether the connection can carry
// another.
func (c *client) handle(req *message.Request) bool {
	user, refusal := c.authorize(req)
	if refusal == nil && req.Method == "CONNECT" && c.origin == nil && c.proxy.config.Reverse == nil {
		c.handleConnect(req, user)
		return false
	}
	x := c.newExchange(req)
	x.User = user
	if refusal == nil {
		refusal = c.direct(x.Exchange)
	}

	x.trailerTo = c.reader.TrailerTo
	out := &http1Answer{
		exchange:  x,
		client:    c,
		http10:    req.Proto == "HTTP/1.0",
		keepAlive: keepsAlive(&req.Message),
	}
	c.wantContinue = req.Body != nil && hasListItem(&req.Header, "Expect", "100-continue")
	c.reader.OnBody(c.startBody, func(complete bool) {
		if !x.forwarded {
			x.noteBody() // a hook has read the body
		}
		if complete {
			c.stream.limitReads(0)
			close(x.bodyRead)
		}
	})
	if refusal != nil {
		x.Response = refusal
		return out.send() == nil && out.reusable()
	}

	var cancel context.CancelFunc
	x.ctx, cancel = context.WithCancel(context.WithValue(c.proxy.ctx, clientKey{}, c))
	stopWatch := c.stream.watch(x.bodyRead, cancel)
	sent := x.run(out)
	if server := x.upgraded(); sent && server != nil {
		stopWatch()
		c.stream.limitReads(0) // a WebSocket may be silent
		x.Err = c.relayWebSocket(x.Exchange, server)
		cancel()
	} else {
		cancel() // first: closes a server connection that is still busy
		stopWatch()
	}
	reusable := out.reusable() && sent
	x.complete()
	return reusable
}

// startBody runs before the first read of a request body.
func (c *client) startBody() {
	c.stream.limitReads(c.proxy.config.StallTimeout)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.wantContinue {
		c.wantContinue = false
		io.WriteString(c.stream, "HTTP/1.1 100 Continue\r\n\r\n")
	}
}

// skipContinue makes sure that no 100 Continue lands inside the final response.
func (c *client) skipContinue() (wanted bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	wanted, c.wantContinue = c.wantContinue, false
	return wanted
}

// http1Answer sends a response to an HTTP/1 client.
type http1Answer struct {
	*exchange
	client    *client
	http10    bool
	keepAlive bool
	discarded bool
	before    int64 // bytes written on the connection before the response
}

func (a *http1Answer) started() bool { return a.client.stream.written.Load() > a.before }

// reusable reports whether the connection can carry another request. After a
// malformed message, the client may see its end elsewhere.
func (a *http1Answer) reusable() bool {
	read := isClosed(a.bodyRead)
	a.noteBody() // after that, or a bad chunk in between would be missed
	return a.keepAlive && read && len(a.Request.Problems)+len(a.Response.Problems) == 0
}

func (a *http1Answer) send() error {
	a.discardBody()
	a.before = a.client.stream.written.Load()
	res := a.Response
	local := res.Raw() == ""
	if res.StatusCode == 101 {
		a.keepAlive = false
	}

	if a.http10 && res.Header.Has("Transfer-Encoding") {
		res.Header.Del("Transfer-Encoding") // HTTP/1.0 clients do not know chunks
	}

	final := res.StatusCode >= 200 && res.StatusCode <= 999 ||
		res.StatusCode < 100 && slices.Contains(res.Problems, message.BadStartLine)
	if !final && a.upgraded() == nil {
		return message.ErrInvalidField
	}
	if err := http1.Check(&res.Message, slices.Concat(res.Problems, a.proxy.config.AllowProblems)); err != nil {
		return err
	}
	if local && res.Body == nil && len(res.Problems) == 0 && http1.EndsWithConnection(res, a.method) {
		res.SetBody(nil) // says that there is no body, so the connection stays open
	}
	a.keepAlive = a.keepAlive && len(a.Request.Problems)+len(res.Problems) == 0 && !http1.EndsWithConnection(res, a.method)
	if local {
		a.keepAlive = a.keepAlive && isClosed(a.bodyRead)
		if !a.keepAlive {
			res.Header.Set("Connection", "close")
		} else if a.http10 {
			res.Header.Set("Connection", "keep-alive")
		}
	} else {
		a.keepAlive = a.keepAlive && keepsAlive(&res.Message) && (!a.http10 || hasToken(&res.Message, "keep-alive"))
	}

	return http1.WriteResponse(a.client.stream, res, a.method)
}

// discardBody skips a short request body that was not sent on, so that the
// connection stays usable.
func (a *http1Answer) discardBody() {
	waiting := a.client.skipContinue() // then the client may never send it
	if a.receivedBody == nil || a.forwarded || a.discarded || waiting || isClosed(a.bodyRead) {
		return
	}
	a.discarded = true
	a.client.stream.SetReadDeadline(time.Now().Add(time.Second))
	io.CopyN(io.Discard, a.receivedBody, maxDiscard) // the end shows in bodyRead
	a.client.stream.SetReadDeadline(time.Time{})
}

func isClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// authorize checks the credentials for the proxy and removes them. It returns
// the user, or a response that refuses the request.
func (c *client) authorize(req *message.Request) (user string, refusal *message.Response) {
	authenticate := c.proxy.config.Authenticate
	switch {
	case c.origin != nil:
		user = c.origin.user
	case authenticate != nil:
		err := c.proxy.catch(func() (err error) {
			user, err = authenticate(req)
			return err
		})
		if err != nil {
			res := message.NewResponse(407, "The proxy needs a user name and password.\n")
			res.Header.Add("Proxy-Authenticate", `Basic realm="proxy"`)
			return "", res
		}
	}
	req.Header.Del("Proxy-Authorization")
	return user, nil
}

// direct decides which server gets the request. It returns a response if the
// request is refused.
func (c *client) direct(ex *Exchange) (refusal *message.Response) {
	req := ex.Request
	if req.Method == "CONNECT" {
		return message.NewResponse(400, "CONNECT is not possible here.\n")
	}
	switch {
	case c.origin != nil:
		req.URL.Scheme, req.URL.Host = c.origin.scheme, c.origin.host
	case c.proxy.config.Reverse != nil:
		c.proxy.config.Reverse.direct(ex)
	case req.URL.Host == "":
		return message.NewResponse(400, "This is a proxy. The request needs a full URL.\n")
	default:
		c.matchHost(req)
	}
	req.Header.Del("Proxy-Connection")

	// Servers stay with HTTP/1 if they are not offered another protocol.
	if !hasToken(&req.Message, "upgrade") || !ascii.EqualFold(onlyUpgrade(&req.Header), "websocket") {
		req.Header.Del("Upgrade")
	} else if len(c.proxy.onWebSocketMessage) > 0 {
		req.Header.Del("Sec-WebSocket-Extensions") // keeps messages uncompressed
	}
	return nil
}

// matchHost handles a Host header that is not the host in the first line. The
// server would answer for a site that hooks do not see in the URL, so RFC 9112,
// 3.2.2 lets the first line win.
func (c *client) matchHost(req *message.Request) {
	port := "80"
	if req.URL.Scheme == "https" {
		port = "443"
	}
	target := withoutPort(req.URL.Host, port)
	hosts := req.Header.Values("Host")
	differs := slices.ContainsFunc(hosts, func(host string) bool {
		return !ascii.EqualFold(withoutPort(host, port), target)
	})
	problem := message.HostMismatch
	if len(hosts) == 0 {
		problem = message.MissingHost
	}
	switch allowed := slices.Contains(c.proxy.config.AllowProblems, problem); {
	case differs && allowed:
		req.AddProblem(problem)
	case !allowed && (differs || len(hosts) == 0):
		req.Header.Set("Host", req.URL.Host)
	}
}

func (r *Reverse) direct(ex *Exchange) {
	req := ex.Request
	host := req.Header.Get("Host")
	req.URL.Scheme, req.URL.Host = r.Target.Scheme, r.Target.Host
	if prefix := strings.TrimSuffix(r.Target.Path, "/"); prefix != "" {
		escaped := strings.TrimSuffix(r.Target.EscapedPath(), "/") + req.URL.EscapedPath()
		req.URL.Path = prefix + req.URL.Path
		req.URL.RawPath = escaped
	}
	if !r.KeepHost {
		req.Header.Set("Host", r.Target.Host)
	}

	req.Header.DeleteFunc(func(name, _ string) bool { return isForwarding(name) })
	keepForwarding(&req.Header)
	if r.SetForwarded {
		client := ex.Conn.RemoteAddr.String()
		if ip, _, err := net.SplitHostPort(client); err == nil {
			client = ip
		}
		proto := "http"
		if _, ok := ex.Conn.link.Conn.(*tls.Conn); ok {
			proto = "https"
		}
		req.Header.Add("X-Forwarded-For", client)
		req.Header.Add("X-Forwarded-Host", host)
		req.Header.Add("X-Forwarded-Proto", proto)
	}
}

func isForwarding(name string) bool {
	// Some servers read X_Forwarded_For as X-Forwarded-For.
	name = strings.ReplaceAll(strings.ToLower(name), "_", "-")
	return name == "forwarded" || strings.HasPrefix(name, "x-forwarded-")
}

// keepForwarding removes the names of forwarding headers from Connection. The next
// proxy removes what is named there, so a client could hide its address.
func keepForwarding(h *message.Header) {
	var kept []string
	found := false
	for _, list := range h.Values("Connection") {
		for name := range strings.SplitSeq(list, ",") {
			if name = ascii.Trim(name); isForwarding(name) {
				found = true
			} else if name != "" {
				kept = append(kept, name)
			}
		}
	}
	switch {
	case !found: // leave the bytes alone
	case len(kept) == 0:
		h.Del("Connection")
	default:
		h.Set("Connection", strings.Join(kept, ", "))
	}
}
