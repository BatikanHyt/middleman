package httpproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/batikanhyt/middleman/message"
)

// sniffTimeout is how long the client may be silent before a tunnel is passed
// through. In some protocols the server speaks first.
const sniffTimeout = time.Second

// Action says what happens to a tunnel.
type Action int

const (
	// Default leaves the decision to the next hook. Without another hook, it
	// means Intercept if there is a Config.CA, and PassThrough otherwise.
	Default Action = iota
	// Intercept looks inside. TLS is decrypted with a certificate from Config.CA,
	// and requests run through the hooks. Anything but HTTP is passed through.
	Intercept
	// PassThrough connects the client to the server without looking inside.
	PassThrough
	// Reject answers the client with 403. The server is not contacted.
	Reject
)

// Tunnel is a connection that a client opened through the proxy with the HTTP
// method CONNECT.
type Tunnel struct {
	Conn *Conn
	Host string // the target with its port, such as "example.com:443"
	User string // from proxy authentication, or empty
}

// Chunk is a piece of traffic in a tunnel that is passed through.
type Chunk struct {
	FromClient bool
	Data       []byte // can be changed; only valid until the hook returns
}

func (c *client) handleConnect(req *message.Request, user string) {
	if req.URL.Host == "" || req.Body != nil {
		c.answerAndClose(400, "CONNECT needs host:port and no body.\n")
		return
	}
	t := &Tunnel{Conn: c.Conn, Host: req.URL.Host, User: user}
	switch c.proxy.tunnelAction(t) {
	case Reject:
		c.answerAndClose(403, "The proxy does not allow this host.\n")
	case PassThrough:
		server, err := c.proxy.transport.dialTCP(c.proxy.ctx, t.Host)
		if err != nil {
			c.answerAndClose(502, "The proxy cannot connect to the server.\n")
			c.proxy.tunnelFailed(t, err)
			return
		}
		if c.acceptTunnel() != nil {
			server.Close()
			return
		}
		c.passThrough(t, server)
	default:
		if c.acceptTunnel() == nil {
			c.intercept(t)
		}
	}
}

func (p *Proxy) tunnelAction(t *Tunnel) Action {
	action := Default
	for _, hook := range p.onTunnel {
		if p.catch(func() error { action = hook(t); return nil }) != nil {
			return Reject
		}
		if action != Default {
			return action
		}
	}
	if p.config.CA == nil {
		return PassThrough
	}
	return Intercept
}

func (p *Proxy) tunnelFailed(t *Tunnel, err error) {
	p.log.Warn("tunnel failed", "host", t.Host, "err", err)
	for _, hook := range p.onTunnelErr {
		p.catch(func() error { hook(t, err); return nil })
	}
}

func (c *client) acceptTunnel() error {
	_, err := io.WriteString(c.stream, "HTTP/1.1 200 Connection Established\r\n\r\n")
	return err
}

// intercept finds out what the client speaks inside the tunnel.
func (c *client) intercept(t *Tunnel) {
	inside := c.reader.Rest()
	c.stream.SetReadDeadline(time.Now().Add(sniffTimeout))
	first, _ := inside.Peek(1)
	isTLS := len(first) == 1 && first[0] == 0x16
	isHTTP := !isTLS && startsWithRequest(inside)
	c.stream.SetReadDeadline(time.Time{})

	switch {
	case isTLS && c.proxy.config.CA != nil:
		c.interceptTLS(t, inside)
	case isHTTP:
		o := &origin{scheme: "http", host: withoutPort(t.Host, "80"), user: t.User}
		c.proxy.clientOn(c.Conn, c.stream, inside, o).serveHTTP1()
	default:
		server, err := c.proxy.transport.dialTCP(c.proxy.ctx, t.Host)
		if err != nil {
			c.proxy.tunnelFailed(t, err)
			return
		}
		c.passThrough(t, server)
	}
}

var httpLine = regexp.MustCompile(`^[A-Z]+ [^ ]+ HTTP/1\.[01]\r?\n`)

// startsWithRequest waits for the first line and checks whether it is HTTP.
func startsWithRequest(r *bufio.Reader) bool {
	for n := 1; ; n = r.Buffered() + 1 {
		_, err := r.Peek(n)
		text, _ := r.Peek(r.Buffered())
		if len(text) == 0 || text[0] < 'A' || text[0] > 'Z' {
			return false
		}
		if slices.Contains(text, '\n') {
			return httpLine.Match(text)
		}
		if err != nil { // the client is silent, or the line fills the buffer
			return false
		}
	}
}

func (c *client) interceptTLS(t *Tunnel, inside *bufio.Reader) {
	ctx, cancel := withLimit(c.proxy.ctx, c.proxy.config.HeadTimeout)
	defer cancel()

	o := &origin{scheme: "https", host: withoutPort(t.Host, "443"), user: t.User}
	left := false // before the client got an answer, so not because of it
	conn := tls.Server(&bufferedLink{c.stream, inside}, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			o.serverName = hello.ServerName
			name := hello.ServerName
			if name == "" {
				name, _, _ = net.SplitHostPort(t.Host)
			}
			certificate, err := c.proxy.config.CA.Leaf(name)
			if err != nil {
				return nil, err
			}
			config := &tls.Config{Certificates: []tls.Certificate{*certificate}}
			now := make(chan struct{})
			close(now)
			stopWatch := c.stream.watch(now, func() { left = true })
			protocol := c.proxy.chooseProtocol(ctx, t, name, hello.SupportedProtos)
			stopWatch()
			if len(hello.SupportedProtos) > 0 {
				config.NextProtos = []string{protocol}
			}
			return config, nil
		},
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		if left {
			c.proxy.log.Debug("client left while the server was contacted", "host", t.Host)
			return
		}
		c.proxy.tunnelFailed(t, fmt.Errorf("httpproxy: TLS with the client: %w", err))
		return
	}
	secure := &link{Conn: conn}
	next := c.proxy.clientOn(c.Conn, secure, secure, o)
	if conn.ConnectionState().NegotiatedProtocol == "h2" {
		next.serveHTTP2(conn)
	} else {
		next.serveHTTP1()
	}
}

// chooseProtocol connects to the server, so that the client gets the protocol
// that the server prefers. If that fails, the client still gets a connection,
// and its requests get an error or an answer from a hook.
func (p *Proxy) chooseProtocol(ctx context.Context, t *Tunnel, serverName string, offered []string) string {
	fallback := "http/1.1"
	protocols := []string{"http/1.1"}
	if slices.Contains(offered, "h2") {
		protocols = []string{"h2", "http/1.1"}
		if !slices.Contains(offered, "http/1.1") {
			fallback, protocols = "h2", []string{"h2"}
		}
	}
	if p.config.LazyConnect || p.config.RoundTripper != nil {
		return fallback
	}
	to := route{"https", t.Host, serverName}
	if protocol := p.transport.ready(to, protocols); protocol != "" {
		return protocol
	}
	protocol, err := p.transport.connect(ctx, to, protocols)
	if err != nil {
		p.log.Warn("server unreachable", "host", t.Host, "err", err)
		return fallback
	}
	return protocol
}

// withoutPort removes the port from host if it is the usual one, so that hooks
// see the same URL.Host as in a normal URL.
func withoutPort(host, usual string) string {
	return strings.TrimSuffix(host, ":"+usual)
}

// passThrough copies bytes both ways until both sides have finished.
func (c *client) passThrough(t *Tunnel, conn net.Conn) {
	defer conn.Close()
	if !c.proxy.setIdle(c.Conn, true) { // a shutdown does not wait for tunnels
		return
	}
	defer context.AfterFunc(c.proxy.ctx, func() { conn.Close() })()

	hook := func(fromClient bool) func([]byte) []byte {
		if len(c.proxy.onTunnelData) == 0 {
			return nil
		}
		return func(data []byte) []byte {
			chunk := &Chunk{FromClient: fromClient, Data: data}
			for _, hook := range c.proxy.onTunnelData {
				hook(t, chunk)
			}
			return chunk.Data
		}
	}
	both(
		func() error {
			return c.proxy.catch(func() error { return pipe(conn, c.reader.Rest(), hook(true)) })
		},
		func() error {
			return c.proxy.catch(func() error { return pipe(c.stream, conn, hook(false)) })
		},
		func() { conn.Close(); c.link.Close() },
	)
}

// both runs two directions of a connection. After an error in one, it calls
// stop, which must end the other. It returns the first error.
func both(a, b func() error, stop func()) error {
	errs := make(chan error, 2)
	go func() { errs <- a() }()
	go func() { errs <- b() }()
	first := <-errs
	if first != nil {
		stop()
	}
	second := <-errs
	if first != nil {
		return first
	}
	return second
}

// pipe copies until src ends, and then tells dst. The function change, if not
// nil, returns what to send instead.
func pipe(dst io.Writer, src io.Reader, change func([]byte) []byte) error {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			data := buf[:n]
			if change != nil {
				data = change(data)
			}
			if _, err := dst.Write(data); err != nil {
				return err
			}
		}
		if err == io.EOF {
			return closeWrite(dst)
		}
		if err != nil {
			return err
		}
	}
}
