package httpproxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// ErrClosed is returned by Serve after Shutdown or Close.
var ErrClosed = errors.New("httpproxy: proxy closed")

// Proxy is an intercepting proxy. Add all hooks before calling Serve.
//
// Hooks of one kind run in the order they were added. A hook may block, for
// example until a person decides. Hooks for different requests run in parallel.
//
// A panic in a hook is logged and counts as an error of that hook. In OnTunnel
// it means Reject.
type Proxy struct {
	config    Config
	transport RoundTripper
	dialer    *Transport // opens tunnels; the same as transport if that is a *Transport
	log       *slog.Logger

	onConnect    []func(*Conn) error
	onDisconnect []func(*Conn)
	onTunnel     []func(*Tunnel) Action
	onTunnelData []func(*Tunnel, *Chunk)
	onTunnelErr  []func(*Tunnel, error)
	onRequest    []func(*Exchange) error
	onResponse   []func(*Exchange) error
	onError      []func(*Exchange, error)
	onComplete   []func(*Exchange)

	onWebSocketMessage []func(*Exchange, *WebSocketMessage)

	ctx         context.Context // of the whole proxy
	cancel      context.CancelFunc
	connIDs     atomic.Uint64
	exchangeIDs atomic.Uint64

	mu        sync.Mutex
	closing   bool
	listeners map[net.Listener]struct{}
	clients   map[*Conn]struct{}
	running   sync.WaitGroup // one for each client
}

// New returns a Proxy.
func New(config Config) *Proxy {
	p := &Proxy{
		config:    config,
		transport: config.Transport,
		log:       config.Logger,
		listeners: make(map[net.Listener]struct{}),
		clients:   make(map[*Conn]struct{}),
	}
	if own, ok := config.Transport.(*Transport); ok {
		p.dialer = own
	} else {
		p.dialer = &Transport{TLS: config.UpstreamTLS, AllowMalformed: config.AllowMalformed}
	}
	if p.transport == nil {
		p.transport = p.dialer
	}
	if p.log == nil {
		p.log = slog.New(slog.DiscardHandler)
	}
	p.ctx, p.cancel = context.WithCancel(context.WithValue(context.Background(), proxyKey{}, p))
	return p
}

// ListenAndServe listens on a TCP address and calls Serve. Without a host, as
// in ":8080", everyone who can reach this machine can use the proxy.
func (p *Proxy) ListenAndServe(address string) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	return p.Serve(listener)
}

// Serve accepts client connections until Shutdown or Close, and then returns
// ErrClosed. It closes the listener. The number of clients has no limit, unless
// the listener sets one.
func (p *Proxy) Serve(listener net.Listener) error {
	defer listener.Close()
	if err := p.config.check(); err != nil {
		return err
	}
	p.mu.Lock()
	if p.closing {
		p.mu.Unlock()
		return ErrClosed
	}
	p.listeners[listener] = struct{}{}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.listeners, listener)
		p.mu.Unlock()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if p.isClosing() {
				return ErrClosed
			}
			var temporary interface{ Temporary() bool }
			if !errors.As(err, &temporary) || !temporary.Temporary() {
				return err
			}
			// Probably out of file descriptors. Existing clients free some.
			p.log.Warn("accept failed", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		c := newClient(p, conn)
		if !p.add(c.Conn) {
			conn.Close()
			return ErrClosed
		}
		go func() {
			defer p.remove(c.Conn)
			p.catch(func() error { c.serve(); return nil })
		}()
	}
}

// Shutdown stops accepting clients, closes idle connections and waits until the
// active exchanges have ended. If ctx ends first, it returns the error of ctx,
// and Close can stop the rest.
func (p *Proxy) Shutdown(ctx context.Context) error {
	p.stop(func(c *Conn) {
		if c.idle {
			c.link.Close()
		} else if c.http2 != nil {
			go c.http2.Shutdown(ctx)
		}
	})
	done := make(chan struct{})
	go func() {
		p.running.Wait()
		close(done)
	}()
	select {
	case <-done:
		p.closeIdleUpstreams()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops everything at once. It returns when all hooks have returned, so
// it must not be called from a hook.
func (p *Proxy) Close() error {
	p.cancel()
	p.stop(func(c *Conn) { c.link.Close() })
	p.running.Wait()
	p.closeIdleUpstreams()
	return nil
}

// stop closes the listeners and ends each client with end.
func (p *Proxy) stop(end func(*Conn)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closing = true
	for listener := range p.listeners {
		listener.Close()
	}
	for c := range p.clients {
		end(c)
	}
}

// closeIdleUpstreams leaves a Transport of the user alone: others may use it.
func (p *Proxy) closeIdleUpstreams() {
	if p.config.Transport == nil {
		p.dialer.CloseIdleConnections()
	}
}

// proxyKey is the context key for the *Proxy that a connection is made for.
type proxyKey struct{}

// refuseSelf stops requests that point the proxy at itself, which would go
// round in circles.
func (p *Proxy) refuseSelf(conn net.Conn) error {
	local, ok1 := conn.LocalAddr().(*net.TCPAddr)
	remote, ok2 := conn.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 || !local.IP.Equal(remote.IP) {
		return nil // another machine
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for listener := range p.listeners {
		own, ok := listener.Addr().(*net.TCPAddr)
		if ok && own.Port == remote.Port && (own.IP.IsUnspecified() || own.IP.Equal(remote.IP)) {
			return errors.New("httpproxy: the request points at the proxy itself")
		}
	}
	return nil
}

func (p *Proxy) isClosing() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closing
}

func (p *Proxy) add(c *Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing {
		return false
	}
	p.clients[c] = struct{}{}
	p.running.Add(1)
	return true
}

func (p *Proxy) remove(c *Conn) {
	p.mu.Lock()
	delete(p.clients, c)
	p.mu.Unlock()
	p.running.Done()
}

// setIdle marks whether Shutdown may close c. It returns false when the proxy is
// closing and c should not wait for another request.
func (p *Proxy) setIdle(c *Conn, idle bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	c.idle = idle
	return !p.closing
}

// setHTTP2 lets Shutdown end an HTTP/2 client. It returns false when the proxy
// is closing already.
func (p *Proxy) setHTTP2(c *Conn, server *http.Server) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	c.idle, c.http2 = false, server
	return !p.closing
}
