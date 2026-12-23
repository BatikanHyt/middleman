package httpproxy

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/batikanhyt/middleman/message"
)

// guard runs a hook of a plugin that may fail without stopping traffic.
type guard struct {
	proxy   *Proxy
	plugin  string // for the log
	maxCopy int    // of a body; 0 means no limit
	breaker
}

// guardHooks wraps the hooks that were added since before.
func (p *Proxy) guardHooks(before hooks, plugin Plugin, settings PluginSettings) {
	skip := settings.SkipFor
	if skip <= 0 {
		skip = defaultSkip
	}
	newGuard := func() *guard {
		return &guard{
			proxy:   p,
			plugin:  fmt.Sprintf("%T", plugin),
			maxCopy: limit(settings.MaxBodyCopy, defaultBodyCopy),
			breaker: breaker{after: settings.SkipAfter, skip: skip},
		}
	}
	wrap(p.onConnect[len(before.onConnect):], func(hook func(*Conn) error) func(*Conn) error {
		return newGuard().connect(hook)
	})
	wrap(p.onDisconnect[len(before.onDisconnect):], func(hook func(*Conn)) func(*Conn) {
		g := newGuard()
		return func(c *Conn) { g.run(func() { hook(c) }) }
	})
	wrap(p.onTunnel[len(before.onTunnel):], func(hook func(*Tunnel) Action) func(*Tunnel) Action {
		return newGuard().tunnel(hook)
	})
	wrap(p.onTunnelErr[len(before.onTunnelErr):], func(hook func(*Tunnel, error)) func(*Tunnel, error) {
		g := newGuard()
		return func(t *Tunnel, err error) { g.run(func() { hook(t, err) }) }
	})
	wrap(p.onTunnelData[len(before.onTunnelData):], func(hook func(*Tunnel, *Chunk)) func(*Tunnel, *Chunk) {
		return newGuard().tunnelData(hook)
	})
	wrap(p.onRequest[len(before.onRequest):], func(hook func(*Exchange) error) func(*Exchange) error {
		return newGuard().request(hook)
	})
	wrap(p.onResponse[len(before.onResponse):], func(hook func(*Exchange) error) func(*Exchange) error {
		return newGuard().response(hook)
	})
	wrap(p.onError[len(before.onError):], func(hook func(*Exchange, error)) func(*Exchange, error) {
		return newGuard().onError(hook)
	})
	wrap(p.onComplete[len(before.onComplete):], func(hook func(*Exchange)) func(*Exchange) {
		g := newGuard()
		return func(ex *Exchange) { g.run(func() { hook(ex) }) }
	})
	wrap(p.onWebSocketMessage[len(before.onWebSocketMessage):], func(hook func(*Exchange, *WebSocketMessage)) func(*Exchange, *WebSocketMessage) {
		return newGuard().webSocketMessage(hook)
	})
}

func wrap[H any](hooks []H, with func(H) H) {
	for i, hook := range hooks {
		hooks[i] = with(hook)
	}
}

// run calls a hook that changes nothing, unless it is skipped.
func (g *guard) run(hook func()) {
	if g.allow() {
		g.try(func() error { hook(); return nil })
	}
}

// try calls a hook that allow has let through. It reports whether that failed.
func (g *guard) try(hook func() error) (failed bool) {
	if err := catch(hook); err != nil {
		g.noteFailure(err, true)
		return true
	}
	g.succeeded()
	return false
}

// noteFailure logs and counts err. If undone is false, the exchange fails too.
func (g *guard) noteFailure(err error, undone bool) {
	text := "httpproxy: plugin failed, going on without it"
	if !undone {
		text = "httpproxy: plugin failed, and its changes cannot be undone"
	}
	details := []any{"plugin", g.plugin, "err", err}
	if caught, ok := errors.AsType[*panicError](err); ok {
		details = append(details, "stack", string(caught.stack))
	}
	log := g.proxy.errorLog()
	log.Error(text, details...)
	if g.failed() {
		log.Error("httpproxy: plugin keeps failing and is skipped", "plugin", g.plugin, "for", g.skip)
	}
}

func (g *guard) connect(hook func(*Conn) error) func(*Conn) error {
	return func(c *Conn) error {
		if g.allow() {
			g.try(func() error { return hook(c) })
		}
		return nil
	}
}

func (g *guard) tunnel(hook func(*Tunnel) Action) func(*Tunnel) Action {
	return func(t *Tunnel) (action Action) {
		if !g.allow() {
			return Default
		}
		saved := *t
		if g.try(func() error { action = hook(t); return nil }) {
			*t = saved
		}
		return action
	}
}

func (g *guard) tunnelData(hook func(*Tunnel, *Chunk)) func(*Tunnel, *Chunk) {
	return func(t *Tunnel, chunk *Chunk) {
		if !g.allow() {
			return
		}
		saved := *chunk
		saved.Data = bytes.Clone(chunk.Data)
		if g.try(func() error { hook(t, chunk); return nil }) {
			*chunk = saved
		}
	}
}

func (g *guard) webSocketMessage(hook func(*Exchange, *WebSocketMessage)) func(*Exchange, *WebSocketMessage) {
	return func(ex *Exchange, m *WebSocketMessage) {
		if !g.allow() {
			return
		}
		saved := *m
		saved.Data = bytes.Clone(m.Data)
		if g.try(func() error { hook(ex, m); return nil }) {
			*m = saved
		}
	}
}

func (g *guard) request(hook func(*Exchange) error) func(*Exchange) error {
	return func(ex *Exchange) error {
		r := ex.Request
		saved := *r
		if r.URL != nil {
			url := *r.URL
			saved.URL = &url
		}
		return g.exchange(ex, &r.Message, hook, func() { r.Method, r.URL = saved.Method, saved.URL })
	}
}

func (g *guard) response(hook func(*Exchange) error) func(*Exchange) error {
	return func(ex *Exchange) error {
		r := ex.Response
		if r == nil {
			return g.exchange(ex, new(message.Message), hook, func() {})
		}
		status, reason := r.StatusCode, r.Reason
		return g.exchange(ex, &r.Message, hook, func() { r.StatusCode, r.Reason = status, reason })
	}
}

func (g *guard) onError(hook func(*Exchange, error)) func(*Exchange, error) {
	return func(ex *Exchange, err error) {
		if g.response(func(ex *Exchange) error { hook(ex, err); return nil })(ex) != nil {
			// The start of the body is lost, so the client gets the standard 502.
			g.proxy.catch(ex.Response.Body.Close)
			ex.Response = nil
		}
	}
}

// exchange runs a hook that may change ex and m. If the hook fails, it undoes
// that, with undoRest for what is not in m. It returns an error if it cannot.
func (g *guard) exchange(ex *Exchange, m *message.Message, hook func(*Exchange) error, undoRest func()) error {
	if !g.allow() {
		return nil
	}
	saved := *ex
	saved.data = maps.Clone(ex.data)
	s := takeSnapshot(m, g.maxCopy)
	err := catch(func() error { return hook(ex) })
	if err == nil {
		g.succeeded()
		s.keep()
		return nil
	}
	left := saved.ctx.Err() != nil // then the hook noticed that, and is not to blame
	if ex.Response != nil && ex.Response != saved.Response && ex.Response.Body != nil {
		g.proxy.catch(ex.Response.Body.Close)
	}
	*ex = saved
	undoRest()
	discarded, undoErr := s.undo()
	if discarded != nil {
		g.proxy.catch(discarded.Close)
	}
	if !left {
		g.noteFailure(err, undoErr == nil)
	}
	if undoErr != nil {
		// Without %w for err, which would log a panic again.
		undoErr = fmt.Errorf("%w: %s: %v", undoErr, g.plugin, err)
	}
	return undoErr
}

// breaker skips a hook that keeps failing.
type breaker struct {
	after int // failures in a row; 0 means never
	skip  time.Duration

	mu       sync.Mutex
	failures int
	until    time.Time // end of the skipping, if failures has reached after
}

// allow reports whether the hook may be called.
func (b *breaker) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.after <= 0 || b.failures < b.after {
		return true
	}
	now := time.Now()
	if now.Before(b.until) {
		return false
	}
	b.until = now.Add(b.skip) // others stay out while this call tries the hook
	return true
}

func (b *breaker) succeeded() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures = 0
}

// failed reports whether the hook is skipped from now on and was not before.
func (b *breaker) failed() (skipped bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures++
	b.until = time.Now().Add(b.skip)
	return b.failures == b.after
}
