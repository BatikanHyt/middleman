package httpproxy

import (
	"context"
	"fmt"
	"time"
)

// lateError means that a hook took longer than PluginSettings.Timeout.
type lateError struct {
	plugin  string
	timeout time.Duration
	err     error // from the hook, or nil
}

func (e *lateError) Error() string {
	text := fmt.Sprintf("httpproxy: plugin %s took longer than %v", e.plugin, e.timeout)
	if e.err != nil {
		text += ": " + e.err.Error()
	}
	return text
}

func (e *lateError) Unwrap() error { return e.err }

// limitHooks sets a time limit for the hooks that were added since before, if
// they get an Exchange. Others have no context that could tell them to stop.
func (p *Proxy) limitHooks(before hooks, plugin Plugin, timeout time.Duration) {
	name := fmt.Sprintf("%T", plugin)
	limited := func(hook func(*Exchange) error) func(*Exchange) error {
		return func(ex *Exchange) error {
			return withTimeout(ex, name, timeout, func() error { return hook(ex) })
		}
	}
	// must fails like a panic, for hooks that cannot return an error.
	must := func(ex *Exchange, hook func()) {
		if err := withTimeout(ex, name, timeout, func() error { hook(); return nil }); err != nil {
			panic(err)
		}
	}
	wrap(p.onRequest[len(before.onRequest):], limited)
	wrap(p.onResponse[len(before.onResponse):], limited)
	wrap(p.onError[len(before.onError):], func(hook func(*Exchange, error)) func(*Exchange, error) {
		return func(ex *Exchange, err error) { must(ex, func() { hook(ex, err) }) }
	})
	wrap(p.onComplete[len(before.onComplete):], func(hook func(*Exchange)) func(*Exchange) {
		return func(ex *Exchange) { must(ex, func() { hook(ex) }) }
	})
	wrap(p.onWebSocketMessage[len(before.onWebSocketMessage):], func(hook func(*Exchange, *WebSocketMessage)) func(*Exchange, *WebSocketMessage) {
		return func(ex *Exchange, m *WebSocketMessage) { must(ex, func() { hook(ex, m) }) }
	})
}

// withTimeout cancels the context of ex when the time is up. If that happened,
// it returns a *lateError once the hook has returned.
func withTimeout(ex *Exchange, plugin string, timeout time.Duration, hook func() error) error {
	outer := ex.ctx
	defer func() { ex.ctx = outer }() // also after a panic
	ctx, cancel := context.WithTimeout(outer, timeout)
	defer cancel()
	ex.ctx = ctx
	err := hook()
	if ctx.Err() != nil && outer.Err() == nil {
		return &lateError{plugin, timeout, err}
	}
	return err
}
