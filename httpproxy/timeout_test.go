package httpproxy

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

// A security plugin that took too long must block, even if it then returns as if
// all was fine. With ContinueOnFailure, the exchange must go on with a context
// that is still usable.
func TestPluginTimeout(t *testing.T) {
	server, requests, _ := echo(t)
	for continues, want := range map[bool]int{false: 502, true: 200} {
		p := New(quiet())
		settings := PluginSettings{Timeout: time.Millisecond, ContinueOnFailure: continues}
		p.UseWith(settings, pluginFunc(func(p *Proxy) {
			p.OnRequest(func(ex *Exchange) error {
				<-ex.Context().Done()
				ex.Request.Header.Set("X-Test", "late")
				return nil
			})
		}))
		_, client := start(t, p)
		requests.Store(0)
		res, _ := do(t, client, "GET", server.URL, "")
		if res.StatusCode != want || (requests.Load() == 1) != continues {
			t.Errorf("continues %v: status %d, the server got %d requests", continues, res.StatusCode, requests.Load())
		}
	}
}

// Hooks that cannot return an error must not let a message through either.
func TestTimeoutOfWebSocketHook(t *testing.T) {
	p := New(quiet())
	p.UseWith(PluginSettings{Timeout: time.Millisecond}, pluginFunc(func(p *Proxy) {
		p.OnWebSocketMessage(func(ex *Exchange, _ *WebSocketMessage) { <-ex.Context().Done() })
	}))
	ex := &Exchange{ctx: t.Context()}
	err := p.catch(func() error { p.onWebSocketMessage[0](ex, new(WebSocketMessage)); return nil })
	if _, late := errors.AsType[*lateError](err); !late || ex.ctx.Err() != nil {
		t.Errorf("got %v, context %v", err, ex.ctx.Err())
	}
}

// Without skipping, each exchange waits for the timeout of a plugin that is
// broken. The skipping must end by itself, or one bad minute turns the plugin off
// for good. Only one call may try the hook, or all of them wait again.
func TestSkip(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := breaker{after: 3, skip: 30 * time.Second}
		b.failed()
		b.failed()
		b.succeeded()
		b.failed()
		if b.failed() || !b.allow() {
			t.Fatal("skipped too early")
		}
		if !b.failed() || b.allow() {
			t.Fatal("not skipped")
		}
		time.Sleep(30 * time.Second)
		if !b.allow() || b.allow() {
			t.Fatal("not exactly one call after the time")
		}
		if b.failed() || b.allow() {
			t.Fatal("the failed try did not start the time again silently")
		}
		time.Sleep(30 * time.Second)
		if !b.allow() {
			t.Fatal("skipped for too long")
		}
		b.succeeded()
		for range 2 {
			if !b.allow() {
				t.Fatal("still skipped after a success")
			}
		}
	})
}

// A hook that works must not reset the count of another one that fails.
func TestSkipCountsEachHook(t *testing.T) {
	server, _, _ := echo(t)
	var requests, responses, completed int
	p := New(quiet())
	settings := PluginSettings{ContinueOnFailure: true, SkipAfter: 2, Timeout: 20 * time.Millisecond}
	p.UseWith(settings, pluginFunc(func(p *Proxy) {
		p.OnRequest(func(*Exchange) error { requests++; return nil })
		p.OnResponse(func(*Exchange) error { responses++; return errors.New("bug") })
		p.OnComplete(func(ex *Exchange) { completed++; <-ex.Context().Done() })
	}))
	_, client := start(t, p)
	for range 4 {
		if res, _ := do(t, client, "GET", server.URL, ""); res.StatusCode != 200 {
			t.Errorf("status %d", res.StatusCode)
		}
	}
	p.Close() // waits for the hooks
	if requests != 4 || responses != 2 || completed != 2 {
		t.Errorf("%d request hooks, %d response hooks, %d complete hooks", requests, responses, completed)
	}
}

// Clients that leave early must not be able to switch off a plugin that works.
func TestClientLeavingIsNoFailure(t *testing.T) {
	p := New(quiet())
	calls := 0
	p.UseWith(PluginSettings{ContinueOnFailure: true, SkipAfter: 1}, pluginFunc(func(p *Proxy) {
		p.OnError(func(ex *Exchange, _ error) { calls++; panic(ex.Context().Err()) })
	}))
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	for range 2 {
		p.onError[0](&Exchange{ctx: gone}, nil)
	}
	if calls != 2 {
		t.Errorf("%d calls", calls)
	}
}
