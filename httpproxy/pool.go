package httpproxy

import (
	"slices"
	"strings"
	"time"

	"github.com/batikanhyt/middleman/internal/ascii"
	"github.com/batikanhyt/middleman/message"
)

// CloseIdleConnections closes the connections that no request uses.
func (t *Transport) CloseIdleConnections() {
	t.mu.Lock()
	idle := t.idle
	t.idle, t.count = nil, 0
	var http2 []*http2Conn
	for _, list := range t.http2 {
		for _, cc := range slices.Clone(list) {
			if cc.unused() {
				t.removeHTTP2(cc)
				http2 = append(http2, cc)
			}
		}
	}
	t.mu.Unlock()
	for _, list := range idle {
		for _, u := range list {
			u.leaveIdle()
			u.Close()
		}
	}
	for _, cc := range http2 {
		cc.Close()
	}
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

// put keeps u for a later request. If there are too many, it closes the one that
// has been idle for longest, so that a client that opens many cannot keep the others
// from using theirs again.
func (t *Transport) put(u *upstream) {
	if u.loggedIn && u.owner == nil {
		u.Close()
		return
	}
	t.mu.Lock()
	if t.idle == nil {
		t.idle = make(map[route][]*upstream)
	}
	t.idle[u.route] = append(t.idle[u.route], u)
	t.count++
	t.turn++
	u.idleSince = t.turn
	u.stopWatch = u.watch(closedChan, func() { t.drop(u) })
	if timeout := t.idleTimeout(); timeout > 0 {
		u.expiry = time.AfterFunc(timeout, func() { t.drop(u) })
	}
	var oldest *upstream
	if list := t.idle[u.route]; len(list) > maxIdlePerHost {
		oldest = list[0]
	} else if t.count > maxIdle {
		for _, list := range t.idle {
			if oldest == nil || list[0].idleSince < oldest.idleSince {
				oldest = list[0]
			}
		}
	}
	if oldest != nil {
		t.remove(oldest)
	}
	t.mu.Unlock()
	if oldest != nil {
		oldest.leaveIdle()
		oldest.Close()
	}
}

// drop closes u if it is still idle.
func (t *Transport) drop(u *upstream) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.remove(u) {
		if u.expiry != nil {
			u.expiry.Stop()
		}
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
	if u.expiry != nil {
		u.expiry.Stop()
	}
	u.stopWatch()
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
