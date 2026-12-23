package httpproxy

import (
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/batikanhyt/middleman/http1"
	"github.com/batikanhyt/middleman/message"
)

// closable is a body that notes when it is closed. Like a body from the network,
// it may find a trailer then.
type closable struct {
	io.Reader
	onClose func()
	closed  int
}

func (b *closable) Close() error {
	b.closed++
	if b.onClose != nil {
		b.onClose()
	}
	return nil
}

// A body that nobody uses any more must be closed, or its file or connection
// stays open. The trailer of the old body must not end up behind the new one.
func TestGuardClosesUnusedBody(t *testing.T) {
	for _, fails := range []bool{false, true} {
		m := new(message.Message)
		old := &closable{Reader: strings.NewReader("old"), onClose: func() { m.Trailer.Add("Sum", "old") }}
		set := &closable{Reader: strings.NewReader("new")}
		m.Body = old
		s := takeSnapshot(m, 0)
		m.SetBodyStream(set)
		if old.closed > 0 {
			t.Fatal("closed while the hook can still fail")
		}
		if !fails {
			s.keep()
			if m.Body != set || old.closed != 1 || set.closed != 0 || m.Trailer.Len() > 0 {
				t.Errorf("kept: old closed %d times, new %d, trailer %v", old.closed, set.closed, m.Trailer)
			}
			continue
		}
		discarded, err := s.undo()
		if err != nil || discarded != set || m.Body != old || old.closed > 0 {
			t.Errorf("undone: %v, discarded %v, body %v, closed %d times", err, discarded, m.Body, old.closed)
		}
	}
}

// A response body that a hook set before it failed must be closed too.
func TestGuardClosesDiscardedBody(t *testing.T) {
	server, _, _ := echo(t)
	set := &closable{Reader: strings.NewReader("new")}
	p := New(quiet())
	p.UseWith(skipFailures, pluginFunc(func(p *Proxy) {
		p.OnResponse(func(ex *Exchange) error {
			ex.Response.SetBodyStream(set)
			return errors.New("bug")
		})
	}))
	_, client := start(t, p)
	if _, got := do(t, client, "POST", server.URL, "x"); got != "x" || set.closed != 1 {
		t.Errorf("got %q, closed %d times", got, set.closed)
	}
}

// Undoing a hook must not hide that the message is malformed, which was only
// found because the hook read the body.
func TestUndoKeepsBadChunk(t *testing.T) {
	options := http1.Options{AllowProblems: message.AllProblems()}
	r := http1.NewReader(strings.NewReader("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3 \r\nabc\r\n0\r\n\r\n"), options)
	res, err := r.ReadResponse("GET")
	if err != nil {
		t.Fatal(err)
	}
	s := takeSnapshot(&res.Message, 0)
	res.ReadBody(100)
	if _, err := s.undo(); err != nil {
		t.Fatal(err)
	}
	if len(res.Problems) != 1 || res.Problems[0] != message.BadChunk {
		t.Errorf("problems %v", res.Problems)
	}
}

// If a goroutine of the hook is still reading, the bytes it gets would be missing.
func TestUndoDuringRead(t *testing.T) {
	r, w := io.Pipe()
	started := make(chan struct{})
	m := &message.Message{Body: &closable{Reader: readerFunc(func(p []byte) (int, error) {
		close(started)
		return r.Read(p)
	})}}
	s := takeSnapshot(m, 0)
	body, done := m.Body, make(chan struct{})
	go func() {
		defer close(done)
		body.Read(make([]byte, 10))
	}()
	<-started
	if _, err := s.undo(); !errors.Is(err, errBodyLost) {
		t.Errorf("got %v", err)
	}
	w.Close()
	<-done
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// If a plugin has read the start of an error page and fails, the client must not
// get only the rest.
func TestGuardLosesErrorPage(t *testing.T) {
	page := &closable{Reader: strings.NewReader("abcdefghij")}
	p := New(quiet())
	p.OnRequest(func(*Exchange) error { return errors.New("blocked") })
	p.OnError(func(ex *Exchange, _ error) {
		ex.Response = message.NewResponse(403, "")
		ex.Response.SetBodyStream(page)
	})
	p.UseWith(PluginSettings{ContinueOnFailure: true, MaxBodyCopy: 2}, pluginFunc(func(p *Proxy) {
		p.OnError(func(ex *Exchange, _ error) { ex.Response.ReadBody(6); panic("bug") })
	}))
	_, client := start(t, p)
	if res, got := do(t, client, "GET", "http://h/", ""); res.StatusCode != 502 || page.closed != 1 {
		t.Errorf("status %d, body %q, closed %d times", res.StatusCode, got, page.closed)
	}
}
