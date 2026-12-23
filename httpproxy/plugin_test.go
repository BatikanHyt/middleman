package httpproxy

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/batikanhyt/middleman/message"
)

// pluginFunc is a plugin made of one function.
type pluginFunc func(*Proxy)

func (f pluginFunc) Register(p *Proxy) { f(p) }

var skipFailures = PluginSettings{ContinueOnFailure: true}

// breakAll changes everything it can reach in a message.
func breakAll(m *message.Message) {
	m.Header.Set("X-Test", "broken")
	m.Header.Set("Got", "broken")
	m.Header.Del("Content-Type")
	m.Problems = append(m.Problems, message.BadName)
	m.SetBody([]byte("broken"))
	m.Trailer.Add("Sum", "broken")
}

// Traffic must go on as if a plugin that failed was not there, whatever it did
// to the message before that.
func TestContinueOnFailure(t *testing.T) {
	t.Parallel()
	failures := map[string]func(*message.Message) error{
		"error": func(m *message.Message) error { breakAll(m); return errors.New("bug") },
		"panic": func(m *message.Message) error { breakAll(m); panic("bug") },
		"after ReadBody": func(m *message.Message) error {
			m.ReadBody(1 << 20)
			breakAll(m)
			return errors.New("bug")
		},
		"after a part": func(m *message.Message) error {
			io.ReadFull(m.Body, make([]byte, 3))
			return errors.New("bug")
		},
		"after ReadBody hit its limit": func(m *message.Message) error {
			_, err := m.ReadBody(3)
			return err
		},
		"after Close": func(m *message.Message) error {
			m.Body.Close()
			return errors.New("bug")
		},
	}
	for name, failure := range failures {
		for _, http2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, http2 %v", name, http2), func(t *testing.T) {
				server := secure(t, http2)
				authority := newCA(t)
				p := New(Config{CA: authority, Transport: trusting(server), Logger: slog.New(slog.DiscardHandler)})
				p.UseWith(skipFailures, pluginFunc(func(p *Proxy) {
					p.OnRequest(func(ex *Exchange) error {
						ex.Request.Method = "PUT"
						ex.Request.URL.Path = "/broken"
						return failure(&ex.Request.Message)
					})
					p.OnResponse(func(ex *Exchange) error {
						ex.Response.StatusCode = 500
						return failure(&ex.Response.Message)
					})
				}))
				p.Use(tag("next"))
				p.OnComplete(func(ex *Exchange) {
					if ex.Err != nil || len(ex.Request.Problems)+len(ex.Response.Problems) > 0 {
						t.Errorf("Err %v, problems %v and %v", ex.Err, ex.Request.Problems, ex.Response.Problems)
					}
				})
				_, client := start(t, p)
				trust(client, authority.Certificate(), http2)

				body := strings.Repeat("content ", 10_000)
				res, got := do(t, client, "POST", server.URL+"/fine", body)
				if res.StatusCode != 200 || got != body || res.Header.Get("Tags") != "next" {
					t.Errorf("status %d, %d bytes, header %v", res.StatusCode, len(got), res.Header)
				}
				if head := res.Header.Get("Got"); !strings.HasSuffix(head, "/fine next") {
					t.Errorf("the server got %q", head)
				}
				if sum := res.Trailer.Get("Sum"); sum != fmt.Sprint(len(body)) {
					t.Errorf("trailer %q", sum)
				}
			})
		}
	}
}

// Each plugin must get the body as the plugins before it left it. Undoing one
// plugin must not undo the others.
func TestPluginsShareTheBody(t *testing.T) {
	server, _, _ := echo(t)
	add := func(text string, err error) Plugin {
		return pluginFunc(func(p *Proxy) {
			p.OnRequest(func(ex *Exchange) error {
				body, readErr := ex.Request.ReadBody(1000)
				ex.Request.SetBody(append(slices.Clip(body), text...))
				return errors.Join(readErr, err)
			})
		})
	}
	for want, failure := range map[string]error{"body A B C": nil, "body A C": errors.New("bug")} {
		p := New(quiet())
		p.Use(add(" A", nil))
		p.UseWith(skipFailures, add(" B", failure), add(" C", nil))
		_, client := start(t, p)
		if _, got := do(t, client, "POST", server.URL, "body"); got != want {
			t.Errorf("the server got %q, want %q", got, want)
		}
	}
}

// Without the setting, the default must stay to block. An answer that the
// plugin made before it failed must not reach the client either way.
func TestFailureOfPlugin(t *testing.T) {
	server, requests, _ := echo(t)
	plugin := pluginFunc(func(p *Proxy) {
		p.OnRequest(func(ex *Exchange) error {
			ex.Response = message.NewResponse(200, "half an answer")
			return errors.New("bug")
		})
	})
	for _, continues := range []bool{false, true} {
		p := New(quiet())
		p.UseWith(PluginSettings{ContinueOnFailure: continues}, plugin)
		_, client := start(t, p)
		requests.Store(0)
		res, body := do(t, client, "POST", server.URL, "x")
		if continues && (body != "x" || requests.Load() != 1) {
			t.Errorf("continues: got %d %q", res.StatusCode, body)
		}
		if !continues && (res.StatusCode != 502 || requests.Load() != 0) {
			t.Errorf("blocks: got %d %q", res.StatusCode, body)
		}
	}
}

// A body that is only partly there must never be sent as if it was whole.
func TestMaxBodyCopy(t *testing.T) {
	server, requests, _ := echo(t)
	for size, want := range map[int]int{100: 200, 101: 418} {
		p := New(quiet())
		p.UseWith(PluginSettings{ContinueOnFailure: true, MaxBodyCopy: 100}, pluginFunc(func(p *Proxy) {
			p.OnRequest(func(ex *Exchange) error {
				ex.Request.ReadBody(1000)
				return errors.New("bug")
			})
		}))
		p.OnError(func(ex *Exchange, err error) {
			if errors.Is(err, errBodyLost) {
				ex.Response = message.NewResponse(418, "")
			}
		})
		_, client := start(t, p)
		requests.Store(0)
		res, _ := do(t, client, "POST", server.URL, strings.Repeat("x", size))
		if res.StatusCode != want || (requests.Load() == 1) != (want == 200) {
			t.Errorf("%d bytes: status %d, the server got %d requests", size, res.StatusCode, requests.Load())
		}
	}
}

// The setting must not change what a plugin that works does, or cost the exact
// bytes of a body that it left alone.
func TestContinueWithoutFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	got := make(chan string, 1)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			r := bufio.NewReader(conn)
			var all strings.Builder
			for !strings.HasSuffix(all.String(), "0\r\n\r\n") {
				line, err := r.ReadString('\n')
				all.WriteString(line)
				if err != nil {
					break
				}
			}
			got <- all.String()
			io.WriteString(conn, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
			conn.Close()
		}
	}()

	const body = "3;note=a\r\nabc\r\n0\r\n\r\n"
	for name, test := range map[string]struct {
		hook func(*message.Message)
		want string
	}{
		"untouched": {func(m *message.Message) { m.Header.Set("A", "2") }, body},
		"wrapped": {func(m *message.Message) {
			old := m.Body
			m.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(strings.NewReader("> "), old), old}
		}, "2\r\n> \r\n3\r\nabc\r\n0\r\n\r\n"},
		"replaced": {func(m *message.Message) {
			m.SetBodyStream(io.NopCloser(strings.NewReader("new")))
		}, "3\r\nnew\r\n0\r\n\r\n"},
	} {
		p := New(Config{})
		p.UseWith(skipFailures, pluginFunc(func(p *Proxy) {
			p.OnRequest(func(ex *Exchange) error { test.hook(&ex.Request.Message); return nil })
		}))
		address, _ := start(t, p)
		conn, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "POST http://%s/ HTTP/1.1\r\nHost: %[1]s\r\nTransfer-Encoding: chunked\r\n\r\n%s", listener.Addr(), body)
		if _, sent, _ := strings.Cut(<-got, "\r\n\r\n"); sent != test.want {
			t.Errorf("%s: the server got %q, want %q", name, sent, test.want)
		}
		conn.Close()
	}
}

// Tunnels and WebSockets must go on too, with the data as it was.
func TestContinueInTunnel(t *testing.T) {
	server := secure(t, false)
	p := New(quiet())
	p.UseWith(skipFailures, pluginFunc(func(p *Proxy) {
		p.OnClientConnect(func(*Conn) error { return errors.New("bug") })
		p.OnTunnel(func(t *Tunnel) Action { t.Host = "127.0.0.1:1"; panic("bug") })
		p.OnTunnelData(func(_ *Tunnel, chunk *Chunk) { clear(chunk.Data); chunk.Data = nil; panic("bug") })
	}))
	_, client := start(t, p)
	trust(client, server.Certificate(), false)
	if res, body := do(t, client, "POST", server.URL, "x"); res.StatusCode != 200 || body != "x" {
		t.Errorf("got %d %q", res.StatusCode, body)
	}
}

func TestContinueInWebSocket(t *testing.T) {
	p := New(quiet())
	p.UseWith(skipFailures, pluginFunc(func(p *Proxy) {
		p.OnWebSocketMessage(func(_ *Exchange, m *WebSocketMessage) { clear(m.Data); m.Drop = true; panic("bug") })
	}))
	m := &WebSocketMessage{Data: []byte("hello")}
	p.onWebSocketMessage[0](nil, m)
	if string(m.Data) != "hello" || m.Drop {
		t.Errorf("got %q, drop %v", m.Data, m.Drop)
	}
}

// Nobody would notice that a plugin does nothing, so each failure must be logged,
// but once, or the log shows two problems for one.
func TestFailureIsLogged(t *testing.T) {
	server, _, _ := echo(t)
	for want, hook := range map[string]func(*Exchange) error{
		"database is gone": func(*Exchange) error { return errors.New("database is gone") },
		"plugin_test.go":   func(*Exchange) error { panic("bug") }, // from the stack
		"longer than":      func(ex *Exchange) error { <-ex.Context().Done(); return nil },
		"MaxBodyCopy": func(ex *Exchange) error { // this one cannot be undone
			ex.Request.ReadBody(10)
			return errors.New("bug")
		},
	} {
		var log bytes.Buffer
		p := New(Config{Logger: slog.New(slog.NewTextHandler(&log, nil))})
		p.UseWith(PluginSettings{ContinueOnFailure: true, MaxBodyCopy: 1, Timeout: 50 * time.Millisecond}, pluginFunc(func(p *Proxy) {
			p.OnRequest(hook)
		}))
		_, client := start(t, p)
		do(t, client, "POST", server.URL, "body")
		p.Close()
		got := log.String()
		if lost := want == "MaxBodyCopy"; strings.Contains(got, "exchange failed") != lost || strings.Contains(got, "going on") == lost {
			t.Errorf("%s: got %q", want, got)
		}
		if strings.Count(got, "level=ERROR") != 1 || !strings.Contains(got, "pluginFunc") || !strings.Contains(got, want) {
			t.Errorf("%s: got %q", want, got)
		}
	}
}

// A plugin that is skipped must not cost a copy of all data in tunnels.
func TestSkippedPluginCopiesNothing(t *testing.T) {
	p := New(quiet())
	p.UseWith(PluginSettings{ContinueOnFailure: true, SkipAfter: 1}, pluginFunc(func(p *Proxy) {
		p.OnTunnelData(func(*Tunnel, *Chunk) { panic("bug") })
		p.OnWebSocketMessage(func(*Exchange, *WebSocketMessage) { panic("bug") })
	}))
	chunk, m := &Chunk{Data: make([]byte, 1000)}, &WebSocketMessage{Data: make([]byte, 1000)}
	call := func() {
		p.onTunnelData[0](nil, chunk)
		p.onWebSocketMessage[0](nil, m)
	}
	call()
	if allocs := testing.AllocsPerRun(10, call); allocs > 0 {
		t.Errorf("%v allocations", allocs)
	}
}
