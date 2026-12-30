package httpproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/batikanhyt/middleman/internal/websocket"
)

func TestWebSocket(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		for {
			f, err := websocket.ReadFrame(rw.Reader, true, 1<<20)
			if err != nil || websocket.WriteFrame(conn, f, false) != nil || f.Opcode == websocket.OpClose {
				return
			}
		}
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()

	for _, hooks := range []bool{false, true} {
		p := New(Config{CA: newCA(t), Transport: trusting(server)})
		done := make(chan error, 1)
		p.OnComplete(func(ex *Exchange) { done <- ex.Err })
		if hooks {
			p.OnWebSocketMessage(func(_ *Exchange, m *WebSocketMessage) {
				m.Drop = string(m.Data) == "secret"
				if m.FromClient {
					m.Data = bytes.ToUpper(m.Data)
				}
			})
		}
		address, _ := start(t, p)
		tunnel, r := connect(t, address, strings.TrimPrefix(server.URL, "https://"))
		if r.Buffered() > 0 {
			t.Fatal("unexpected data")
		}
		conn := tls.Client(tunnel, &tls.Config{InsecureSkipVerify: true})
		io.WriteString(conn, "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		r = bufio.NewReader(conn)
		if res, err := http.ReadResponse(r, nil); err != nil || res.StatusCode != 101 {
			t.Fatalf("got %v, %v", res, err)
		}
		websocket.WriteFrame(conn, websocket.Frame{Final: true, Opcode: websocket.OpText, Data: []byte("secret")}, true)
		websocket.WriteFrame(conn, websocket.Frame{Opcode: websocket.OpText, Data: []byte("he")}, true)
		websocket.WriteFrame(conn, websocket.Frame{Final: true, Opcode: 9, Data: []byte("ping")}, true)
		websocket.WriteFrame(conn, websocket.Frame{Final: true, Opcode: websocket.OpContinuation, Data: []byte("llo")}, true)
		websocket.WriteFrame(conn, websocket.Frame{Final: true, Opcode: websocket.OpClose}, true)
		var got []string
		for {
			f, err := websocket.ReadFrame(r, false, 1<<20)
			if err != nil {
				break
			}
			got = append(got, string(f.Data))
		}
		want := "secret he ping llo "
		if hooks {
			want = "ping HELLO "
		}
		if strings.Join(got, " ") != want {
			t.Errorf("hooks %v: got %q, want %q", hooks, got, want)
		}
		conn.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("OnComplete did not run")
		}
	}
}

// A message is kept in memory for the hook, so its size needs a limit.
func TestWebSocketLimit(t *testing.T) {
	for limit, want := range map[int]string{4: "", 5: "hello", -1: "hello"} {
		client, proxy := net.Pipe()
		c := newClient(New(Config{MaxWebSocketMessage: limit}), proxy)
		got := make(chan string, 1)
		c.proxy.OnWebSocketMessage(func(_ *Exchange, m *WebSocketMessage) { got <- string(m.Data) })
		server, far := net.Pipe()
		go io.Copy(io.Discard, far)
		done := make(chan error, 1)
		go func() { done <- c.relayWebSocket(&Exchange{}, server) }()
		// Two frames, because their sizes count together.
		websocket.WriteFrame(client, websocket.Frame{Opcode: websocket.OpText, Data: []byte("he")}, true)
		websocket.WriteFrame(client, websocket.Frame{Final: true, Opcode: websocket.OpContinuation, Data: []byte("llo")}, true)
		select {
		case text := <-got:
			if text != want {
				t.Errorf("limit %d: got %q", limit, text)
			}
			client.Close()
			<-done
		case <-done:
			if want != "" {
				t.Errorf("limit %d: the connection ended", limit)
			}
		}
	}
}

// Hooks see nothing of a connection that has switched to another protocol than
// WebSocket, so neither side may choose one.
func TestOnlyWebSocketUpgrade(t *testing.T) {
	const switched = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
	const plain = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	for name, tt := range map[string]struct {
		request, answer string // Upgrade lines
		offered         string // what the server gets
		status          int
	}{
		"websocket":            {"Upgrade: WebSocket\r\n", "Upgrade: websocket\r\n", "WebSocket", 101},
		"second line":          {"Upgrade: websocket\r\nUpgrade: h2c\r\n", "", "", 200},
		"second item":          {"Upgrade: websocket, h2c\r\n", "", "", 200},
		"server chooses other": {"Upgrade: websocket\r\n", "Upgrade: h2c\r\n", "websocket", 502},
		"server chooses two":   {"Upgrade: websocket\r\n", "Upgrade: websocket\r\nUpgrade: h2c\r\n", "websocket", 502},
		"server does not say":  {"Upgrade: websocket\r\n", "X-Test: 1\r\n", "websocket", 502},
		"server was not asked": {"", "Upgrade: websocket\r\n", "", 502},
	} {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			p := New(quiet())
			p.transport.Dial = func(context.Context, string) (net.Conn, error) { return server, nil }
			address, _ := start(t, p)
			offered := make(chan string, 1)
			go func() {
				r, err := http.ReadRequest(bufio.NewReader(client))
				if err != nil {
					offered <- err.Error()
					return
				}
				offered <- strings.Join(r.Header.Values("Upgrade"), "; ")
				answer := plain
				if tt.answer != "" {
					answer = switched + tt.answer + "\r\n"
				}
				io.WriteString(client, answer)
			}()

			conn, err := net.Dial("tcp", address)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			io.WriteString(conn, "GET http://h/ HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\n"+tt.request+"\r\n")
			res, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := <-offered; got != tt.offered || res.StatusCode != tt.status {
				t.Errorf("the server was offered %q, want %q; status %d, want %d", got, tt.offered, res.StatusCode, tt.status)
			}
		})
	}
}
