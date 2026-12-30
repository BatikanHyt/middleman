package httpproxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/batikanhyt/middleman/message"
)

// sendHTTP2Raw sends one request that net/http would not send, and returns the
// status of the answer, or 0 if the server refused the request in another way.
func sendHTTP2Raw(t *testing.T, address string, fields [][2]string, body string) int {
	t.Helper()
	conn, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}, ServerName: "h"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))

	frame := func(kind, flags byte, stream uint32, data []byte) []byte {
		b := binary.BigEndian.AppendUint32(nil, uint32(len(data))<<8|uint32(kind))
		b = binary.BigEndian.AppendUint32(append(b, flags), stream)
		return append(b, data...)
	}
	var head []byte
	for _, f := range fields {
		head = append(head, 0, byte(len(f[0]))) // a literal field, RFC 7541, 6.2.2
		head = append(append(head, f[0]...), byte(len(f[1])))
		head = append(head, f[1]...)
	}
	const settings, headers, data, endStream, endHeaders = 4, 1, 0, 1, 4
	out := append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), frame(settings, 0, 0, nil)...)
	if body == "" {
		out = append(out, frame(headers, endHeaders|endStream, 1, head)...)
	} else {
		out = append(out, frame(headers, endHeaders, 1, head)...)
		out = append(out, frame(data, endStream, 1, []byte(body))...)
	}
	conn.Write(out)

	r := bufio.NewReader(conn)
	for {
		var start [9]byte
		if _, err := io.ReadFull(r, start[:]); err != nil {
			return 0
		}
		payload := make([]byte, binary.BigEndian.Uint32(start[:])>>8)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0
		}
		if start[3] == headers {
			return map[byte]int{0x88: 200, 0x8c: 400}[payload[0]] // RFC 7541, appendix A
		}
	}
}

// Lengths and hosts that servers read in different ways let a client hide a
// request in the connection that it shares with others.
func TestHTTP2Smuggling(t *testing.T) {
	server, _, _ := echo(t)
	target, _ := url.Parse(server.URL)
	authority := newCA(t)
	for name, tt := range map[string]struct {
		field   [2]string
		body    string
		want    int
		problem message.Problem
	}{
		"plus":         {[2]string{"content-length", "+5"}, "", 400, message.BadLength},
		"hex":          {[2]string{"content-length", "0x5"}, "", 400, message.BadLength},
		"list":         {[2]string{"content-length", "5, 5"}, "", 400, message.BadLength},
		"good length":  {[2]string{"content-length", "5"}, "hello", 200, ""},
		"other host":   {[2]string{"host", "evil"}, "", 400, message.DuplicateHost},
		"the same one": {[2]string{"host", "h"}, "", 200, ""},
		"two in one":   {[2]string{":authority", "h:80:90"}, "", 400, message.BadHost},
	} {
		t.Run(name, func(t *testing.T) {
			for _, lenient := range []bool{false, true} {
				var allowed []message.Problem
				if lenient {
					allowed = []message.Problem{tt.problem}
				}
				p := New(Config{AllowProblems: allowed, Reverse: &Reverse{Target: target, KeepHost: true}})
				var seen *message.Request
				p.OnRequest(func(ex *Exchange) error {
					seen = ex.Request
					if lenient {
						ex.Response = message.NewResponse(200, "")
					}
					return nil
				})
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				go p.Serve(tls.NewListener(listener, &tls.Config{NextProtos: []string{"h2"}, GetCertificate: authority.GetCertificate}))

				fields := [][2]string{{":method", "POST"}, {":scheme", "https"}, {":authority", "h"}, {":path", "/"}, tt.field}
				if tt.field[0] == ":authority" {
					fields = append(fields[:2:2], tt.field, fields[3])
				}
				got := sendHTTP2Raw(t, listener.Addr().String(), fields, tt.body)
				p.Close()

				if !lenient {
					if got != tt.want {
						t.Errorf("status %d, want %d", got, tt.want)
					}
					if (seen != nil) != (tt.want == 200) {
						t.Errorf("hook saw %+v", seen)
					}
					if seen != nil && len(seen.Header.Values("Host")) != 1 {
						t.Errorf("hosts %q", seen.Header.Values("Host"))
					}
					continue
				}
				if seen == nil {
					t.Fatalf("lenient: status %d and no hook", got)
				}
				if want := fmt.Sprint([]message.Problem{tt.problem}); tt.problem != "" && fmt.Sprint(seen.Problems) != want || tt.problem == "" && len(seen.Problems) > 0 {
					t.Errorf("problems %v, want %q", seen.Problems, tt.problem)
				}
			}
		})
	}
}

// A client that starts an upload and then says nothing must not hold the
// exchange and a server connection for ever.
func TestSilentUpload(t *testing.T) {
	t.Parallel()
	for _, http2 := range []bool{false, true} {
		server := secure(t, http2)
		authority := newCA(t)
		p := New(Config{CA: authority, Transport: trusting(server), StallTimeout: 200 * time.Millisecond})
		done := make(chan error, 1)
		p.OnComplete(func(ex *Exchange) { done <- ex.Err })
		_, client := start(t, p)
		trust(client, authority.Certificate(), http2)
		body, upload := io.Pipe()
		go func() {
			req, _ := http.NewRequest("POST", server.URL, body)
			if res, err := client.Do(req); err == nil {
				res.Body.Close()
			}
		}()
		io.WriteString(upload, "hello")
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("http2 %v: no error", http2)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("http2 %v: the exchange goes on", http2)
		}
		upload.Close()
	}
}

// A slow upload is fine as long as something arrives now and then.
func TestSlowUpload(t *testing.T) {
	t.Parallel()
	for _, http2 := range []bool{false, true} {
		server := secure(t, http2)
		authority := newCA(t)
		p := New(Config{CA: authority, Transport: trusting(server), StallTimeout: 300 * time.Millisecond})
		p.OnError(func(_ *Exchange, err error) { t.Log(err) })
		_, client := start(t, p)
		trust(client, authority.Certificate(), http2)
		body, upload := io.Pipe()
		go func() {
			for range 5 {
				time.Sleep(100 * time.Millisecond)
				io.WriteString(upload, "x")
			}
			upload.Close()
		}()
		res, err := client.Post(server.URL, "", body)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(res.Body)
		res.Body.Close()
		if string(got) != "xxxxx" || err != nil {
			t.Errorf("http2 %v: got %q, %v", http2, got, err)
		}
	}
}

// finishedWriter reports a use after its handler has returned. net/http may then
// use the writer for another request.
type finishedWriter struct {
	*httptest.ResponseRecorder
	t        *testing.T
	finished atomic.Bool
}

func (w *finishedWriter) SetReadDeadline(time.Time) error {
	if w.finished.Load() {
		w.t.Error("the writer is used after its handler")
	}
	return nil
}

// The server may answer while the client is still sending. Then the upload goes on
// for a moment after the handler has returned.
func TestUploadAfterHandler(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		t.Cleanup(func() { conn.Close() })
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	}))
	defer server.Close()
	p := New(Config{})
	defer p.Close()
	conn, other := net.Pipe()
	defer conn.Close()
	defer other.Close()

	body, upload := io.Pipe()
	closed := make(chan struct{})
	r := httptest.NewRequest("POST", server.URL, &closable{Reader: body, onClose: func() { close(closed) }})
	r.ProtoMajor = 2
	w := &finishedWriter{ResponseRecorder: httptest.NewRecorder(), t: t}
	newClient(p, conn).handleHTTP2(w, r)
	w.finished.Store(true)
	upload.Close() // ends the read
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Error("the body stays open")
	}
	if w.Code != 200 {
		t.Errorf("status %d", w.Code)
	}
}

// One request must not keep a processor busy for a second.
func TestManyForwardedNames(t *testing.T) {
	var head bytes.Buffer
	head.WriteString("GET / HTTP/1.1\r\nHost: h\r\nX_Forwarded_For: 1.1.1.1\r\nX-Test: 1\r\n")
	for i := 0; head.Len() < 256<<10; i++ {
		fmt.Fprintf(&head, "x-forwarded-%d:\r\n", i)
	}
	r, err := message.ParseRequest(head.String() + "\r\n")
	if err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse("http://server")
	started := time.Now()
	(&Reverse{Target: target}).direct(&Exchange{Request: r})
	if took := time.Since(started); took > 500*time.Millisecond {
		t.Errorf("took %v", took)
	}
	if got, _ := r.Header.AppendTo(nil); string(got) != "Host: server\r\nX-Test: 1\r\n" {
		t.Errorf("header %.100q", got)
	}
}

type panicListener struct{ net.Listener }

func (l panicListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	return panicConn{conn}, err
}

type panicConn struct{ net.Conn }

func (panicConn) Read([]byte) (int, error) { panic("bug") }

// A bug that one client can trigger must not stop the proxy for all others.
func TestPanicEndsOneClient(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	p := New(Config{Logger: slog.New(slog.NewTextHandler(&log, nil))})
	go p.Serve(panicListener{listener})
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("the client got %v", err)
	}
	p.Close()
	if !strings.Contains(log.String(), "bug") {
		t.Errorf("log %q", log.String())
	}
}

// A negative limit must mean none. It could also end everything at once, or fall
// back to the default.
func TestNoLimits(t *testing.T) {
	long := strings.Repeat("x", defaultMaxHead)
	for _, http2 := range []bool{false, true} {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Long", r.Header.Get("Long"))
			io.Copy(w, r.Body)
		}))
		server.EnableHTTP2 = http2
		server.StartTLS()
		defer server.Close()
		authority := newCA(t)
		p := New(Config{
			CA: authority, MaxHeadBytes: -1, HeadTimeout: -1, IdleTimeout: -1, StallTimeout: -1,
			Transport: &Transport{
				TLS: trusting(server).TLS, MaxHeadBytes: -1, DialTimeout: -1, IdleTimeout: -1, ResponseTimeout: -1, StallTimeout: -1,
			},
		})
		_, client := start(t, p)
		trust(client, authority.Certificate(), http2)
		for range 2 { // the second request finds idle connections
			req, _ := http.NewRequest("POST", server.URL, strings.NewReader("body"))
			req.Header.Set("Long", long)
			res, err := client.Do(req)
			if err != nil {
				t.Fatalf("http2 %v: %v", http2, err)
			}
			body, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil || string(body) != "body" || res.Header.Get("Long") != long {
				t.Errorf("http2 %v: status %d, body %q, %v", http2, res.StatusCode, body, err)
			}
		}
	}
}

// Without a limit for the head, the shorter one for idle clients must not cut
// off a request that is on its way.
func TestSlowHead(t *testing.T) {
	t.Parallel()
	for timeout, want := range map[time.Duration]bool{-1: true, 100 * time.Millisecond: false} {
		p := New(Config{IdleTimeout: 100 * time.Millisecond, HeadTimeout: timeout})
		p.OnRequest(func(ex *Exchange) error {
			ex.Response = message.NewResponse(200, "")
			return nil
		})
		address, _ := start(t, p)
		conn, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, "GET http://h/ HTTP/1.1\r\n")
		time.Sleep(300 * time.Millisecond)
		io.WriteString(conn, "Host: h\r\n\r\n")
		line, _ := bufio.NewReader(conn).ReadString('\n')
		if got := strings.Contains(line, " 200 "); got != want {
			t.Errorf("limit %v: got %q", timeout, line)
		}
	}
}
