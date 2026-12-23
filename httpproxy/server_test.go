package httpproxy

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/batikanhyt/middleman/message"
)

// slow makes connecting and the TLS handshake take long enough to measure on
// every system.
func slow(transport *Transport) *Transport {
	transport.Dial = func(ctx context.Context, address string) (net.Conn, error) {
		time.Sleep(50 * time.Millisecond)
		return new(net.Dialer).DialContext(ctx, "tcp", address)
	}
	if transport.TLS != nil {
		transport.TLS.VerifyConnection = func(tls.ConnectionState) error {
			time.Sleep(50 * time.Millisecond)
			return nil
		}
	}
	return transport
}

// A log of the traffic must not name the wrong server or certificate, or count
// the time to connect for a request that did not wait for it.
func TestServerOfExchange(t *testing.T) {
	t.Parallel()
	plain, _, _ := echo(t)
	h1, h2 := secure(t, false), secure(t, true)
	for name, tt := range map[string]struct {
		target, address string
		config          Config
		protocol        string // of TLS
		reused          [2]bool
	}{
		"http": {
			target: plain.URL, address: plain.Listener.Addr().String(),
			config: Config{Transport: slow(&Transport{})},
			reused: [2]bool{false, true},
		},
		"https, connected before the request": {
			target: h1.URL, address: h1.Listener.Addr().String(), protocol: "http/1.1",
			config: Config{CA: newCA(t), Transport: slow(trusting(h1))},
			reused: [2]bool{true, true},
		},
		"https, connected for the request": {
			target: h1.URL, address: h1.Listener.Addr().String(), protocol: "http/1.1",
			config: Config{CA: newCA(t), Transport: slow(trusting(h1)), LazyConnect: true},
			reused: [2]bool{false, true},
		},
		"http2": {
			target: h2.URL, address: h2.Listener.Addr().String(), protocol: "h2",
			config: Config{CA: newCA(t), Transport: slow(trusting(h2))},
			reused: [2]bool{true, true},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := New(tt.config)
			p.OnRequest(func(*Exchange) error { time.Sleep(50 * time.Millisecond); return nil })
			done := make(chan Exchange, 2)
			p.OnComplete(func(ex *Exchange) { done <- *ex })
			_, client := start(t, p)
			if tt.config.CA != nil {
				trust(client, tt.config.CA.Certificate(), tt.protocol == "h2")
			}
			for _, reused := range tt.reused {
				do(t, client, "GET", tt.target, "")
				ex := <-done
				s := ex.Server
				if s == nil {
					t.Fatal("no server")
				}
				if s.Addr.String() != tt.address || s.Reused != reused || s.ConnectTime < 25*time.Millisecond {
					t.Errorf("got %+v, want %s, reused %v", s, tt.address, reused)
				}
				if (s.TLS != nil) != (tt.protocol != "") || (s.TLSTime > 25*time.Millisecond) != (s.TLS != nil) {
					t.Errorf("TLS %v, time %v", s.TLS, s.TLSTime)
				}
				if s.TLS != nil && (s.TLS.Version != tls.VersionTLS13 || s.TLS.NegotiatedProtocol != tt.protocol || len(s.TLS.PeerCertificates) == 0) {
					t.Errorf("got %+v", s.TLS)
				}
				if ex.Sent.Sub(ex.Started) < 25*time.Millisecond || ex.Answered.Before(ex.Sent) {
					t.Errorf("started %v, sent %v, answered %v", ex.Started, ex.Sent, ex.Answered)
				}
			}
		})
	}
}

func TestServerWithoutAnswer(t *testing.T) {
	t.Parallel()
	server := secure(t, false)
	p := New(quiet()) // does not trust the certificate of server
	p.OnRequest(func(ex *Exchange) error {
		if ex.Request.Header.Has("Block") {
			ex.Response = message.NewResponse(403, "")
		}
		return nil
	})
	done := make(chan Exchange, 1)
	p.OnComplete(func(ex *Exchange) { done <- *ex })
	address, _ := start(t, p)

	target := server.Listener.Addr().String()
	head := "GET https://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\nConnection: close\r\n"
	exchangeRaw(t, address, head+"\r\n")
	if ex := <-done; ex.Err == nil || ex.Server == nil || ex.Server.Addr.String() != target || ex.Server.TLS != nil || !ex.Answered.IsZero() {
		t.Errorf("refused certificate: error %v, server %+v, answered %v", ex.Err, ex.Server, ex.Answered)
	}
	exchangeRaw(t, address, head+"Block: yes\r\n\r\n")
	if ex := <-done; ex.Response.StatusCode != http.StatusForbidden || ex.Server != nil || !ex.Sent.IsZero() {
		t.Errorf("answered by a hook: server %+v, sent %v", ex.Server, ex.Sent)
	}
}
