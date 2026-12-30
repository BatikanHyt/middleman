package httpproxy

import (
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
)

// hooks has the functions of each kind in the order they were added.
type hooks struct {
	onConnect          []func(*Conn) error
	onDisconnect       []func(*Conn)
	onTunnel           []func(*Tunnel) Action
	onTunnelData       []func(*Tunnel, *Chunk)
	onTunnelErr        []func(*Tunnel, error)
	onRequest          []func(*Exchange) error
	onResponse         []func(*Exchange) error
	onError            []func(*Exchange, error)
	onComplete         []func(*Exchange)
	onWebSocketMessage []func(*Exchange, *WebSocketMessage)
}

// OnClientConnect adds a hook for new client connections. An error closes the
// connection.
func (p *Proxy) OnClientConnect(hook func(*Conn) error) { p.onConnect = append(p.onConnect, hook) }

// OnClientDisconnect adds a hook that runs once for every client connection
// when it ends, also if OnClientConnect refused it.
func (p *Proxy) OnClientDisconnect(hook func(*Conn)) { p.onDisconnect = append(p.onDisconnect, hook) }

// OnRequest adds a hook that can change a request before it is sent. If it sets
// Exchange.Response, the client gets that response, the request is not sent and
// later request hooks are skipped. After an error the request is not sent
// either, and OnError hooks run.
func (p *Proxy) OnRequest(hook func(*Exchange) error) { p.onRequest = append(p.onRequest, hook) }

// OnResponse adds a hook that can change a response. It runs when the head has
// arrived, while the body is still streaming. Responses set by a request hook
// come here too.
func (p *Proxy) OnResponse(hook func(*Exchange) error) { p.onResponse = append(p.onResponse, hook) }

// OnError adds a hook that runs when the server failed or another hook returned
// an error. The client gets status 502 unless the hook sets Exchange.Response.
func (p *Proxy) OnError(hook func(*Exchange, error)) { p.onError = append(p.onError, hook) }

// OnComplete adds a hook that runs once at the end of every exchange, after the
// response body was sent, failed or was abandoned. Keep it short: an HTTP/1
// client cannot send its next request before it returns, and an HTTP/2 client
// does not see the end of the response.
func (p *Proxy) OnComplete(hook func(*Exchange)) { p.onComplete = append(p.onComplete, hook) }

// OnTunnel adds a hook that decides what happens to a tunnel, which clients open
// for HTTPS and other protocols. The first answer other than Default counts.
func (p *Proxy) OnTunnel(hook func(*Tunnel) Action) { p.onTunnel = append(p.onTunnel, hook) }

// OnTunnelData adds a hook that sees and can change the bytes of tunnels that
// are passed through. It may run for both directions at the same time. A tunnel
// has no limit for its size, or for how long it stays silent.
func (p *Proxy) OnTunnelData(hook func(*Tunnel, *Chunk)) {
	p.onTunnelData = append(p.onTunnelData, hook)
}

// OnTunnelError adds a hook that runs when a tunnel cannot be used: the server is
// unreachable, or the client ended the TLS handshake. Clients do that if they
// do not trust the CA. Such hosts can get PassThrough the next time, but then any
// client can cause that. The hook also runs when InterceptOrReject closed a tunnel.
// It does not run for spare connections that a browser drops before it got an answer.
func (p *Proxy) OnTunnelError(hook func(*Tunnel, error)) {
	p.onTunnelErr = append(p.onTunnelErr, hook)
}

// OnWebSocketMessage adds a hook that can change or drop WebSocket messages. The
// Exchange is the one that opened the WebSocket. OnComplete runs when the
// WebSocket closes. A message over Config.MaxWebSocketMessage ends the
// connection. How long a WebSocket stays silent has no limit.
func (p *Proxy) OnWebSocketMessage(hook func(*Exchange, *WebSocketMessage)) {
	p.onWebSocketMessage = append(p.onWebSocketMessage, hook)
}

type panicError struct {
	value any
	stack []byte
}

func (e *panicError) Error() string { return fmt.Sprintf("httpproxy: panic: %v", e.value) }

// catch runs code of the user. A panic becomes an error, so that a bug in a hook
// fails one exchange and not the whole program.
func catch(f func() error) (err error) {
	defer func() {
		value := recover()
		if late, ok := value.(*lateError); ok {
			err = late
		} else if value != nil {
			err = &panicError{value, debug.Stack()}
		}
	}()
	return f()
}

// catch also logs a panic, and a plugin that was too slow.
func (p *Proxy) catch(f func() error) error {
	err := catch(f)
	if caught, ok := errors.AsType[*panicError](err); ok {
		p.errorLog().Error("httpproxy: panic", "value", caught.value, "stack", string(caught.stack))
	} else if late, ok := errors.AsType[*lateError](err); ok {
		p.errorLog().Error("httpproxy: plugin too slow", "plugin", late.plugin, "timeout", late.timeout)
	}
	return err
}

// errorLog is for bugs in hooks. Without a Config.Logger it is the default one,
// because nobody would find the bug otherwise.
func (p *Proxy) errorLog() *slog.Logger {
	if p.config.Logger == nil {
		return slog.Default()
	}
	return p.config.Logger
}
