package middleman

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/batikanhyt/middleman/message"
)

// Exchange is one request and its response. All hooks for the request get the
// same Exchange. It is used by one goroutine at a time, and a hook must not
// keep it after OnComplete.
type Exchange struct {
	ID      uint64 // unique within one Proxy
	Conn    *Conn  // the client connection that the request arrived on
	Request *message.Request
	// Response is nil until it arrives. A request hook can set it to answer the
	// client without contacting the server.
	Response *message.Response
	Started  time.Time // when the request head had been read
	User     string    // from proxy authentication, or empty
	Err      error     // why the exchange failed, or nil

	ctx  context.Context
	data map[any]any
}

// Context is cancelled when the client disconnects, the exchange ends or the
// proxy closes. A hook that waits for something should also wait for this.
func (ex *Exchange) Context() context.Context { return ex.ctx }

// Set stores a value for later hooks of this exchange.
func (ex *Exchange) Set(key, value any) {
	if ex.data == nil {
		ex.data = make(map[any]any)
	}
	ex.data[key] = value
}

// Get returns the value that Set stored, or nil.
func (ex *Exchange) Get(key any) any { return ex.data[key] }

// Conn is one client connection. It can carry many exchanges, and with HTTP/2
// several at the same time.
type Conn struct {
	ID         uint64 // unique within one Proxy
	RemoteAddr net.Addr
	Started    time.Time

	link *link // below any TLS
	data sync.Map

	// Guarded by Proxy.mu.
	idle  bool
	http2 *http.Server // if the client uses HTTP/2
}

// BytesRead returns how many bytes the client has sent so far, including TLS.
func (c *Conn) BytesRead() int64 { return c.link.read.Load() }

// BytesWritten returns how many bytes were sent to the client so far, including
// TLS.
func (c *Conn) BytesWritten() int64 { return c.link.written.Load() }

// Set stores a value for the whole connection.
func (c *Conn) Set(key, value any) { c.data.Store(key, value) }

// Get returns the value that Set stored, or nil.
func (c *Conn) Get(key any) any {
	value, _ := c.data.Load(key)
	return value
}

// exchange is an Exchange with what only the proxy needs to know.
type exchange struct {
	*Exchange
	proxy     *Proxy
	method    string // as the client sent it; hooks may change Request.Method
	forwarded bool   // the request, with its body, was given to the transport
}

// answer sends the response of an exchange to the client.
type answer interface {
	send() error
	started() bool // whether the client may have received a part
}

func (c *client) newExchange(req *message.Request) *exchange {
	return &exchange{
		Exchange: &Exchange{
			ID:      c.proxy.exchangeIDs.Add(1),
			Conn:    c.Conn,
			Request: req,
			Started: time.Now(),
		},
		proxy:  c.proxy,
		method: req.Method,
	}
}

// run takes the exchange from the request hooks to the sent response. It reports
// whether the client got a whole response, which may be an error response.
func (x *exchange) run(out answer) (sent bool) {
	p := x.proxy
	err := p.catch(x.requestHooks)
	if err == nil && x.Response == nil {
		err = p.catch(x.roundTrip)
	}
	if err == nil {
		err = p.catch(x.responseHooks)
	}
	if err != nil {
		x.fail(err)
	}
	err = p.catch(out.send)
	if err != nil && !out.started() {
		x.fail(err) // a hook made a response that cannot be sent
		err = p.catch(out.send)
	}
	if x.Err == nil {
		x.Err = err
	}
	return err == nil
}

func (x *exchange) requestHooks() error {
	for _, hook := range x.proxy.onRequest {
		if err := hook(x.Exchange); err != nil || x.Response != nil {
			return err
		}
	}
	return nil
}

func (x *exchange) roundTrip() (err error) {
	x.forwarded = true
	x.Response, err = x.proxy.transport.RoundTrip(x.ctx, x.Request)
	return err
}

func (x *exchange) responseHooks() error {
	for _, hook := range x.proxy.onResponse {
		if err := hook(x.Exchange); err != nil {
			return err
		}
	}
	return nil
}

func (x *exchange) complete() {
	for _, hook := range x.proxy.onComplete {
		x.proxy.catch(func() error { hook(x.Exchange); return nil })
	}
}

// fail replaces the response with an error response.
func (x *exchange) fail(err error) {
	x.Err = err
	// A response from the server ends with the context. Closing its body here
	// could wait for a slow server.
	if x.Response != nil && x.Response.Proto == "" && x.Response.Body != nil {
		x.Response.Body.Close()
	}
	x.Response = nil
	if x.ctx.Err() == nil { // otherwise the client has left, and nothing failed
		x.proxy.log.Warn("exchange failed", "id", x.ID, "err", err)
		for _, hook := range x.proxy.onError {
			x.proxy.catch(func() error { hook(x.Exchange, err); return nil })
		}
	}
	if x.Response == nil {
		x.Response = message.NewResponse(502, "The proxy got no usable response from the server.\n")
	}
}
