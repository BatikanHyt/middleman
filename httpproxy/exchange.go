package httpproxy

import (
	"context"
	"io"
	"sync/atomic"
	"time"

	"github.com/batikanhyt/middleman/http1"
	"github.com/batikanhyt/middleman/message"
)

// Exchange is one request and its response. All hooks for the request get the
// same Exchange. It is used by one goroutine at a time, and a hook must not
// keep it after OnComplete.
type Exchange struct {
	ID   uint64 // unique within one Proxy
	Conn *Conn  // the client connection that the request arrived on
	// Request is what the client asked for. After the request hooks, a copy is sent
	// to the server, so later changes have no effect. The server may answer before
	// the client has sent the whole request: the Trailer is complete in OnComplete.
	Request *message.Request
	// Response is nil until it arrives. A request hook can set it to answer the
	// client without contacting the server.
	Response *message.Response
	// Server is the connection to the server. It is nil in request hooks, and if
	// none was reached or needed.
	Server *Server
	User   string // from proxy authentication, or empty
	Err    error  // why the exchange failed, or nil

	Started  time.Time // when the request head had been read
	Sent     time.Time // when the request hooks were done, or zero if one has answered
	Answered time.Time // when the head of the server's response had arrived, or zero

	ctx  context.Context
	data map[any]any
}

// Context is cancelled when the client disconnects, the exchange ends or the
// proxy closes. A hook that waits for something should also wait for this. When
// an HTTP/1 client disconnects, that is only noticed once its request body was
// read. In OnComplete it is a new one, which is still usable after the client has
// left.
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

// exchange is an Exchange with what only the proxy needs to know.
type exchange struct {
	*Exchange
	proxy     *Proxy
	method    string // as the client sent it; hooks may change Request.Method
	forwarded bool   // the request, with its body, was given to the transport

	receivedBody io.ReadCloser         // of the request, or nil
	bodyRead     chan struct{}         // closed when that was fully read
	trailerTo    func(*message.Header) // changes where its trailer goes; nil without a body
	sent         *message.Request      // the copy that the transport got, until noteBody
}

// noteBody tells the hooks what the end of the request body has shown. The
// transport may still be reading that in another goroutine, which must not
// change the request itself.
func (x *exchange) noteBody() {
	if http1.HasBadChunk(x.receivedBody) {
		x.Request.AddProblem(message.BadChunk)
	}
	if x.sent != nil && isClosed(x.bodyRead) {
		x.Request.Trailer = x.sent.Trailer.Clone()
		x.sent = nil
	}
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
		proxy:        c.proxy,
		method:       req.Method,
		receivedBody: req.Body,
		bodyRead:     make(chan struct{}),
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
	if err != nil || x.upgraded() == nil {
		x.close(x.Response.Body)
	}
	if !x.forwarded {
		x.close(x.Request.Body)
	}
	return err == nil
}

// upgraded returns the connection to the server if the response has switched to
// another protocol, and otherwise nil.
func (x *exchange) upgraded() io.ReadWriteCloser {
	if x.Response.StatusCode != 101 {
		return nil
	}
	server, _ := x.Response.Body.(io.ReadWriteCloser)
	return server
}

// close closes a body, which may come from a hook.
func (x *exchange) close(body io.Closer) {
	if body != nil {
		x.proxy.catch(body.Close)
	}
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
	req := x.Request
	if req.Body != nil {
		sent := *req
		sent.Trailer = req.Trailer.Clone()
		if x.trailerTo != nil {
			x.trailerTo(&sent.Trailer)
		}
		req, x.sent = &sent, &sent
	}
	server := new(atomic.Pointer[Server])
	x.Sent = time.Now()
	x.Response, err = x.proxy.roundTripper.RoundTrip(context.WithValue(x.ctx, serverKey{}, server), req)
	if err == nil {
		x.Answered = time.Now()
	}
	x.Server = server.Load()
	x.Request.Problems = req.Problems
	x.noteBody()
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
	if len(x.proxy.onComplete) == 0 {
		return
	}
	var cancel context.CancelFunc
	x.ctx, cancel = context.WithCancel(x.proxy.ctx)
	defer cancel()
	for _, hook := range x.proxy.onComplete {
		x.proxy.catch(func() error { hook(x.Exchange); return nil })
	}
}

// fail replaces the response with an error response.
func (x *exchange) fail(err error) {
	x.Err = err
	if x.Response != nil {
		x.close(x.Response.Body)
		x.Response = nil
	}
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
