package httpproxy

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"time"

	"github.com/batikanhyt/middleman/ca"
	"github.com/batikanhyt/middleman/message"
)

// Config configures a Proxy. The zero value is a forward proxy without
// authentication.
type Config struct {
	// CA signs the certificates for intercepted HTTPS. Clients must trust it.
	// Without it, HTTPS is passed through unseen.
	CA *ca.Authority

	// LazyConnect connects to an HTTPS server only when there is a request to
	// send, so that hooks can answer without the server ever being contacted. By
	// default the server is asked first which protocol it speaks. With
	// LazyConnect, clients that can use HTTP/1.1 get HTTP/1.1.
	LazyConnect bool

	// AllowProblems lets messages with these problems through, for HTTP/1 byte
	// for byte, and lists what is wrong in Message.Problems. Connections that
	// carried one are not used again, except HTTP/2 ones of clients, where the end
	// of a request is never in doubt. With any other problem, a request gets 400
	// and a response becomes 502. That includes length headers that a hook made
	// wrong. For security testing, use message.AllProblems. A Transport of your own
	// has its own setting, which decides about responses.
	AllowProblems []message.Problem

	// Reverse makes the proxy a reverse proxy. For HTTPS, give Serve a listener
	// from tls.NewListener; ca.Authority.GetCertificate can provide certificates.
	Reverse *Reverse

	// Authenticate checks the Proxy-Authorization header of every request to a
	// forward proxy, and returns the name of the user. After an error the client
	// gets 407 and no request hook runs. See BasicAuth.
	Authenticate func(*message.Request) (user string, err error)

	// Transport opens all connections to servers and sends the requests. Set it to
	// change the TLS settings or limits for servers, or which addresses can be
	// reached. The default is a Transport with the AllowProblems above.
	Transport *Transport

	// RoundTripper sends the requests instead of Transport, if it is set. It can
	// answer from a cache, or wrap a Transport. Servers are then only contacted
	// for requests, as with LazyConnect. Tunnels that are passed through still use
	// Transport, so set both to control all connections.
	RoundTripper RoundTripper

	// The limits below protect the proxy from clients that send too much or
	// hold connections open. Zero means the default, and a negative value means
	// no limit.

	MaxHeadBytes        int // of a request head; default 256 KB
	MaxWebSocketMessage int // in bytes, with an OnWebSocketMessage hook; default 32 MB

	// HeadTimeout is how long a client may take to send a request head, and for
	// a TLS handshake. When HTTPS is intercepted, that includes connecting to
	// the server. The default is 30 seconds.
	HeadTimeout time.Duration
	IdleTimeout time.Duration // between requests of a client; default 90 s
	// StallTimeout is how long a client may take none of the data that is ready
	// for it, as when a download is paused, or send nothing in the middle of a
	// request body. The default is 5 minutes.
	StallTimeout time.Duration

	// Logger gets failures, but never headers or bodies. The default is silent.
	Logger *slog.Logger
}

// Reverse configures a reverse proxy.
type Reverse struct {
	// Target is the server, such as http://localhost:3000. If it has a path,
	// that is put before the path of each request.
	Target *url.URL
	// KeepHost sends the Host header of the client instead of the target's.
	KeepHost bool
	// SetForwarded adds X-Forwarded-For, -Host and -Proto. Such headers from the
	// client are always removed, because clients can forge them, and so are their
	// names in the Connection header, which would make the next proxy drop them.
	SetForwarded bool
}

func (c *Config) check() error {
	if c.Reverse == nil {
		return nil
	}
	if _, err := routeTo(context.Background(), c.Reverse.Target); err != nil {
		return errors.New("httpproxy: Reverse.Target must be an http or https URL with a host")
	}
	if c.Authenticate != nil {
		return errors.New("httpproxy: Authenticate only works with a forward proxy")
	}
	return nil
}
