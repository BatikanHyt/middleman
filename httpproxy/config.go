package httpproxy

import (
	"context"
	"crypto/tls"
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

	// AllowMalformed lets messages through that break the rules, for HTTP/1 byte
	// for byte. Message.Problems says what is wrong with them. By default, bad
	// requests get 400 and bad responses become 502.
	AllowMalformed bool

	// Reverse makes the proxy a reverse proxy. For HTTPS, give Serve a listener
	// from tls.NewListener; ca.Authority.GetCertificate can provide certificates.
	Reverse *Reverse

	// Authenticate checks the Proxy-Authorization header of every request to a
	// forward proxy, and returns the name of the user. After an error the client
	// gets 407 and no request hook runs. See BasicAuth.
	Authenticate func(*message.Request) (user string, err error)

	// Transport sends the requests. The default is a Transport that uses
	// UpstreamTLS and AllowMalformed. Another type of RoundTripper is only
	// contacted for requests, as with LazyConnect, and tunnels that are passed
	// through do not use it.
	Transport   RoundTripper
	UpstreamTLS *tls.Config

	MaxHeadBytes int           // limit for a request head; default 256 KB
	HeadTimeout  time.Duration // to receive a request head; default 30 s
	IdleTimeout  time.Duration // between requests of a client; default 90 s
	// StallTimeout is how long a client may take none of the data that is ready
	// for it, as when a download is paused, or send nothing in the middle of a
	// request body. The default is 5 minutes, and a negative value means no limit.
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
	// client are always removed, because clients can forge them.
	SetForwarded bool
}

func (c *Config) maxHead() int {
	if c.MaxHeadBytes > 0 {
		return c.MaxHeadBytes
	}
	return 256 << 10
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
