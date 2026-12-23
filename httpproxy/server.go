package httpproxy

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"time"
)

// Server describes the connection to a server that an exchange has used.
type Server struct {
	// Addr is the address that was connected to. With a Transport.Dial of your
	// own, it can be the one of another proxy.
	Addr net.Addr
	// TLS has the version, the certificates of the server and more. It is nil
	// without TLS, and if the handshake failed. If that was because of the
	// certificate, Exchange.Err has it in a *tls.CertificateVerificationError.
	// Exchanges on the same connection share TLS, so it must not be changed.
	TLS *tls.ConnectionState

	ConnectTime time.Duration // for TCP, with looking up the name
	TLSTime     time.Duration // for the TLS handshake after that
	// Reused means that the connection was open already, from an earlier request
	// or from opening the tunnel. This exchange did not wait for the times above.
	Reused bool
}

// serverKey is the context key for the *atomic.Pointer[Server] in which a
// Transport notes the connection that it uses.
type serverKey struct{}

// noteServer tells the exchange of ctx, if any, which connection it uses.
func noteServer(ctx context.Context, s *Server) {
	if note, _ := ctx.Value(serverKey{}).(*atomic.Pointer[Server]); note != nil {
		note.Store(s)
	}
}

// noteReused is noteServer for a connection that was open already.
func noteReused(ctx context.Context, s Server) {
	s.Reused = true
	noteServer(ctx, &s)
}
