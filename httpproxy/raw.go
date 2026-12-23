package httpproxy

import (
	"context"
	"net/url"

	"github.com/batikanhyt/middleman/http1"
	"github.com/batikanhyt/middleman/message"
)

// RawConn is a connection for bytes that need not be valid HTTP. Its Reader
// accepts malformed responses.
type RawConn struct {
	*http1.Reader
	conn *link
	stop func() bool
}

// SendRaw opens a new connection to target, sends exactly data and returns the
// connection, so that the caller can read any number of responses. Only the
// scheme and host of target are used. No hooks run. The caller must close the
// connection. Cancelling ctx closes it too.
func (t *Transport) SendRaw(ctx context.Context, target *url.URL, data []byte) (*RawConn, error) {
	to, err := routeTo(ctx, target)
	if err != nil {
		return nil, err
	}
	conn, _, err := t.dial(ctx, to, []string{"http/1.1"})
	if err != nil {
		return nil, err
	}
	l := &link{Conn: conn}
	c := &RawConn{
		Reader: http1.NewReader(l, http1.Options{AllowProblems: message.AllProblems()}),
		conn:   l,
		stop:   context.AfterFunc(ctx, func() { l.Close() }),
	}
	if _, err := l.Write(data); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// Write sends more bytes.
func (c *RawConn) Write(p []byte) (int, error) { return c.conn.Write(p) }

// Close closes the connection.
func (c *RawConn) Close() error {
	c.stop()
	return c.conn.Close()
}
