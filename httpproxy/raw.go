package httpproxy

import (
	"context"
	"io"
	"net"
	"net/url"

	"github.com/batikanhyt/middleman/http1"
	"github.com/batikanhyt/middleman/message"
)

// RawConn is a connection for bytes that need not be valid HTTP.
type RawConn struct {
	conn   net.Conn
	reader *http1.Reader
	stop   func() bool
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
	conn, err := t.dial(ctx, to, []string{"http/1.1"})
	if err != nil {
		return nil, err
	}
	c := &RawConn{
		conn:   conn.Conn,
		reader: http1.NewReader(conn, http1.Options{AllowProblems: message.AllProblems()}),
		stop:   context.AfterFunc(ctx, func() { conn.Close() }),
	}
	if _, err := c.Write(data); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// ReadResponse reads the next response, however malformed it is. It needs the
// method of the request to know whether a body follows. Read that body to its end
// before the next response.
func (c *RawConn) ReadResponse(requestMethod string) (*message.Response, error) {
	return c.reader.ReadResponse(requestMethod)
}

// Rest returns the bytes that follow what ReadResponse has read, for answers that
// are not HTTP.
func (c *RawConn) Rest() io.Reader { return c.reader.Rest() }

// Write sends more bytes.
func (c *RawConn) Write(p []byte) (int, error) { return c.conn.Write(p) }

// Close closes the connection.
func (c *RawConn) Close() error {
	c.stop()
	return c.conn.Close()
}
