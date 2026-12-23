package httpproxy

import (
	"bufio"
	"io"
	"math"
	"sync"

	"github.com/batikanhyt/middleman/internal/websocket"
)

const defaultMaxMessage = 32 << 20

// WebSocketMessage is a whole message, also if it was sent in several frames.
type WebSocketMessage struct {
	FromClient bool
	Binary     bool   // otherwise Data is text
	Data       []byte // can be changed
	Drop       bool   // set it to keep the message from being sent
}

// relayWebSocket connects the client to the server until both sides are done.
func (c *client) relayWebSocket(ex *Exchange, server io.ReadWriteCloser) error {
	defer server.Close()
	if !c.proxy.setIdle(c.Conn, true) { // a shutdown does not wait for WebSockets
		return ErrClosed
	}
	toServer := func() error { return pipe(server, c.reader.Rest(), nil) }
	toClient := func() error { return pipe(c.stream, server, nil) }
	if hooks := c.proxy.onWebSocketMessage; len(hooks) > 0 {
		var mu sync.Mutex // an exchange is used by one goroutine at a time
		call := func(m *WebSocketMessage) {
			mu.Lock()
			defer mu.Unlock()
			for _, hook := range hooks {
				hook(ex, m)
			}
		}
		maxSize := limit(c.proxy.config.MaxWebSocketMessage, defaultMaxMessage)
		if maxSize == 0 {
			maxSize = math.MaxInt
		}
		toServer = func() error { return pipeMessages(server, c.reader.Rest(), true, maxSize, call) }
		toClient = func() error { return pipeMessages(c.stream, bufio.NewReader(server), false, maxSize, call) }
	}
	return both(
		func() error { return c.proxy.catch(toServer) },
		func() error { return c.proxy.catch(toClient) },
		func() { server.Close(); c.link.Close() },
	)
}

// pipeMessages copies messages from src to dst. Pings and other control frames
// pass at once, also between the frames of a message.
func pipeMessages(dst io.Writer, src *bufio.Reader, fromClient bool, maxSize int, call func(*WebSocketMessage)) error {
	var message *WebSocketMessage // that is still incomplete
	for {
		left := maxSize
		if message != nil {
			left -= len(message.Data)
		}
		f, err := websocket.ReadFrame(src, fromClient, left)
		if err == io.EOF {
			return closeWrite(dst)
		}
		if err != nil {
			return err
		}
		switch {
		case f.Opcode >= websocket.OpClose:
			if err := websocket.WriteFrame(dst, f, fromClient); err != nil {
				return err
			}
			continue
		case (f.Opcode == websocket.OpContinuation) != (message != nil) || f.Opcode > websocket.OpBinary:
			return websocket.ErrMalformed
		case message == nil:
			message = &WebSocketMessage{FromClient: fromClient, Binary: f.Opcode == websocket.OpBinary, Data: f.Data}
		default:
			message.Data = append(message.Data, f.Data...)
		}
		if !f.Final {
			continue
		}
		call(message)
		if !message.Drop {
			out := websocket.Frame{Final: true, Opcode: websocket.OpText, Data: message.Data}
			if message.Binary {
				out.Opcode = websocket.OpBinary
			}
			if err := websocket.WriteFrame(dst, out, fromClient); err != nil {
				return err
			}
		}
		message = nil
	}
}
