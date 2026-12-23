package middleman

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

const maxWebSocketMessage = 32 << 20

var errWebSocket = errors.New("middleman: malformed or too large WebSocket message")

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
		toServer = func() error { return pipeMessages(server, c.reader.Rest(), true, call) }
		toClient = func() error { return pipeMessages(c.stream, bufio.NewReader(server), false, call) }
	}
	return both(
		func() error { return c.proxy.catch(toServer) },
		func() error { return c.proxy.catch(toClient) },
		func() { server.Close(); c.link.Close() },
	)
}

const (
	opContinuation = 0
	opText         = 1
	opBinary       = 2
	opClose        = 8
)

// frame is one WebSocket frame, RFC 6455, 5.2.
type frame struct {
	final  bool
	opcode byte
	data   []byte
}

// pipeMessages copies messages from src to dst. Pings and other control frames
// pass at once, also between the frames of a message.
func pipeMessages(dst io.Writer, src *bufio.Reader, fromClient bool, call func(*WebSocketMessage)) error {
	var message *WebSocketMessage // that is still incomplete
	for {
		limit := maxWebSocketMessage
		if message != nil {
			limit -= len(message.Data)
		}
		f, err := readFrame(src, fromClient, limit)
		if err == io.EOF {
			return closeWrite(dst)
		}
		if err != nil {
			return err
		}
		switch {
		case f.opcode >= opClose:
			if err := writeFrame(dst, f, fromClient); err != nil {
				return err
			}
			continue
		case (f.opcode == opContinuation) != (message != nil) || f.opcode > opBinary:
			return errWebSocket
		case message == nil:
			message = &WebSocketMessage{FromClient: fromClient, Binary: f.opcode == opBinary, Data: f.data}
		default:
			message.Data = append(message.Data, f.data...)
		}
		if !f.final {
			continue
		}
		call(message)
		if !message.Drop {
			out := frame{final: true, opcode: opText, data: message.Data}
			if message.Binary {
				out.opcode = opBinary
			}
			if err := writeFrame(dst, out, fromClient); err != nil {
				return err
			}
		}
		message = nil
	}
}

// readFrame reads one frame. Only clients mask their frames, and they must.
func readFrame(r *bufio.Reader, masked bool, limit int) (frame, error) {
	first, err := r.ReadByte()
	if err != nil {
		return frame{}, err
	}
	second, err := r.ReadByte()
	if err != nil {
		return frame{}, noEOF(err)
	}
	f := frame{final: first&0x80 != 0, opcode: first & 0x0f}
	size := uint64(second & 0x7f)
	control := f.opcode >= opClose
	if first&0x70 != 0 || (second&0x80 != 0) != masked || control && (!f.final || size > 125) {
		return frame{}, errWebSocket
	}
	var buf [8]byte
	switch size {
	case 126:
		_, err = io.ReadFull(r, buf[:2])
		size = uint64(binary.BigEndian.Uint16(buf[:]))
	case 127:
		_, err = io.ReadFull(r, buf[:8])
		size = binary.BigEndian.Uint64(buf[:])
	}
	if err != nil {
		return frame{}, noEOF(err)
	}
	if !control && size > uint64(limit) {
		return frame{}, errWebSocket
	}
	var key [4]byte
	if masked {
		if _, err := io.ReadFull(r, key[:]); err != nil {
			return frame{}, noEOF(err)
		}
	}
	// ReadAll grows with what really arrives, not with what was announced.
	f.data, err = io.ReadAll(io.LimitReader(r, int64(size)))
	if err == nil && uint64(len(f.data)) < size {
		err = io.ErrUnexpectedEOF
	}
	if masked {
		mask(f.data, key)
	}
	return f, err
}

func writeFrame(w io.Writer, f frame, masked bool) error {
	first, maskBit := f.opcode, byte(0)
	if f.final {
		first |= 0x80
	}
	if masked {
		maskBit = 0x80
	}
	out := make([]byte, 0, len(f.data)+14)
	switch size := len(f.data); {
	case size <= 125:
		out = append(out, first, maskBit|byte(size))
	case size <= 0xffff:
		out = binary.BigEndian.AppendUint16(append(out, first, maskBit|126), uint16(size))
	default:
		out = binary.BigEndian.AppendUint64(append(out, first, maskBit|127), uint64(size))
	}
	if masked {
		var key [4]byte
		rand.Read(key[:])
		out = append(out, key[:]...)
		start := len(out)
		out = append(out, f.data...)
		mask(out[start:], key)
	} else {
		out = append(out, f.data...)
	}
	_, err := w.Write(out)
	return err
}

// mask hides or restores data. It is not encryption: the key is sent along.
func mask(data []byte, key [4]byte) {
	for i := range data {
		data[i] ^= key[i%4]
	}
}

func noEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}
