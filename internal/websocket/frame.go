// Package websocket reads and writes WebSocket frames (RFC 6455).
package websocket

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
)

// ErrMalformed means that a frame breaks the rules or is larger than allowed.
var ErrMalformed = errors.New("websocket: malformed or too large message")

// Opcodes. Everything from OpClose on is a control frame.
const (
	OpContinuation = 0
	OpText         = 1
	OpBinary       = 2
	OpClose        = 8
)

// Frame is one WebSocket frame, RFC 6455, 5.2.
type Frame struct {
	Final  bool
	Opcode byte
	Data   []byte
}

// ReadFrame reads one frame. Only clients mask their frames, and they must.
func ReadFrame(r *bufio.Reader, masked bool, limit int) (Frame, error) {
	first, err := r.ReadByte()
	if err != nil {
		return Frame{}, err
	}
	second, err := r.ReadByte()
	if err != nil {
		return Frame{}, noEOF(err)
	}
	f := Frame{Final: first&0x80 != 0, Opcode: first & 0x0f}
	size := uint64(second & 0x7f)
	control := f.Opcode >= OpClose
	if first&0x70 != 0 || (second&0x80 != 0) != masked || control && (!f.Final || size > 125) {
		return Frame{}, ErrMalformed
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
		return Frame{}, noEOF(err)
	}
	if !control && size > uint64(limit) {
		return Frame{}, ErrMalformed
	}
	var key [4]byte
	if masked {
		if _, err := io.ReadFull(r, key[:]); err != nil {
			return Frame{}, noEOF(err)
		}
	}
	// ReadAll grows with what really arrives, not with what was announced.
	f.Data, err = io.ReadAll(io.LimitReader(r, int64(size)))
	if err == nil && uint64(len(f.Data)) < size {
		err = io.ErrUnexpectedEOF
	}
	if masked {
		mask(f.Data, key)
	}
	return f, err
}

// WriteFrame sends f. The data of masked frames is copied, not changed.
func WriteFrame(w io.Writer, f Frame, masked bool) error {
	first, maskBit := f.Opcode, byte(0)
	if f.Final {
		first |= 0x80
	}
	if masked {
		maskBit = 0x80
	}
	out := make([]byte, 0, len(f.Data)+14)
	switch size := len(f.Data); {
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
		out = append(out, f.Data...)
		mask(out[start:], key)
	} else {
		out = append(out, f.Data...)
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
