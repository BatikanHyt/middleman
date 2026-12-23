package http1

import (
	"errors"
	"io"
	"strconv"

	"github.com/batikanhyt/middleman/message"
)

// ErrBodyLength means that a body does not have the length its header says.
// The connection cannot be used any more.
var ErrBodyLength = errors.New("http1: body does not match its headers")

// WriteRequest writes a request. With originForm, a target like
// http://host/path is sent as /path. It does not close r.Body.
//
// A body that came from a Reader and was not touched keeps its exact bytes.
// If the head is not valid, nothing is written. That includes problems with the
// length of the body that are not in r.Problems, see Check.
func WriteRequest(w io.Writer, r *message.Request, originForm bool) error {
	head, err := r.AppendHead(headBuffer(&r.Message), originForm)
	if err != nil {
		return err
	}
	f, length, problems := requestFraming(&r.Message)
	if err := check(&r.Message, problems, r.Problems); err != nil {
		return err
	}
	return write(w, head, &r.Message, f, length)
}

// WriteResponse writes the response to a request with the given method. It does
// not close r.Body. Without Content-Length and chunks, the body ends when the
// caller closes the connection.
//
// A body that came from a Reader and was not touched keeps its exact bytes.
// If the head is not valid, nothing is written. That includes problems with the
// length of the body that are not in r.Problems, see Check.
func WriteResponse(w io.Writer, r *message.Response, requestMethod string) error {
	head, err := r.AppendHead(headBuffer(&r.Message))
	if err != nil {
		return err
	}
	f, length, problems := responseFraming(r, requestMethod)
	if err := check(&r.Message, problems, r.Problems); err != nil {
		return err
	}
	if neverHasBody(r.StatusCode, requestMethod) {
		_, err := w.Write(head)
		return err
	}
	return write(w, head, &r.Message, f, length)
}

func headBuffer(m *message.Message) []byte { return make([]byte, 0, len(m.Raw())+512) }

func write(w io.Writer, head []byte, m *message.Message, f framing, length int64) error {
	// Without a body in the header, sending the head would complete the message.
	if f == noBody {
		if err := expectEnd(m.Body); err != nil {
			return err
		}
	} else if f == fixedLength && m.Body == nil {
		return ErrBodyLength
	}
	// The original bytes only fit if no hook changed the length headers.
	if b, ok := m.Body.(*body); ok && f != noBody && !b.wasRead && b.framing == f && b.length == length {
		return b.relay(w, head)
	}
	if _, err := w.Write(head); err != nil || f == noBody {
		return err
	}
	switch f {
	case chunked:
		return writeChunks(w, m)
	case fixedLength:
		return writeFixed(w, m.Body, length)
	default:
		return writeAll(w, m.Body)
	}
}

// writeChunks sends each piece as one chunk, then the trailer.
func writeChunks(w io.Writer, m *message.Message) error {
	const (
		before = 6 // room for the size of a piece, "7ff8\r\n"
		after  = 2 // room for "\r\n"
	)
	if m.Body != nil {
		buf := copyBuffers.Get().(*[copySize]byte)
		defer copyBuffers.Put(buf)
		content := buf[before : copySize-after]
		for {
			n, err := m.Body.Read(content)
			if n > 0 {
				var digits [before]byte
				size := append(strconv.AppendInt(digits[:0], int64(n), 16), "\r\n"...)
				start := before - copy(buf[before-len(size):], size)
				copy(buf[before+n:], "\r\n")
				if _, err := w.Write(buf[start : before+n+after]); err != nil {
					return err
				}
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
		}
	}
	end, err := m.Trailer.AppendTo([]byte("0\r\n"))
	if err != nil {
		return err
	}
	_, err = w.Write(append(end, "\r\n"...))
	return err
}

// writeFixed sends exactly length bytes. The last ones wait until body has ended
// without an error, because the message is complete with them.
func writeFixed(w io.Writer, body io.Reader, length int64) error {
	buf := copyBuffers.Get().(*[copySize]byte)
	defer copyBuffers.Put(buf)
	for length > 0 {
		n, err := body.Read(buf[:min(copySize, length)])
		length -= int64(n)
		if length == 0 && err == nil {
			err = expectEnd(body)
		} else if length > 0 && err == io.EOF {
			err = ErrBodyLength
		}
		if err == io.EOF {
			err = nil
		}
		if n > 0 && (length > 0 || err == nil) {
			if _, err := w.Write(buf[:n]); err != nil {
				return err
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func writeAll(w io.Writer, body io.Reader) error {
	if body == nil {
		return nil
	}
	buf := copyBuffers.Get().(*[copySize]byte)
	defer copyBuffers.Put(buf)
	for {
		n, err := body.Read(buf[:])
		if n > 0 {
			if _, err := w.Write(buf[:n]); err != nil {
				return err
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// expectEnd returns an error if body goes on or fails.
func expectEnd(body io.Reader) error {
	if body == nil {
		return nil
	}
	var b [1]byte
	switch _, err := io.ReadFull(body, b[:]); err {
	case nil:
		return ErrBodyLength
	case io.EOF:
		return nil
	default:
		return err
	}
}
