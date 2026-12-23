package message

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

// ErrBodyTooLarge means that a body is larger than the given limit.
var ErrBodyTooLarge = errors.New("message: body exceeds limit")

// ErrUnknownEncoding means that DecodedBody does not support the
// Content-Encoding of the message.
var ErrUnknownEncoding = errors.New("message: unknown content encoding")

// ReadBody reads the whole body into memory and keeps it available: Body
// starts again from the same bytes. The caller must not modify the result.
//
// If the body is larger than limit, ReadBody returns ErrBodyTooLarge, and Body
// still yields every byte. A negative limit means no limit.
func (m *Message) ReadBody(limit int64) ([]byte, error) {
	if m.Body == nil {
		return nil, nil
	}
	data, err := readLimited(m.Body, limit)

	old, closer := io.Reader(m.Body), io.Closer(m.Body)
	if r, ok := old.(*replay); ok {
		old, closer = r.Reader, r.Closer
	}
	switch {
	case errors.Is(err, ErrBodyTooLarge):
		m.Body = &replay{io.MultiReader(bytes.NewReader(data), old), closer}
	case err != nil:
		m.Body = &replay{io.MultiReader(bytes.NewReader(data), failingReader{err}), closer}
	default:
		m.Body = &replay{bytes.NewReader(data), closer}
		return data, nil
	}
	return nil, err
}

// DecodedBody is like ReadBody, but returns the body without its gzip or
// deflate Content-Encoding. Body keeps the encoded bytes. The limit applies to
// both the encoded and the decoded size.
//
// Browsers also accept br and zstd, which give ErrUnknownEncoding. To avoid that,
// set the Accept-Encoding of the request to gzip.
func (m *Message) DecodedBody(limit int64) ([]byte, error) {
	var decode func([]byte) (io.Reader, error)
	switch strings.ToLower(strings.Join(m.Header.Values("Content-Encoding"), ",")) {
	case "", "identity":
		return m.ReadBody(limit)
	case "gzip", "x-gzip":
		decode = func(data []byte) (io.Reader, error) { return gzip.NewReader(bytes.NewReader(data)) }
	case "deflate":
		decode = inflate
	default:
		return nil, ErrUnknownEncoding
	}

	data, err := m.ReadBody(limit)
	if err != nil || len(data) == 0 {
		return data, err
	}
	r, err := decode(data)
	if err != nil {
		return nil, fmt.Errorf("message: decode body: %w", err)
	}
	decoded, err := readLimited(r, limit)
	if err != nil {
		return nil, fmt.Errorf("message: decode body: %w", err)
	}
	return decoded, nil
}

// inflate accepts deflate data with the zlib wrapper that the standard asks
// for, and without it, as some servers send it.
func inflate(data []byte) (io.Reader, error) {
	r, err := zlib.NewReader(bytes.NewReader(data))
	if errors.Is(err, zlib.ErrHeader) {
		return flate.NewReader(bytes.NewReader(data)), nil
	}
	return r, err
}

// SetBody replaces the body and sets Content-Length. It closes the old body.
// Content-Encoding stays, so remove it if data is not encoded.
func (m *Message) SetBody(data []byte) {
	m.dropBody()
	m.Header.Del("Transfer-Encoding")
	m.Header.Set("Content-Length", strconv.Itoa(len(data)))
	if len(data) > 0 {
		m.Body = io.NopCloser(bytes.NewReader(data))
	}
}

// SetBodyStream replaces the body with one of unknown length, which is sent in
// chunks. It closes the old body. Content-Encoding stays, so remove it if the
// new body is not encoded.
//
// HTTP/1.0 has no chunks. There, a response ends when the connection closes,
// and a request cannot have such a body.
func (m *Message) SetBodyStream(body io.ReadCloser) {
	m.dropBody()
	m.Header.Del("Content-Length")
	if m.Proto == "HTTP/1.0" {
		m.Header.Del("Transfer-Encoding")
	} else {
		m.Header.Set("Transfer-Encoding", "chunked")
	}
	m.Body = body
}

func (m *Message) dropBody() {
	if m.Body != nil {
		m.Body.Close()
		m.Body = nil
	}
	m.Header.Del("Trailer")
	m.Trailer = Header{} // after Close, which may still read the old trailer
}

// readLimited reads r to its end. On an error it also returns what it has read,
// which is one byte more than limit for ErrBodyTooLarge.
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	unlimited := limit < 0 || limit == math.MaxInt64
	if !unlimited {
		r = io.LimitReader(r, limit+1)
	}
	data, err := io.ReadAll(r)
	if err == nil && !unlimited && int64(len(data)) > limit {
		err = ErrBodyTooLarge
	}
	return data, err
}

// replay yields bytes that were already read, and closes the original body.
type replay struct {
	io.Reader
	io.Closer
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }
