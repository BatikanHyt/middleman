// Package http1 reads and writes HTTP/1.0 and HTTP/1.1 messages without
// changing their bytes.
package http1

import (
	"bufio"
	"errors"
	"io"
	"math"
	"slices"
	"strings"

	"github.com/batikanhyt/middleman/message"
)

const (
	defaultMaxHead = 256 << 10
	keepScratch    = 16 << 10 // a larger buffer is not kept between messages
)

var (
	// ErrHeadTooLarge means that a head is longer than Options.MaxHeadBytes.
	ErrHeadTooLarge = errors.New("http1: message head too large")
	// ErrBodyUnread means that the body of the previous message was not read to
	// its end, so the next message cannot be found.
	ErrBodyUnread = errors.New("http1: previous body not fully read")
)

// MalformedError reports a message that breaks the rules of HTTP/1 in ways that
// were not allowed. Problems lists those.
type MalformedError struct {
	Problems []message.Problem
}

// Error lists the problems.
func (e *MalformedError) Error() string {
	names := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		names[i] = string(p)
	}
	return "http1: malformed message: " + strings.Join(names, ", ")
}

// Options configures a Reader. The zero value is strict.
type Options struct {
	// MaxHeadBytes limits the start line and header together. The default is
	// 256 KB, and a negative value means no limit.
	MaxHeadBytes int
	// AllowProblems accepts messages with these problems, and lists what is wrong
	// in Message.Problems. A message with any other problem is refused. Do not
	// reuse a connection after a message with problems: the other side may see
	// its end elsewhere.
	AllowProblems []message.Problem
}

// Reader reads the messages of one connection in order. After an error other
// than ErrBodyUnread it stays failed, because the next message cannot be found.
type Reader struct {
	r       *bufio.Reader
	opts    Options
	scratch []byte
	body    *body // of the previous message, or nil
	err     error
}

// NewReader returns a Reader for r.
func NewReader(r io.Reader, opts Options) *Reader {
	switch {
	case opts.MaxHeadBytes < 0:
		opts.MaxHeadBytes = math.MaxInt
	case opts.MaxHeadBytes == 0:
		opts.MaxHeadBytes = defaultMaxHead
	}
	return &Reader{r: bufio.NewReader(r), opts: opts}
}

// ReadRequest reads the next request head. The body is read from the connection
// while the caller reads Body. Closing Body does not wait for the rest, so the
// next ReadRequest only works if all of it had arrived. It returns io.EOF if the
// connection ends before a request starts.
func (r *Reader) ReadRequest() (*message.Request, error) {
	// Some old clients send an extra line break after a body.
	head, skipped, err := r.readHead(true, r.allows(message.BareLF))
	if err != nil {
		return nil, err
	}
	req, err := message.ParseRequest(head)
	if err != nil {
		return nil, r.fail(err)
	}
	if skipped == "\n" {
		req.AddProblem(message.BareLF)
	}
	f, length, problems := requestFraming(&req.Message)
	if err := r.start(&req.Message, f, length, problems); err != nil {
		return nil, err
	}
	return req, nil
}

// ReadResponse reads the next response head. It needs the method of the request
// to know whether a body follows. Interim responses such as 100 are returned
// like any other.
func (r *Reader) ReadResponse(requestMethod string) (*message.Response, error) {
	skip := r.allows(message.BadStartLine)
	head, skipped, err := r.readHead(skip, skip && r.allows(message.BareLF))
	if err != nil {
		return nil, err
	}
	res, err := message.ParseResponse(head)
	if err != nil {
		return nil, r.fail(err)
	}
	if skipped != "" {
		res.AddProblem(message.BadStartLine)
	}
	if skipped == "\n" {
		res.AddProblem(message.BareLF)
	}
	f, length, problems := responseFraming(res, requestMethod)
	if err := r.start(&res.Message, f, length, problems); err != nil {
		return nil, err
	}
	return res, nil
}

// Rest returns everything after the last message. Use it when the connection
// stops being HTTP, after CONNECT or a 101 response.
func (r *Reader) Rest() *bufio.Reader { return r.r }

// Buffered returns how many bytes after the last message have already arrived.
func (r *Reader) Buffered() int { return r.r.Buffered() }

// OnBody watches the body of the message that was just read, before anything
// reads it. The first read of the body calls start, which may be nil. After
// that, end is called once: with true when the whole body was consumed, so that
// the connection can carry the next message, and with false when the body
// failed or was closed early. Without a body, end(true) runs at once.
//
// The body may then be read by another goroutine than the one that uses the
// message. So message.BadChunk is not added to its Problems any more, and
// HasBadChunk tells instead.
func (r *Reader) OnBody(start func(), end func(complete bool)) {
	if r.body == nil {
		end(true)
		return
	}
	r.body.onStart, r.body.onEnd = start, end
}

// TrailerTo puts the trailer of the message that was just read into h instead of
// its Trailer. Use it to send a copy of the message in another goroutine.
func (r *Reader) TrailerTo(h *message.Header) {
	if r.body != nil && !r.body.done() {
		r.body.trailer = h
	}
}

// start checks the message and attaches its body.
func (r *Reader) start(m *message.Message, f framing, length int64, problems []message.Problem) error {
	if err := check(m, problems, r.opts.AllowProblems); err != nil {
		return r.fail(err)
	}
	r.body = nil
	if f != noBody {
		r.body = newBody(r.r, f, length, m, r.allows(message.BadChunk))
		m.Body = r.body
	}
	return nil
}

func (r *Reader) allows(p message.Problem) bool { return slices.Contains(r.opts.AllowProblems, p) }

// readHead reads up to and including the empty line that ends a head. It can
// skip one empty line before the head, if that is "\r\n" or "\n".
func (r *Reader) readHead(skipCRLF, skipLF bool) (head, skipped string, err error) {
	if r.err != nil {
		return "", "", r.err
	}
	if r.body != nil && !r.body.done() {
		return "", "", ErrBodyUnread
	}
	buf := r.scratch[:0]
	lineStart := 0
	for {
		part, err := r.r.ReadSlice('\n')
		if len(buf)+len(part) > r.opts.MaxHeadBytes {
			return "", "", r.fail(ErrHeadTooLarge)
		}
		buf = append(buf, part...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			if err == io.EOF && len(buf) > 0 {
				err = io.ErrUnexpectedEOF
			}
			return "", "", r.fail(err)
		}

		line := buf[lineStart:]
		lineStart = len(buf)
		crlf := string(line) == "\r\n"
		if !crlf && string(line) != "\n" {
			continue
		}
		if skipped == "" && len(buf) == len(line) && (crlf && skipCRLF || !crlf && skipLF) {
			skipped = string(line)
			buf, lineStart = buf[:0], 0
			continue
		}
		if cap(buf) <= keepScratch {
			r.scratch = buf
		}
		return string(buf), skipped, nil
	}
}

func (r *Reader) fail(err error) error {
	r.err = err
	return err
}
