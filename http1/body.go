package http1

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"math"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/batikanhyt/middleman/internal/ascii"
	"github.com/batikanhyt/middleman/message"
)

const (
	maxChunkLine  = 4 << 10
	maxExtensions = 64 << 10 // in one body
	maxTrailer    = 64 << 10
	copySize      = 32 << 10
)

// ErrBodyMalformed means that the chunks of a body cannot be read, whatever is
// allowed. Where allowing message.BadChunk may help, the error is a MalformedError.
var ErrBodyMalformed = errors.New("http1: malformed body")

var errBodyClosed = errors.New("http1: read on closed body")

var copyBuffers = sync.Pool{New: func() any { return new([copySize]byte) }}

// framing says how the end of a body is found.
type framing int

const (
	noBody framing = iota
	fixedLength
	chunked
	untilClose
)

// state is what comes next in a body.
type state int

const (
	inContent state = iota
	inSizeLine
	inContentEnd // the line ending after the content of a chunk
	inTrailer
	finished
)

// body reads one message body and never reads past its end.
type body struct {
	r             *bufio.Reader
	framing       framing
	length        int64 // of a fixedLength body
	message       *message.Message
	trailer       *message.Header // where the trailer goes, see Reader.TrailerTo
	allowBadChunk bool

	state     state
	remaining int64  // content left in the chunk or the body
	line      []byte // the start of a line that has not fully arrived
	overhead  int    // bytes of chunk extensions, then of the trailer
	wasRead   bool
	closed    bool
	err       error // the first error, returned from then on

	onStart  func()     // may be nil, runs before the first byte is read
	onEnd    func(bool) // may be nil, see Reader.OnBody
	ended    bool
	badChunk atomic.Bool
	complete atomic.Bool // set last, so that another goroutine can go on reading
}

// HasBadChunk reports whether message.BadChunk was found so far in a body that
// came from a Reader. It may be called while another goroutine reads the body.
func HasBadChunk(content io.Reader) bool {
	b, ok := content.(*body)
	return ok && b.badChunk.Load()
}

func newBody(r *bufio.Reader, f framing, length int64, m *message.Message, allowBadChunk bool) *body {
	b := &body{r: r, framing: f, length: length, message: m, trailer: &m.Trailer, allowBadChunk: allowBadChunk}
	switch f {
	case noBody:
		b.state = finished
		b.complete.Store(true)
	case fixedLength:
		b.remaining = length
	case chunked:
		b.state = inSizeLine
	case untilClose:
		b.remaining = math.MaxInt64
	}
	return b
}

// started reports whether Read was called.
func (b *body) started() bool { return b.wasRead }

// done reports whether the whole body was consumed. It may be called from
// another goroutine than the one that reads.
func (b *body) done() bool { return b.complete.Load() }

func (b *body) start() {
	if b.onStart != nil {
		b.onStart()
		b.onStart = nil
	}
}

// finish reports the end of the body, once, if it was reached.
func (b *body) finish() {
	if b.ended || b.state != finished && b.err == nil && !b.closed {
		return
	}
	b.ended = true
	complete, end := b.state == finished && b.err == nil, b.onEnd
	b.onStart, b.onEnd, b.message, b.trailer = nil, nil, nil, nil // an idle connection keeps b
	b.complete.Store(complete)
	if end != nil {
		end(complete)
	}
}

// Read returns the content, without chunk framing.
func (b *body) Read(p []byte) (int, error) {
	b.wasRead = true
	if b.closed {
		return 0, errBodyClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	b.start()
	defer b.finish()
	for b.err == nil && b.state != finished {
		if b.state == inContent {
			n, err := b.readContent(p)
			if n > 0 {
				return n, nil
			}
			b.err = err
			continue
		}
		window, err := b.window()
		if err != nil {
			b.err = err
			break
		}
		n, err := b.step(window)
		b.r.Discard(n)
		b.err = err
	}
	if b.err != nil {
		return 0, b.err
	}
	return 0, io.EOF
}

// relay writes head and then the original bytes of the body to w, including
// chunk framing. Each piece is written as soon as it arrives.
func (b *body) relay(w io.Writer, head []byte) error {
	if b.closed {
		return errBodyClosed
	}
	defer b.finish()
	if b.r.Buffered() > 0 && b.err == nil && b.state != finished {
		// One write for a short message is much faster than two.
		b.start()
		var piece []byte
		piece, b.err = b.nextPiece()
		head = append(head, piece...)
	}
	if _, err := w.Write(head); err != nil {
		b.err = err
		return err
	}

	buf := copyBuffers.Get().(*[copySize]byte)
	defer copyBuffers.Put(buf)
	b.start()
	for b.err == nil && b.state != finished {
		var piece []byte
		var err error
		if b.state == inContent && b.r.Buffered() == 0 {
			// Long content does not need to pass through the reader's buffer.
			var n int
			n, err = b.readContent(buf[:])
			piece = buf[:n]
		} else {
			piece, err = b.nextPiece()
		}
		if len(piece) > 0 {
			if _, writeErr := w.Write(piece); writeErr != nil {
				err = writeErr
			}
		}
		b.err = err
	}
	return b.err
}

// nextPiece consumes all bytes of the body that have arrived. The result is
// valid until the next read.
func (b *body) nextPiece() ([]byte, error) {
	window, err := b.window()
	if err != nil {
		return nil, err
	}
	valid := 0
	for valid < len(window) && b.state != finished {
		n, stepErr := b.step(window[valid:])
		if stepErr != nil {
			err = stepErr
			break
		}
		valid += n
	}
	b.r.Discard(valid) // only bytes that are buffered, so window stays intact
	return window[:valid], err
}

// Close ends the use of the body. It skips what has already arrived: if that is
// the rest of the body, the connection can be used again. It never waits.
func (b *body) Close() error {
	if b.closed {
		return nil
	}
	for b.framing != untilClose && b.err == nil && b.state != finished && b.r.Buffered() > 0 {
		_, b.err = b.nextPiece()
	}
	b.closed = true
	b.finish()
	return nil
}

// readContent reads content directly. An early end is an error, except for a
// body that ends with the connection.
func (b *body) readContent(p []byte) (int, error) {
	n, err := b.r.Read(p[:min(int64(len(p)), b.remaining)])
	b.advance(int64(n))
	if n > 0 {
		return n, nil // an error comes back on the next read
	}
	return 0, b.endOfInput(err)
}

// window waits for input and returns everything that is buffered.
func (b *body) window() ([]byte, error) {
	if _, err := b.r.Peek(1); err != nil {
		return nil, b.endOfInput(err)
	}
	window, _ := b.r.Peek(b.r.Buffered())
	return window, nil
}

func (b *body) endOfInput(err error) error {
	if err != io.EOF {
		return err
	}
	if b.framing == untilClose {
		b.state = finished
		return nil
	}
	return io.ErrUnexpectedEOF
}

// step consumes content or one line from the start of window, and returns how
// many bytes that were. A line may arrive in several windows.
func (b *body) step(window []byte) (int, error) {
	if b.state == inContent {
		n := min(int64(len(window)), b.remaining)
		b.advance(n)
		return int(n), nil
	}

	end := bytes.IndexByte(window, '\n') + 1
	part := window
	if end > 0 {
		part = window[:end]
	}
	limit := maxChunkLine
	if b.state == inTrailer {
		limit = maxTrailer - b.overhead
	}
	if len(b.line)+len(part) > limit {
		return 0, ErrBodyMalformed
	}
	if end == 0 {
		b.line = append(b.line, part...)
		return len(part), nil
	}
	line := part
	if len(b.line) > 0 {
		line = append(b.line, part...)
		b.line = line[:0]
	}
	return len(part), b.parseLine(line)
}

// advance counts n bytes of content as consumed.
func (b *body) advance(n int64) {
	b.remaining -= n
	if b.remaining > 0 {
		return
	}
	if b.framing == chunked {
		b.state = inContentEnd
	} else {
		b.state = finished
	}
}

func (b *body) parseLine(line []byte) error {
	text, ok := bytes.CutSuffix(line, []byte("\r\n"))
	if !ok {
		text = bytes.TrimSuffix(line, []byte("\n"))
	}
	if !ok || ascii.HasControl(text) {
		if err := b.foundBadChunk(); err != nil {
			return err
		}
	}
	switch b.state {
	case inSizeLine:
		return b.parseSize(text)
	case inContentEnd:
		if len(text) > 0 {
			return ErrBodyMalformed
		}
		b.state = inSizeLine
	case inTrailer:
		b.overhead += len(line)
		if len(text) == 0 {
			b.state = finished
			return nil
		}
		return b.parseTrailer(string(text), string(line))
	}
	return nil
}

// foundBadChunk records the problem, or returns an error if it is not allowed.
func (b *body) foundBadChunk() error {
	if !b.allowBadChunk {
		return &MalformedError{[]message.Problem{message.BadChunk}}
	}
	b.badChunk.Store(true)
	if b.onEnd == nil {
		b.message.AddProblem(message.BadChunk)
	}
	return nil
}

func (b *body) parseSize(text []byte) error {
	digits, size := 0, uint64(0)
	for digits < len(text) && ascii.IsHex(text[digits]) {
		size = size<<4 | hexValue(text[digits])
		digits++
	}
	extension := bytes.TrimLeft(text[digits:], " \t")
	b.overhead += len(text) - digits
	if digits == 0 || digits > 16 || size > math.MaxInt64 {
		return ErrBodyMalformed
	}
	if len(extension) > 0 && extension[0] != ';' || b.overhead > maxExtensions {
		return ErrBodyMalformed
	}
	if digits+len(extension) < len(text) {
		if err := b.foundBadChunk(); err != nil {
			return err
		}
	}
	if size == 0 {
		b.state = inTrailer
		b.overhead = 0
		return nil
	}
	b.state = inContent
	b.remaining = int64(size)
	return nil
}

func (b *body) parseTrailer(text, line string) error {
	name, value, found := strings.Cut(text, ":")
	if !found || !ascii.IsToken(name) {
		if err := b.foundBadChunk(); err != nil {
			return err
		}
	}
	if !found {
		name, value = "", text
	}
	b.trailer.AddRaw(ascii.Trim(name), ascii.Trim(value), line)
	return nil
}

// hexValue returns the value of a digit for which ascii.IsHex is true.
func hexValue(c byte) uint64 {
	if c <= '9' {
		return uint64(c - '0')
	}
	return uint64(c|0x20-'a') + 10 // in lower case
}
