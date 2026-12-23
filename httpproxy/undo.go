package httpproxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"

	"github.com/batikanhyt/middleman/message"
)

// snapshot is a message as it was before a hook.
type snapshot struct {
	message *message.Message
	saved   message.Message
	body    *copiedBody // in place of the body during the hook, or nil
}

func takeSnapshot(m *message.Message, maxCopy int) *snapshot {
	s := &snapshot{message: m, saved: *m}
	s.saved.Header = m.Header.Clone()
	s.saved.Trailer = m.Trailer.Clone()
	s.saved.Problems = slices.Clone(m.Problems)
	if m.Body != nil {
		s.body = &copiedBody{original: m.Body, trailer: &m.Trailer, max: maxCopy}
		m.Body = s.body
	}
	return s
}

// keep accepts what the hook did.
func (s *snapshot) keep() {
	if s.body == nil {
		return
	}
	m := s.message
	if m.Body == s.body {
		m.Body = s.body.original // which can still be sent byte for byte
	}
	if s.body.release(passing) {
		trailer := m.Trailer
		s.body.original.Close() // may still read the old trailer
		m.Trailer = trailer
	}
}

// undo restores the message. It returns the body that the hook has set, if any,
// and an error if the original body is lost.
func (s *snapshot) undo() (discarded io.Closer, err error) {
	m := s.message
	if m.Body != nil && m.Body != s.body {
		discarded = m.Body
	}
	badChunk := slices.Contains(m.Problems, message.BadChunk) // found while the hook was reading
	*m = s.saved
	if badChunk {
		m.AddProblem(message.BadChunk)
	}
	if s.body == nil {
		return discarded, nil
	}
	s.body.release(undone)
	m.Body, err = s.body.rewind()
	if s.body.err == io.EOF {
		m.Trailer = s.body.oldTrailer
	}
	return discarded, err
}

var errBodyLost = errors.New("httpproxy: a plugin failed and has read more of the body than MaxBodyCopy")

type copyState int

const (
	copying copyState = iota // the hook runs
	passing                  // the hook was fine, and may have kept the body inside its own
	undone                   // the hook failed
)

// copiedBody keeps what is read from a body, so that it can be read again. A
// hook may read it from another goroutine, even after it has returned.
type copiedBody struct {
	original io.ReadCloser
	trailer  *message.Header
	max      int // 0 means no limit

	mu         sync.Mutex // never held during a read, which may wait for the network
	state      copyState
	reading    bool
	closed     bool
	lost       bool // data is not all that was read
	data       []byte
	err        error          // that ended the body
	oldTrailer message.Header // when err is io.EOF
}

func (b *copiedBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.closed || b.state == undone {
		b.mu.Unlock()
		return 0, http.ErrBodyReadAfterClose
	}
	b.reading = true
	b.mu.Unlock()

	n, err := b.original.Read(p)

	b.mu.Lock()
	defer b.mu.Unlock()
	b.reading = false
	if b.state != copying {
		return n, err
	}
	if b.max > 0 && n > b.max-len(b.data) {
		b.lost = true
		b.data = nil
	}
	if !b.lost {
		b.data = append(b.data, p[:n]...)
	}
	if err != nil && b.err == nil {
		b.err = err
		b.oldTrailer = b.trailer.Clone()
	}
	return n, err
}

// Close waits for the end of the hook, because the hook may still fail.
func (b *copiedBody) Close() error {
	b.mu.Lock()
	state := b.state
	b.closed = true
	b.mu.Unlock()
	if state == passing {
		return b.original.Close()
	}
	return nil
}

// release ends the copying. It reports whether the hook has closed the body.
func (b *copiedBody) release(state copyState) (closed bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.state = state
	if state == passing {
		b.data = nil
	}
	return b.closed
}

// rewind returns the body from its start.
func (b *copiedBody) rewind() (io.ReadCloser, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.lost || b.reading { // a read that has not ended takes bytes away
		return b.original, errBodyLost
	}
	if len(b.data) == 0 && b.err == nil {
		return b.original, nil // which can still be sent byte for byte
	}
	rest := io.Reader(b.original)
	if b.err != nil {
		rest = failedBody{b.err}
	}
	return struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(b.data), rest), b.original}, nil
}

type failedBody struct{ err error }

func (b failedBody) Read([]byte) (int, error) { return 0, b.err }
