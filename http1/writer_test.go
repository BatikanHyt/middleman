package http1

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/batikanhyt/middleman/message"
)

const chunkedRequest = "POST / HTTP/1.1\r\nhOST:  h\r\nTransfer-Encoding: chunked\r\nA: 1\r\n\r\n"

// send reads a request, changes it and writes it.
func send(t *testing.T, input string, edit func(*message.Request)) (string, error) {
	t.Helper()
	req, err := NewReader(strings.NewReader(input), allowAll).ReadRequest()
	if err != nil {
		t.Fatal(err)
	}
	edit(req)
	var out bytes.Buffer
	err = WriteRequest(&out, req, false)
	return out.String(), err
}

func TestWriteExact(t *testing.T) {
	bodies := map[framing]string{fixedLength: "hello", chunked: chunkedHello, untilClose: "hello"}
	for _, tt := range framingTests {
		request := "POST / HTTP/1.1\r\nHost : h\n" + tt.header + "\r\n" + bodies[tt.request]
		if got, err := send(t, request, func(*message.Request) {}); err != nil || got != request {
			t.Errorf("got %q, %v, want %q", got, err, request)
		}
		response := "HTTP/1.1 200\r\n" + tt.header + "\r\n" + bodies[tt.response]
		res, err := NewReader(strings.NewReader(response), allowAll).ReadResponse("GET")
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := WriteResponse(&out, res, "GET"); err != nil || out.String() != response {
			t.Errorf("got %q, %v, want %q", out.String(), err, response)
		}
	}
}

type writes []string

func (w *writes) Write(p []byte) (int, error) {
	*w = append(*w, string(p))
	return len(p), nil
}

// Two writes for a short message cost a lot of speed, but a head must not wait
// for a body that is still on its way.
func TestWriteTogether(t *testing.T) {
	const head, next = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\n", "GET / HTTP/1.1\r\n"
	for name, tt := range map[string]struct {
		input io.Reader
		want  writes
	}{
		"body is there": {strings.NewReader(head + "hello" + next), writes{head + "hello"}},
		"part is there": {io.MultiReader(strings.NewReader(head+"he"), strings.NewReader("llo")), writes{head + "he", "llo"}},
		"body is late":  {io.MultiReader(strings.NewReader(head), strings.NewReader("hello")), writes{head, "hello"}},
	} {
		req, err := NewReader(tt.input, Options{}).ReadRequest()
		if err != nil {
			t.Fatal(err)
		}
		var got writes
		if err := WriteRequest(&got, req, false); err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, %v, want %q", name, got, err, tt.want)
		}
	}
}

func TestWriteEdited(t *testing.T) {
	const head = "POST / HTTP/1.1\r\nhOST:  h\r\n"
	for name, tt := range map[string]struct {
		edit func(*message.Request)
		want string
	}{
		"one header": {
			func(r *message.Request) { r.Header.Set("a", "2") },
			head + "Transfer-Encoding: chunked\r\nA: 2\r\n\r\n" + chunkedHello,
		},
		"body was read": {
			func(r *message.Request) { r.ReadBody(10) },
			chunkedRequest + "5\r\nhello\r\n0\r\nT: 1\r\n\r\n",
		},
		"new body": {
			func(r *message.Request) { r.SetBody([]byte("new")) },
			head + "A: 1\r\nContent-Length: 3\r\n\r\nnew",
		},
		"new length header": { // relaying the chunks would break the framing
			func(r *message.Request) { r.Header.Del("Transfer-Encoding"); r.Header.Set("Content-Length", "5") },
			head + "A: 1\r\nContent-Length: 5\r\n\r\nhello",
		},
	} {
		if got, err := send(t, chunkedRequest+chunkedHello, tt.edit); err != nil || got != tt.want {
			t.Errorf("%s: got %q, %v, want %q", name, got, err, tt.want)
		}
	}
}

func TestWriteWrongLength(t *testing.T) {
	for _, length := range []string{"4", "6", ""} {
		_, err := send(t, chunkedRequest+chunkedHello, func(r *message.Request) {
			r.Header.Del("Transfer-Encoding")
			if length != "" {
				r.Header.Set("Content-Length", length)
			}
		})
		if !errors.Is(err, ErrBodyLength) {
			t.Errorf("length %q: got %v", length, err)
		}
	}
}

// A hook that adds a second length header would make the message end in two
// places. The problems that were allowed when it was received may stay.
func TestWriteNewLengthProblem(t *testing.T) {
	var malformed *MalformedError
	got, err := send(t, chunkedRequest+chunkedHello, func(r *message.Request) { r.Header.Set("Content-Length", "5") })
	if !errors.As(err, &malformed) || got != "" {
		t.Errorf("request: got %q, %v", got, err)
	}
	for _, method := range []string{"GET", "HEAD"} {
		res := message.NewResponse(200, "hello")
		res.Header.Add("Content-Length", "6")
		var out strings.Builder
		if err := WriteResponse(&out, res, method); !errors.As(err, &malformed) || out.Len() > 0 {
			t.Errorf("response to %s: got %q, %v", method, out.String(), err)
		}
	}
}

func TestWriteInvalidHeader(t *testing.T) {
	got, err := send(t, chunkedRequest+chunkedHello, func(r *message.Request) { r.Header.Set("A", "1\r\nB: 2") })
	if !errors.Is(err, message.ErrInvalidField) || got != "" {
		t.Errorf("got %q, %v", got, err)
	}
}

// Each piece must reach the server before the client sends the next one.
func TestWriteStreams(t *testing.T) {
	for name, edit := range map[string]func(*message.Request){
		"relayed": func(*message.Request) {},
		"wrapped": func(r *message.Request) { r.Body = struct{ io.ReadCloser }{r.Body} },
	} {
		client, fromClient := io.Pipe()
		server, toServer := io.Pipe()
		go func() {
			fromClient.Write([]byte(chunkedRequest))
		}()
		req, err := NewReader(client, Options{}).ReadRequest()
		if err != nil {
			t.Fatal(err)
		}
		edit(req)
		go func() { toServer.CloseWithError(WriteRequest(toServer, req, false)) }()
		io.ReadFull(server, make([]byte, len(chunkedRequest)))
		for _, piece := range []string{"1\r\na\r\n", "1\r\nb\r\n", "0\r\n\r\n"} {
			go fromClient.Write([]byte(piece))
			got := make([]byte, len(piece))
			if _, err := io.ReadFull(server, got); err != nil || string(got) != piece {
				t.Errorf("%s: got %q, %v, want %q", name, got, err, piece)
			}
		}
	}
}

// A body that fails in place of ending may be incomplete, even if it has as many
// bytes as the header says. The client must not get all of them, or the message
// would look complete.
func TestWriteBodyFailsAtEnd(t *testing.T) {
	broken := errors.New("broken")
	for _, content := range []string{"", "hello"} {
		res := message.NewResponse(200, content)
		res.Body = io.NopCloser(io.MultiReader(strings.NewReader(content), iotest.ErrReader(broken)))
		var out strings.Builder
		if err := WriteResponse(&out, res, "GET"); !errors.Is(err, broken) || strings.HasSuffix(out.String(), "\r\n\r\n"+content) {
			t.Errorf("%q: got %q, %v", content, out.String(), err)
		}
	}
}
