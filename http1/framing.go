package http1

import (
	"strconv"
	"strings"

	"github.com/batikanhyt/middleman/internal/ascii"
	"github.com/batikanhyt/middleman/message"
)

// requestFraming decides from the header how the body of a request ends. If the
// header is wrong, it still gives the most likely answer beside the problems.
func requestFraming(m *message.Message) (framing, int64, []message.Problem) {
	f, length, problems := headerFraming(m)
	if f == untilClose {
		f = noBody
	}
	return f, length, problems
}

// responseFraming is like requestFraming, for the response to a request with
// the given method.
func responseFraming(r *message.Response, requestMethod string) (framing, int64, []message.Problem) {
	f, length, problems := headerFraming(&r.Message)
	if neverHasBody(r.StatusCode, requestMethod) {
		return noBody, 0, problems
	}
	return f, length, problems
}

// EndsWithConnection reports whether the body of a response only ends when the
// connection closes.
func EndsWithConnection(r *message.Response, requestMethod string) bool {
	f, _, _ := responseFraming(r, requestMethod)
	return f == untilClose
}

// neverHasBody reports whether a response has no body, whatever its header says.
func neverHasBody(status int, requestMethod string) bool {
	return requestMethod == "HEAD" ||
		requestMethod == "CONNECT" && status/100 == 2 ||
		status/100 == 1 || status == 204 || status == 304
}

// headerFraming returns untilClose if the header says nothing.
func headerFraming(m *message.Message) (f framing, length int64, problems []message.Problem) {
	encodings := m.Header.Values("Transfer-Encoding")
	lengths := m.Header.Values("Content-Length")

	conflict := len(encodings) > 0 && len(lengths) > 0
	valid, badLength := "", false
	for _, text := range lengths {
		n, err := strconv.ParseUint(text, 10, 63)
		switch {
		case err != nil:
			badLength = true
		case valid == "":
			valid, length = text, int64(n)
		case text != valid:
			conflict = true
		}
	}
	if conflict {
		problems = append(problems, message.ConflictingLength)
	}
	if badLength {
		problems = append(problems, message.BadLength)
	}

	if len(encodings) > 0 {
		list := strings.Join(encodings, ",")
		if !isChunked(list) || m.Proto == "HTTP/1.0" {
			problems = append(problems, message.BadEncoding)
		}
		if isChunked(list[strings.LastIndexByte(list, ',')+1:]) {
			return chunked, 0, problems
		}
	}
	switch {
	case valid == "":
		return untilClose, 0, problems
	case length == 0:
		return noBody, 0, problems
	default:
		return fixedLength, length, problems
	}
}

func isChunked(encoding string) bool {
	return ascii.EqualFold(ascii.Trim(encoding), "chunked")
}
