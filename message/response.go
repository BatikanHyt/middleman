package message

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/batikanhyt/middleman/internal/ascii"
)

// Response is an HTTP response.
type Response struct {
	Message
	StatusCode int // 0 if a malformed response has no readable code
	// Reason is the text after the status code. If only StatusCode is changed,
	// or Reason is empty on a new response, the standard text is sent.
	Reason string

	wire statusLine
}

// statusLine is the first line as received. Comparing with it shows what a hook
// changed.
type statusLine struct {
	proto     string
	status    int
	reason    string
	line, eol string
}

// NewResponse returns a response with a plain text body, for example to answer a
// request without sending it to the server. With a status that never has a body,
// which are 1xx, 204 and 304, body is ignored.
func NewResponse(status int, body string) *Response {
	r := &Response{StatusCode: status}
	if status/100 == 1 || status == http.StatusNoContent || status == http.StatusNotModified {
		return r
	}
	if body != "" {
		r.Header.Add("Content-Type", "text/plain; charset=utf-8")
	}
	r.SetBody([]byte(body))
	return r
}

// ParseResponse parses a response head, which includes the final empty line.
// A malformed head is parsed as far as possible, and Problems says what is
// wrong. The error is ErrStartLine if the first line is not a status line.
func ParseResponse(head string) (*Response, error) {
	r := new(Response)
	line, eol, rest := r.parseStart(head)

	proto, after := cutBlank(ascii.Trim(line))
	if err := r.parseVersion(proto); err != nil {
		return nil, err
	}
	after = ascii.Trim(after)
	code, reason := cutBlank(after)
	status, err := strconv.ParseUint(code, 10, 16)
	if err != nil || len(code) != 3 {
		r.AddProblem(BadStartLine)
		status, code, reason = 0, "", after
	}
	if code != "" && status < 100 {
		r.AddProblem(BadStartLine)
	}
	canonical := proto + " " + code
	if code != "" && line != canonical && !strings.HasPrefix(line, canonical+" ") || ascii.HasControl(reason) {
		r.AddProblem(BadStartLine)
	}

	r.StatusCode = int(status)
	r.Reason = reason
	r.wire = statusLine{proto, r.StatusCode, reason, line, eol}
	r.parseHeader(rest)
	return r, nil
}

// cutBlank splits s around the first space or tab.
func cutBlank(s string) (before, after string) {
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i+1:]
}

// AppendHead appends the head to dst in wire format. The first line is only
// rewritten if the version, status or reason changed. If a changed part cannot
// be sent safely, AppendHead returns dst as it was and ErrInvalidField.
func (r *Response) AppendHead(dst []byte) ([]byte, error) {
	start := len(dst)
	dst, err := r.appendLine(dst)
	if err == nil {
		dst, err = r.appendHeader(dst)
	}
	if err != nil {
		return dst[:start], err
	}
	return dst, nil
}

func (r *Response) appendLine(dst []byte) ([]byte, error) {
	proto, reason := r.proto(), r.Reason
	if proto == r.wire.proto && r.StatusCode == r.wire.status && reason == r.wire.reason {
		dst = append(dst, r.wire.line...)
		return append(dst, r.wire.eol...), nil
	}
	if r.StatusCode != r.wire.status && reason == r.wire.reason {
		reason = http.StatusText(r.StatusCode)
	}
	if proto != r.wire.proto && !isVisible(proto) ||
		r.StatusCode != r.wire.status && (r.StatusCode < 100 || r.StatusCode > 999) ||
		reason != r.wire.reason && strings.ContainsAny(reason, "\r\n\x00") {
		return dst, ErrInvalidField
	}
	dst = append(dst, proto...)
	dst = append(dst, ' ')
	dst = fmt.Appendf(dst, "%03d", r.StatusCode)
	dst = append(dst, ' ')
	dst = append(dst, reason...)
	if r.wire.eol == "" {
		return append(dst, "\r\n"...), nil
	}
	return append(dst, r.wire.eol...), nil
}
