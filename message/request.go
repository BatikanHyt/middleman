package message

import (
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/batikanhyt/middleman/internal/ascii"
)

// Request is an HTTP request.
type Request struct {
	Message
	Method string
	// URL decides where the request goes. The Host header is only data that is
	// sent. For CONNECT, only URL.Host is set. The host is spelled as the client
	// sent it: ignore case and a final dot when you compare it.
	URL *url.URL

	wire requestLine
}

// requestLine is the first line as received. Comparing with it shows what a
// hook changed.
type requestLine struct {
	method, target, proto string
	url                   url.URL
	line, eol             string
}

// ParseRequest parses a request head, which includes the final empty line.
// A malformed head is parsed as far as possible, and Problems says what is
// wrong. The error is ErrStartLine if the first line is not a request line.
func ParseRequest(head string) (*Request, error) {
	r := new(Request)
	line, eol, rest := r.parseStart(head)

	text := ascii.Trim(line)
	i, j := strings.IndexAny(text, " \t"), strings.LastIndexAny(text, " \t")
	if i < 0 {
		return nil, ErrStartLine
	}
	method, target, proto := text[:i], ascii.Trim(text[i:j]), text[j+1:]
	if target == "" {
		return nil, ErrStartLine
	}
	if err := r.parseVersion(proto); err != nil {
		return nil, err
	}
	singleSpaces := len(method)+len(target)+len(proto)+2 == len(line) && text[i] == ' ' && text[j] == ' '
	if !singleSpaces || !ascii.IsToken(method) {
		r.AddProblem(BadStartLine)
	}

	r.Method = method
	r.URL = parseTarget(method, target)
	if r.URL == nil {
		r.AddProblem(BadTarget)
		r.URL = badTarget(target)
	}
	r.wire = requestLine{method, target, proto, *r.URL, line, eol}

	r.parseHeader(rest)
	switch hosts := r.Header.count("Host"); {
	case hosts > 1:
		r.AddProblem(DuplicateHost)
	case hosts == 0 && proto == "HTTP/1.1":
		r.AddProblem(MissingHost)
	}
	for _, f := range r.Header.fields {
		if f.value != "" && ascii.EqualFold(f.name, "Host") && !ascii.IsHost(f.value) {
			r.AddProblem(BadHost)
		}
	}
	return r, nil
}

// parseTarget returns nil if target is not valid.
func parseTarget(method, target string) *url.URL {
	if !isVisible(target) {
		return nil
	}
	if method == "CONNECT" {
		host, port, err := net.SplitHostPort(target)
		_, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || portErr != nil || host == "" || strings.ContainsAny(host, "/?#@") {
			return nil
		}
		return &url.URL{Host: target}
	}
	u, err := url.ParseRequestURI(target)
	if err != nil || u.Opaque != "" || (u.Scheme != "" && u.Hostname() == "") {
		return nil
	}
	return u
}

// badTarget keeps target as the path. If it starts with a readable host, the
// request can still be sent there.
func badTarget(target string) *url.URL {
	u := &url.URL{Path: target}
	scheme, rest, _ := strings.Cut(target, "://")
	if scheme != "http" && scheme != "https" {
		return u
	}
	host, _, _ := strings.Cut(rest, "/")
	if origin, err := url.ParseRequestURI(scheme + "://" + host); err == nil && origin.Host != "" && origin.RawQuery == "" {
		u.Scheme, u.Host = scheme, origin.Host
	}
	return u
}

// AppendHead appends the head to dst in wire format. The first line is only
// rewritten if the method, version, path or query changed. A changed URL.Host
// does not count.
//
// With originForm, a target like http://host/path is sent as /path, which is
// what servers expect. Without it, the target keeps its form, as other proxies
// expect.
//
// If a changed part cannot be sent safely, AppendHead returns dst as it was and
// ErrInvalidField.
func (r *Request) AppendHead(dst []byte, originForm bool) ([]byte, error) {
	start := len(dst)
	dst, err := r.appendLine(dst, originForm)
	if err == nil {
		dst, err = r.appendHeader(dst)
	}
	if err != nil {
		return dst[:start], err
	}
	return dst, nil
}

func (r *Request) appendLine(dst []byte, originForm bool) ([]byte, error) {
	target, err := r.target(originForm)
	if err != nil {
		return dst, err
	}
	proto := r.proto()
	if r.Method == r.wire.method && target == r.wire.target && proto == r.wire.proto {
		dst = append(dst, r.wire.line...)
		return append(dst, r.wire.eol...), nil
	}
	if r.Method != r.wire.method && !ascii.IsToken(r.Method) || proto != r.wire.proto && !isVisible(proto) {
		return dst, ErrInvalidField
	}
	dst = append(dst, r.Method...)
	dst = append(dst, ' ')
	dst = append(dst, target...)
	dst = append(dst, ' ')
	dst = append(dst, proto...)
	if r.wire.eol == "" {
		return append(dst, "\r\n"...), nil
	}
	return append(dst, r.wire.eol...), nil
}

// target returns the request target to send.
func (r *Request) target(originForm bool) (string, error) {
	if r.URL == nil {
		return "", ErrInvalidField
	}
	if r.wire.target != "" && !r.urlChanged() {
		if originForm && r.Method != "CONNECT" {
			return cutOrigin(r.wire.target), nil
		}
		return r.wire.target, nil
	}
	target := r.URL.RequestURI()
	switch {
	case r.Method == "CONNECT":
		target = r.URL.Host
	case !originForm && r.URL.Scheme != "" && r.URL.Host != "":
		if target[0] != '/' {
			target = "/" + target // otherwise the path would extend the host
		}
		target = r.URL.Scheme + "://" + r.URL.Host + target
	}
	if !isVisible(target) {
		return "", ErrInvalidField
	}
	return target, nil
}

func (r *Request) urlChanged() bool {
	a, b := r.URL, &r.wire.url
	return a.Path != b.Path || a.RawPath != b.RawPath || a.RawQuery != b.RawQuery ||
		a.ForceQuery != b.ForceQuery || a.Opaque != b.Opaque
}

// cutOrigin removes the scheme and host from target. It works on the text, so
// that every other byte stays as sent.
func cutOrigin(target string) string {
	scheme, rest, found := strings.Cut(target, "://")
	if !found || strings.ContainsAny(scheme, "/?#") {
		return target
	}
	i := strings.IndexAny(rest, "/?#")
	switch {
	case i < 0:
		return "/"
	case rest[i] == '/':
		return rest[i:]
	default:
		return "/" + rest[i:]
	}
}
