package message

import "slices"

// Problem says how a received message breaks the rules of HTTP/1.
type Problem string

// The problems that a parsed message can have. The comments say what the parsed
// fields hold in that case.
const (
	// BadStartLine: the parts are not separated by single spaces, the method is
	// not a valid name, the reason contains control characters, or there is no
	// status code from 100 to 999. An empty line before a response counts too.
	BadStartLine Problem = "bad start line"
	// BadVersion: not exactly HTTP/1.0 or HTTP/1.1. Proto holds the version as sent.
	BadVersion Problem = "bad version"
	// BadTarget: the request target is not valid. URL.Path holds all of it as
	// sent, even if URL.Host could be read.
	BadTarget Problem = "bad request target"
	// BareLF: a line ends without a carriage return.
	BareLF Problem = "bare line feed"
	// SpaceBeforeColon: blanks after a header name. The name comes without them.
	SpaceBeforeColon Problem = "space before colon"
	// FoldedLine: a header value continues on a line that starts with a blank.
	// The value holds the parts joined by single spaces.
	FoldedLine Problem = "folded header line"
	// NoColon: a header line has no colon. Its name is empty, its value the line.
	NoColon Problem = "header line without colon"
	// BadName: a header name is empty or has characters that are not allowed.
	BadName Problem = "bad header name"
	// BadValue: a header value contains control characters.
	BadValue Problem = "bad header value"
	// MissingHost: an HTTP/1.1 request has no Host line.
	MissingHost Problem = "missing Host"
	// DuplicateHost: a request has more than one Host line.
	DuplicateHost Problem = "duplicate Host"
	// BadHost: a Host line is not a host with an optional port. An empty one is
	// fine.
	BadHost Problem = "bad Host"
	// HostMismatch: Host differs from the host in the first line. Only a Proxy
	// reports this, and unless it is allowed, a Proxy corrects Host instead of
	// refusing the request.
	HostMismatch Problem = "Host differs from target"
	// ConflictingLength: Content-Length lines differ, or stand beside
	// Transfer-Encoding.
	ConflictingLength Problem = "conflicting body length"
	// RepeatedLength: there are several Content-Length lines that agree.
	RepeatedLength Problem = "repeated Content-Length"
	// BadLength: a Content-Length is not a plain number, or too large. Numbers
	// like "+5" and "5, 5" still count. If there is none, a request has no body,
	// and a response ends with its connection.
	BadLength Problem = "bad Content-Length"
	// BadEncoding: a Transfer-Encoding is not exactly "chunked", or the message
	// is HTTP/1.0.
	BadEncoding Problem = "bad Transfer-Encoding"
	// BadChunk: in a chunked body, a line ends without a carriage return or
	// contains control characters, blanks follow a size, or a trailer line has no
	// valid name. This is only known once that part of the body has been read.
	BadChunk Problem = "bad chunk line"
)

// AllProblems returns every Problem, for programs that allow all of them.
func AllProblems() []Problem {
	return []Problem{
		BadStartLine, BadVersion, BadTarget, BareLF, SpaceBeforeColon, FoldedLine,
		NoColon, BadName, BadValue, MissingHost, DuplicateHost, BadHost, HostMismatch,
		ConflictingLength, RepeatedLength, BadLength, BadEncoding, BadChunk,
	}
}

// AddProblem records p in m.Problems, once.
func (m *Message) AddProblem(p Problem) {
	if !slices.Contains(m.Problems, p) {
		m.Problems = append(m.Problems, p)
	}
}
