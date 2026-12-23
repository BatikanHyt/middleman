package message

import (
	"errors"
	"io"
	"strings"

	"github.com/batikanhyt/middleman/internal/ascii"
)

// ErrStartLine means that the first line is not HTTP/1 at all.
var ErrStartLine = errors.New("message: unreadable start line")

// Message is the part that requests and responses share.
type Message struct {
	Proto    string // the version, such as "HTTP/1.1"
	Header   Header
	Body     io.ReadCloser // nil means no body
	Trailer  Header        // filled once a chunked body was read to its end
	Problems []Problem     // what is wrong with the message, if that was allowed

	raw string
	end string // the empty line after the header, as received
}

// Raw returns the head as it was received, even after changes. It is empty for
// messages that were not parsed.
func (m *Message) Raw() string { return m.raw }

// appendHeader appends the header and the empty line that ends a head.
func (m *Message) appendHeader(dst []byte) ([]byte, error) {
	dst, err := m.Header.AppendTo(dst)
	if err != nil {
		return dst, err
	}
	if m.end == "" {
		return append(dst, "\r\n"...), nil
	}
	return append(dst, m.end...), nil
}

// proto returns the version to send.
func (m *Message) proto() string {
	if m.Proto == "" {
		return "HTTP/1.1"
	}
	return m.Proto
}

// parseStart records head and returns the first line without its ending, the
// ending, and the lines that follow.
func (m *Message) parseStart(head string) (line, eol, rest string) {
	m.raw = head
	full, rest := cutLine(head)
	line = m.trimEOL(full)
	if eol = full[len(line):]; eol == "" {
		eol = "\r\n" // cut off: keep it from joining the next line
	}
	return line, eol, rest
}

func (m *Message) parseVersion(proto string) error {
	name, _, _ := strings.Cut(proto, "/")
	if !ascii.EqualFold(name, "HTTP") && name != "ICY" { // ICY is old internet radio
		return ErrStartLine
	}
	m.Proto = proto
	if proto != "HTTP/1.1" && proto != "HTTP/1.0" {
		m.AddProblem(BadVersion)
	}
	return nil
}

// parseHeader reads the header lines and the empty line after them.
func (m *Message) parseHeader(lines string) {
	m.Header.fields = make([]field, 0, min(strings.Count(lines, "\n"), 32))
	for lines != "" {
		line, rest := cutLine(lines)
		text := m.trimEOL(line)
		if text == "" {
			m.end = lines
			return
		}
		if isBlank(text[0]) {
			// The first line has nothing to continue. Read it as a normal field,
			// so that removing credentials by name still finds it.
			m.AddProblem(FoldedLine)
			text = ascii.Trim(text)
		}
		if rest != "" && isBlank(rest[0]) {
			text, rest = m.unfold(text, rest)
			line = lines[:len(lines)-len(rest)]
		}
		if !strings.HasSuffix(line, "\n") {
			line += "\r\n" // cut off: keep it from joining the next line
		}
		name, value := m.parseField(text)
		m.Header.AddRaw(name, value, line)
		lines = rest
	}
}

// unfold joins text with the continuation lines at the start of rest.
func (m *Message) unfold(text, rest string) (joined, remaining string) {
	m.AddProblem(FoldedLine)
	var b strings.Builder
	b.WriteString(text)
	for rest != "" && isBlank(rest[0]) {
		var line string
		line, rest = cutLine(rest)
		if part := ascii.Trim(m.trimEOL(line)); part != "" {
			b.WriteByte(' ')
			b.WriteString(part)
		}
	}
	return b.String(), rest
}

func (m *Message) parseField(text string) (name, value string) {
	name, value, found := strings.Cut(text, ":")
	if !found {
		m.AddProblem(NoColon)
		name, value = "", text
	} else {
		trimmed := strings.TrimRight(name, " \t")
		if trimmed != name {
			m.AddProblem(SpaceBeforeColon)
			name = trimmed
		}
		if !ascii.IsToken(name) {
			m.AddProblem(BadName)
		}
	}
	value = ascii.Trim(value)
	if ascii.HasControl(value) {
		m.AddProblem(BadValue)
	}
	return name, value
}

// trimEOL removes the line ending.
func (m *Message) trimEOL(line string) string {
	if text, ok := strings.CutSuffix(line, "\r\n"); ok {
		return text
	}
	m.AddProblem(BareLF)
	return strings.TrimSuffix(line, "\n")
}

// cutLine splits s after the first line feed.
func cutLine(s string) (line, rest string) {
	i := strings.IndexByte(s, '\n') + 1
	if i == 0 {
		return s, ""
	}
	return s[:i], s[i:]
}

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

// isVisible reports whether s is not empty and has no blanks or control
// characters, so that it can be one part of a start line.
func isVisible(s string) bool {
	return s != "" && !strings.ContainsAny(s, " \t") && !ascii.HasControl(s)
}
