// Package message has the request and response types that hooks work with.
// Every part that is not changed is written back with its original bytes.
package message

import (
	"errors"
	"iter"
	"slices"
	"strings"

	"github.com/batikanhyt/middleman/internal/ascii"
)

// ErrInvalidField means that a changed header field or start line cannot be
// sent safely, for example because a value contains a line break.
var ErrInvalidField = errors.New("message: invalid header field")

// Header is an ordered list of header fields. Names match without regard to
// case. The zero value is empty and ready to use. Use Clone to copy a Header.
//
// HTTP/2 messages do not keep the order and the case of their fields.
type Header struct {
	fields []field
}

type field struct {
	name, value string
	line        string // exact bytes as received, or "" if new or changed
}

// Get returns the first value of name, or "" if there is none.
func (h *Header) Get(name string) string {
	if i := h.index(name); i >= 0 {
		return h.fields[i].value
	}
	return ""
}

// Values returns all values of name in order.
func (h *Header) Values(name string) []string {
	var values []string
	for _, f := range h.fields {
		if ascii.EqualFold(f.name, name) {
			values = append(values, f.value)
		}
	}
	return values
}

// Has reports whether there is a field called name.
func (h *Header) Has(name string) bool { return h.index(name) >= 0 }

// Set changes the first field called name and removes the others. The field
// keeps its position and spelling. Without such a field, Set adds one.
func (h *Header) Set(name, value string) {
	i := h.index(name)
	if i < 0 {
		h.Add(name, value)
		return
	}
	h.fields[i].value, h.fields[i].line = value, ""
	rest := slices.DeleteFunc(h.fields[i+1:], func(f field) bool {
		return ascii.EqualFold(f.name, name)
	})
	h.fields = h.fields[:i+1+len(rest)]
}

// Add appends a field at the end.
func (h *Header) Add(name, value string) {
	h.fields = append(h.fields, field{name: name, value: value})
}

// AddRaw appends a field that is written as exactly line, which includes its
// line ending. It is meant for parsers and does not check line.
func (h *Header) AddRaw(name, value, line string) {
	h.fields = append(h.fields, field{name, value, line})
}

// Del removes all fields called name.
func (h *Header) Del(name string) {
	h.fields = slices.DeleteFunc(h.fields, func(f field) bool {
		return ascii.EqualFold(f.name, name)
	})
}

// DeleteFunc removes the fields for which del returns true.
func (h *Header) DeleteFunc(del func(name, value string) bool) {
	h.fields = slices.DeleteFunc(h.fields, func(f field) bool { return del(f.name, f.value) })
}

// Len returns the number of fields.
func (h *Header) Len() int { return len(h.fields) }

// All returns the names and values in order.
func (h *Header) All() iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		for _, f := range h.fields {
			if !yield(f.name, f.value) {
				return
			}
		}
	}
}

// Clone returns an independent copy.
func (h *Header) Clone() Header { return Header{slices.Clone(h.fields)} }

// AppendTo appends the fields to dst in wire format, without the empty line
// that ends a head. If a new or changed field is not valid, it returns dst as
// it was and ErrInvalidField.
func (h *Header) AppendTo(dst []byte) ([]byte, error) {
	start := len(dst)
	for _, f := range h.fields {
		if f.line != "" {
			dst = append(dst, f.line...)
			continue
		}
		if !ascii.IsToken(f.name) || strings.ContainsAny(f.value, "\r\n\x00") {
			return dst[:start], ErrInvalidField
		}
		dst = append(dst, f.name...)
		dst = append(dst, ": "...)
		dst = append(dst, f.value...)
		dst = append(dst, "\r\n"...)
	}
	return dst, nil
}

func (h *Header) index(name string) int {
	return slices.IndexFunc(h.fields, func(f field) bool {
		return ascii.EqualFold(f.name, name)
	})
}

func (h *Header) count(name string) int {
	n := 0
	for _, f := range h.fields {
		if ascii.EqualFold(f.name, name) {
			n++
		}
	}
	return n
}
