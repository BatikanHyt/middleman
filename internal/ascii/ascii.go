// Package ascii has the text rules of HTTP heads. The functions in the strings
// package follow Unicode, which would let look-alike letters match.
package ascii

import "strings"

// EqualFold reports whether a and b are equal, ignoring the case of ASCII letters.
func EqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

func lower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// Trim removes spaces and tabs around s.
func Trim(s string) string { return strings.Trim(s, " \t") }

// IsToken reports whether s is a valid method or header name (RFC 9110, 5.6.2).
func IsToken(s string) bool {
	for i := range len(s) {
		c := lower(s[i])
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && strings.IndexByte("!#$%&'*+-.^_`|~", c) < 0 {
			return false
		}
	}
	return s != ""
}

// HasControl reports whether s contains a control character other than a tab.
func HasControl[T string | []byte](s T) bool {
	for i := range len(s) {
		if c := s[i]; c < ' ' && c != '\t' || c == 0x7f {
			return true
		}
	}
	return false
}

// HasListItem reports whether the comma-separated list contains item, ignoring
// case.
func HasListItem(list, item string) bool {
	for part := range strings.SplitSeq(list, ",") {
		if EqualFold(Trim(part), item) {
			return true
		}
	}
	return false
}
