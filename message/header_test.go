package message

import (
	"errors"
	"slices"
	"testing"
)

func rawHeader() Header {
	var h Header
	h.AddRaw("x-zeta", "1", "x-zeta: 1\r\n")
	h.AddRaw("X-ALPHA", "2", "X-ALPHA:   2\r\n")
	h.AddRaw("x-zeta", "3", "x-zeta: 3\r\n")
	return h
}

func wantHeader(t *testing.T, h *Header, want string) {
	t.Helper()
	got, err := h.AppendTo(nil)
	if err != nil || string(got) != want {
		t.Errorf("AppendTo = %q, %v, want %q", got, err, want)
	}
}

func TestHeaderKeepsBytes(t *testing.T) {
	h := rawHeader()
	wantHeader(t, &h, "x-zeta: 1\r\nX-ALPHA:   2\r\nx-zeta: 3\r\n")
}

func TestHeaderSet(t *testing.T) {
	h := rawHeader()
	h.Set("X-Zeta", "9")
	wantHeader(t, &h, "x-zeta: 9\r\nX-ALPHA:   2\r\n")
	h.Set("New", "a")
	h.Del("x-alpha")
	wantHeader(t, &h, "x-zeta: 9\r\nNew: a\r\n")
}

func TestHeaderLookupIsASCII(t *testing.T) {
	var h Header
	h.Add("HOST", "a")
	h.Add("Tranſfer-Encoding", "chunked")
	if h.Get("host") != "a" || !h.Has("host") {
		t.Error("host does not match HOST")
	}
	if h.Has("Transfer-Encoding") {
		t.Error("a look-alike name matches")
	}
	if got := rawHeader(); !slices.Equal(got.Values("X-Zeta"), []string{"1", "3"}) {
		t.Errorf("Values = %q", got.Values("X-Zeta"))
	}
}

func TestHeaderRejectsInjection(t *testing.T) {
	for _, f := range [][2]string{{"X", "a\r\nX: b"}, {"X", "a\nb"}, {"X", "a\x00b"}, {"X Y", "a"}, {"", "a"}} {
		var h Header
		h.Add("Ok", "1")
		h.Add(f[0], f[1])
		got, err := h.AppendTo([]byte("dst"))
		if !errors.Is(err, ErrInvalidField) || string(got) != "dst" {
			t.Errorf("%q: got %q, %v", f, got, err)
		}
	}
}

func TestHeaderClone(t *testing.T) {
	h := rawHeader()
	c := h.Clone()
	c.Set("x-zeta", "9")
	c.Del("x-alpha")
	wantHeader(t, &h, "x-zeta: 1\r\nX-ALPHA:   2\r\nx-zeta: 3\r\n")
}
