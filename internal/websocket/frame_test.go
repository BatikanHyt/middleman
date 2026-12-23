package websocket

import (
	"bufio"
	"bytes"
	"io"
	"testing"
)

// The length is written in one of three ways, depending on its size.
func TestFrameLengths(t *testing.T) {
	for _, size := range []int{0, 125, 126, 65535, 65536} {
		for _, masked := range []bool{false, true} {
			data := bytes.Repeat([]byte("x"), size)
			var wire bytes.Buffer
			if err := WriteFrame(&wire, Frame{Final: true, Opcode: OpBinary, Data: data}, masked); err != nil {
				t.Fatal(err)
			}
			r := bufio.NewReader(&wire)
			f, err := ReadFrame(r, masked, size)
			if err != nil || !f.Final || f.Opcode != OpBinary || !bytes.Equal(f.Data, data) || r.Buffered() > 0 {
				t.Errorf("%d bytes, masked %v: got %d bytes, %v", size, masked, len(f.Data), err)
			}
		}
	}
}

// The two sides would disagree about what follows a frame that breaks the rules.
func TestBadFrames(t *testing.T) {
	for name, tt := range map[string]struct {
		wire   string
		masked bool
		want   error
	}{
		"compressed":         {"\xc1\x00", false, ErrMalformed},
		"client not masked":  {"\x81\x00", true, ErrMalformed},
		"server masked":      {"\x81\x80\x00\x00\x00\x00", false, ErrMalformed},
		"control in parts":   {"\x09\x00", false, ErrMalformed},
		"long control":       {"\x89\x7e\x00\x7e", false, ErrMalformed},
		"over the limit":     {"\x81\x0b", false, ErrMalformed},
		"huge":               {"\x81\x7f\xff\xff\xff\xff\xff\xff\xff\xff", false, ErrMalformed},
		"ends in the length": {"\x81\x7e\x00", false, io.ErrUnexpectedEOF},
		"ends in the data":   {"\x81\x05he", false, io.ErrUnexpectedEOF},
		"no frame":           {"", false, io.EOF},
	} {
		if _, err := ReadFrame(bufio.NewReader(bytes.NewReader([]byte(tt.wire))), tt.masked, 10); err != tt.want {
			t.Errorf("%s: got %v, want %v", name, err, tt.want)
		}
	}
}
