package middleman

import (
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Malformed messages pass byte for byte if that is wanted.
func TestAllowMalformed(t *testing.T) {
	const request = "GET /a HTTP/1.1\r\nHost : h\r\nX-A:  1\r\n\r\n"
	const response = "HTTP/1.1 200 OK\r\nBad Name: x\r\nContent-Length: 2\r\n\r\nhi"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan string, 2)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 1000)
			n, _ := conn.Read(buf)
			received <- string(buf[:n])
			io.WriteString(conn, response)
			conn.Close()
		}
	}()
	target := "http://" + listener.Addr().String()

	address, _ := start(t, New(Config{AllowMalformed: true}))
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, strings.Replace(request, "/a", target+"/a", 1))
	if got, err := io.ReadAll(conn); string(got) != response {
		t.Errorf("client got %q, %v", got, err)
	}
	if got := <-received; got != request {
		t.Errorf("server got %q", got)
	}

	u, _ := url.Parse(target)
	raw, err := new(Transport).SendRaw(t.Context(), u, []byte(request))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	res, err := raw.ReadResponse("GET")
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := res.ReadBody(100); string(body) != "hi" || len(res.Problems) == 0 || <-received != request {
		t.Errorf("body %q, problems %v", body, res.Problems)
	}
}
