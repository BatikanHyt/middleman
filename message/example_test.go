package message_test

import (
	"fmt"
	"log"

	"github.com/batikanhyt/middleman/message"
)

// Fields that are not changed keep their order, case and spacing.
func ExampleParseRequest() {
	req, err := message.ParseRequest("GET /search?q=go HTTP/1.1\r\n" +
		"host: example.com\r\n" +
		"X-Odd:   spaces\r\n" +
		"Cookie: session=1\r\n\r\n")
	if err != nil {
		log.Fatal(err)
	}
	req.Header.Del("Cookie")
	req.Header.Set("X-Team", "blue")

	head, err := req.AppendHead(nil, true)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%q", head)
	// Output: "GET /search?q=go HTTP/1.1\r\nhost: example.com\r\nX-Odd:   spaces\r\nX-Team: blue\r\n\r\n"
}

// Reading a body does not use it up. SetBody also corrects Content-Length.
func ExampleMessage_ReadBody() {
	res := message.NewResponse(200, "hello")
	body, err := res.ReadBody(1 << 20)
	if err != nil {
		log.Fatal(err)
	}
	res.SetBody(append([]byte("well, "), body...))

	body, _ = res.ReadBody(1 << 20)
	fmt.Println(string(body), res.Header.Get("Content-Length"))
	// Output: well, hello 11
}
