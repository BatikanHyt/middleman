package http1_test

import (
	"fmt"
	"strings"

	"github.com/batikanhyt/middleman/http1"
	"github.com/batikanhyt/middleman/message"
)

// With two different lengths, two programs can disagree about where the request
// ends. A Reader refuses that, or lists it if it is allowed.
func ExampleReader() {
	const input = "POST / HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"Content-Length: 5\r\n" +
		"Content-Length: 6\r\n\r\n" +
		"hello!"

	_, err := http1.NewReader(strings.NewReader(input), http1.Options{}).ReadRequest()
	fmt.Println(err)

	allowed := []message.Problem{message.ConflictingLength}
	reader := http1.NewReader(strings.NewReader(input), http1.Options{AllowProblems: allowed})
	req, err := reader.ReadRequest()
	fmt.Println(req.Problems, err)
	// Output:
	// http1: malformed message: conflicting body length
	// [conflicting body length] <nil>
}
