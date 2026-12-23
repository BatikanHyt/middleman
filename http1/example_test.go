package http1_test

import (
	"fmt"
	"strings"

	"github.com/batikanhyt/middleman/http1"
)

// With two different lengths, two programs can disagree about where the request
// ends. A Reader refuses that, or lists it if AllowMalformed is set.
func ExampleReader() {
	const input = "POST / HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"Content-Length: 5\r\n" +
		"Content-Length: 6\r\n\r\n" +
		"hello!"

	_, err := http1.NewReader(strings.NewReader(input), http1.Options{}).ReadRequest()
	fmt.Println(err)

	reader := http1.NewReader(strings.NewReader(input), http1.Options{AllowMalformed: true})
	req, err := reader.ReadRequest()
	fmt.Println(req.Problems, err)
	// Output:
	// http1: malformed message: conflicting body length
	// [conflicting body length] <nil>
}
