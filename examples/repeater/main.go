// Repeater sends a file as it is and prints the response as it is, even if both
// are malformed. Only use it on servers that you may test. Try it with
//
//	printf 'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n' > request.txt
//	go run ./examples/repeater https://example.com request.txt
package main

import (
	"context"
	"io"
	"log"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/batikanhyt/middleman/httpproxy"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: repeater URL FILE")
	}
	if err := repeat(os.Args[1], os.Args[2]); err != nil {
		log.Fatal(err)
	}
}

func repeat(target, file string) error {
	u, err := url.Parse(target)
	if err != nil {
		return err
	}
	request, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	conn, err := new(httpproxy.Transport).SendRaw(ctx, u, request)
	if err != nil {
		return err
	}
	defer conn.Close()
	method, _, _ := strings.Cut(string(request), " ")
	res, err := conn.ReadResponse(method)
	if err != nil {
		return err
	}
	io.WriteString(os.Stdout, res.Raw())
	if len(res.Problems) > 0 {
		log.Println("problems:", res.Problems)
	}
	if res.Body != nil {
		_, err = io.Copy(os.Stdout, res.Body)
	}
	return err
}
