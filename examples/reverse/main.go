// Reverse is a reverse proxy for one server. Try it with
//
//	go run ./examples/reverse https://example.com
//	curl http://127.0.0.1:8080/
package main

import (
	"log"
	"net/url"
	"os"

	"github.com/batikanhyt/middleman/httpproxy"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: reverse URL")
	}
	target, err := url.Parse(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	p := httpproxy.New(httpproxy.Config{
		Reverse: &httpproxy.Reverse{Target: target, SetForwarded: true},
	})
	p.OnComplete(func(ex *httpproxy.Exchange) {
		log.Println(ex.Conn.RemoteAddr, ex.Request.Method, ex.Request.URL, ex.Response.StatusCode)
	})
	log.Println("listening on 127.0.0.1:8080")
	log.Fatal(p.ListenAndServe("127.0.0.1:8080"))
}
