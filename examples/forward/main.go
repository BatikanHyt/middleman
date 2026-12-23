// Forward is a proxy that prints every exchange. Try it with
//
//	curl -x http://127.0.0.1:8080 http://example.com/
package main

import (
	"log"
	"time"

	"github.com/batikanhyt/middleman"
)

func main() {
	p := middleman.New(middleman.Config{})
	p.OnRequest(func(ex *middleman.Exchange) error {
		ex.Request.Header.Set("X-Proxied", "yes")
		return nil
	})
	p.OnComplete(func(ex *middleman.Exchange) {
		took := time.Since(ex.Started).Round(time.Millisecond)
		log.Println(ex.ID, ex.Request.Method, ex.Request.URL, ex.Response.StatusCode, took)
	})
	log.Println("listening on 127.0.0.1:8080")
	log.Fatal(p.ListenAndServe("127.0.0.1:8080"))
}
