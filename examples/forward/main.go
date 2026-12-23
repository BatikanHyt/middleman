// Forward is a proxy that prints every exchange. Try it with
//
//	curl -x http://127.0.0.1:8080 http://example.com/
package main

import (
	"log"
	"time"

	"github.com/batikanhyt/middleman/httpproxy"
)

func main() {
	p := httpproxy.New(httpproxy.Config{})
	p.OnRequest(addHeader)
	p.OnComplete(logExchange)
	log.Println("listening on 127.0.0.1:8080")
	log.Fatal(p.ListenAndServe("127.0.0.1:8080"))
}

func addHeader(ex *httpproxy.Exchange) error {
	ex.Request.Header.Set("X-Proxied", "yes")
	return nil
}

func logExchange(ex *httpproxy.Exchange) {
	took := time.Since(ex.Started).Round(time.Millisecond)
	log.Println(ex.ID, ex.Request.Method, ex.Request.URL, ex.Response.StatusCode, took)
}
