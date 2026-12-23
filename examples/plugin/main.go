// Plugin is a proxy with a plugin that adds a header to every response. Try it
// with
//
//	curl -i -x http://127.0.0.1:8080 http://example.com/
package main

import (
	"log"

	"github.com/batikanhyt/middleman/httpproxy"
)

// AddHeader is the plugin. To share it, put it in a module of its own.
type AddHeader struct{ Name, Value string }

// Register implements httpproxy.Plugin.
func (a AddHeader) Register(p *httpproxy.Proxy) {
	p.OnResponse(func(ex *httpproxy.Exchange) error {
		ex.Response.Header.Set(a.Name, a.Value)
		return nil
	})
}

func main() {
	p := httpproxy.New(httpproxy.Config{})
	p.Use(AddHeader{Name: "X-Proxied-By", Value: "middleman"})
	log.Println("listening on 127.0.0.1:8080")
	log.Fatal(p.ListenAndServe("127.0.0.1:8080"))
}
