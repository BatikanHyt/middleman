// Intercept is a proxy that looks inside HTTPS. The first run creates ca.pem and
// ca.key in the current directory. Try it with
//
//	curl --cacert ca.pem -x http://127.0.0.1:8080 https://example.com/
//
// Browsers need ca.pem as a trusted authority. Keep ca.key secret: whoever has
// it can read the traffic of everyone who trusts ca.pem.
package main

import (
	"log"
	"strings"

	"github.com/batikanhyt/middleman/ca"
	"github.com/batikanhyt/middleman/httpproxy"
	"github.com/batikanhyt/middleman/message"
)

func main() {
	authority, err := ca.LoadOrCreate("ca.pem", "ca.key")
	if err != nil {
		log.Fatal(err)
	}
	p := httpproxy.New(httpproxy.Config{CA: authority})

	// Leave these hosts alone.
	p.OnTunnel(func(t *httpproxy.Tunnel) httpproxy.Action {
		if strings.HasSuffix(strings.ToLower(t.Host), ".bank.example:443") {
			return httpproxy.PassThrough
		}
		return httpproxy.Default
	})
	// Answer without contacting the server, or change the request.
	p.OnRequest(func(ex *httpproxy.Exchange) error {
		// Clients may write ADS.example or ads.example. for the same host.
		host := strings.TrimSuffix(ex.Request.URL.Hostname(), ".")
		if strings.EqualFold(host, "ads.example") {
			ex.Response = message.NewResponse(403, "blocked\n")
		}
		if ex.Request.Header.Has("Accept-Encoding") {
			ex.Request.Header.Set("Accept-Encoding", "gzip") // DecodedBody cannot decode br and zstd
		}
		return nil
	})
	// Read and change a response.
	p.OnResponse(func(ex *httpproxy.Exchange) error {
		if !strings.HasPrefix(ex.Response.Header.Get("Content-Type"), "text/html") {
			return nil // other bodies stream through without being kept in memory
		}
		page, err := ex.Response.DecodedBody(10 << 20)
		if err != nil {
			return err
		}
		ex.Response.Header.Del("Content-Encoding")
		ex.Response.SetBody([]byte(strings.ReplaceAll(string(page), "Example", "Intercepted")))
		return nil
	})
	p.OnComplete(func(ex *httpproxy.Exchange) {
		log.Println(ex.Request.Method, ex.Request.URL, ex.Response.StatusCode, ex.Err)
	})
	log.Println("listening on 127.0.0.1:8080")
	log.Fatal(p.ListenAndServe("127.0.0.1:8080"))
}
