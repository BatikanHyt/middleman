package httpproxy_test

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/batikanhyt/middleman/httpproxy"
	"github.com/batikanhyt/middleman/message"
)

// A hook that sets Response answers the request itself, so the server is never
// contacted.
func Example() {
	p := httpproxy.New(httpproxy.Config{})
	defer p.Close()
	p.OnRequest(func(ex *httpproxy.Exchange) error {
		// Clients may write ADS.example or ads.example. for the same host.
		host := strings.TrimSuffix(ex.Request.URL.Hostname(), ".")
		if strings.EqualFold(host, "ads.example") {
			ex.Response = message.NewResponse(403, "blocked")
		}
		return nil
	})

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	go p.Serve(listener)

	// Clients use the proxy by its address, as a browser would.
	address := &url.URL{Scheme: "http", Host: listener.Addr().String()}
	client := http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(address)}}
	res, err := client.Get("http://ADS.example./banner")
	if err != nil {
		log.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	fmt.Println(res.StatusCode, string(body))
	// Output: 403 blocked
}
