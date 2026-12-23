package httpproxy_test

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"syscall"

	"github.com/batikanhyt/middleman/httpproxy"
	"github.com/batikanhyt/middleman/message"
)

// This Transport refuses private and local addresses. Control runs after the name
// has been looked up, so a public name with a private address is refused too.
func ExampleTransport_publicOnly() {
	dialer := net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
		target, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		ip := target.Addr().Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return fmt.Errorf("%s is not public", ip)
		}
		return nil
	}}
	transport := &httpproxy.Transport{
		Dial: func(ctx context.Context, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", address)
		},
	}
	p := httpproxy.New(httpproxy.Config{Transport: transport})
	defer p.Close()

	// The proxy sends its requests like this:
	req, err := message.ParseRequest("GET http://127.0.0.1:6379/ HTTP/1.1\r\nHost: 127.0.0.1:6379\r\n\r\n")
	if err != nil {
		log.Fatal(err)
	}
	_, err = transport.RoundTrip(context.Background(), req)
	fmt.Println(err)
	// Output: dial tcp 127.0.0.1:6379: 127.0.0.1 is not public
}
