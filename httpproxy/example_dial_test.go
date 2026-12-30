package httpproxy_test

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"syscall"

	"github.com/batikanhyt/middleman/httpproxy"
	"github.com/batikanhyt/middleman/message"
)

// notPublic has the ranges that netip does not know about: addresses for carriers,
// tests, documentation and future use, and IPv6 ranges that can hold an IPv4
// address, which may be private.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carriers, and some clouds and VPNs
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), // with Teredo
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), // 6to4
	netip.MustParsePrefix("3fff::/20"),
}

// publicIPv6 is all that is given out so far. It leaves out 64:ff9b::/96, so a
// network that reaches IPv4 through NAT64 must check the address inside instead.
var publicIPv6 = netip.MustParsePrefix("2000::/3")

func isPublic(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && (ip.Is4() || publicIPv6.Contains(ip)) &&
		!slices.ContainsFunc(notPublic, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// This Transport refuses private and local addresses. Control runs after the name
// has been looked up, so a public name with a private address is refused too. It does
// not cover addresses in public ranges that a cloud platform uses inside, such as
// 168.63.129.16 in Azure.
func ExampleTransport_publicOnly() {
	dialer := net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
		target, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		// Without the zone, because a Prefix contains no address that has one.
		ip := target.Addr().Unmap().WithZone("")
		if !isPublic(ip) {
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
	for _, address := range []string{"127.0.0.1:6379", "100.64.0.1:80"} {
		req, err := message.ParseRequest("GET http://" + address + "/ HTTP/1.1\r\nHost: " + address + "\r\n\r\n")
		if err != nil {
			log.Fatal(err)
		}
		_, err = transport.RoundTrip(context.Background(), req)
		fmt.Println(err)
	}
	// Output:
	// dial tcp 127.0.0.1:6379: 127.0.0.1 is not public
	// dial tcp 100.64.0.1:80: 100.64.0.1 is not public
}
