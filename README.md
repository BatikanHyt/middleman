# middleman

[![Go Reference](https://pkg.go.dev/badge/github.com/batikanhyt/middleman.svg)](https://pkg.go.dev/github.com/batikanhyt/middleman)
[![Test](https://github.com/BatikanHyt/middleman/actions/workflows/test.yml/badge.svg)](https://github.com/BatikanHyt/middleman/actions/workflows/test.yml)

A Go library for building man-in-the-middle (MITM) proxies that inspect, change,
block and answer HTTP, HTTPS and WebSocket traffic. It is made for security tools,
debugging and testing.

- **Forward and reverse proxy** for HTTP/1.0, HTTP/1.1 and HTTP/2
- **HTTPS interception** with your own certificate authority
- **WebSocket** messages, and the raw bytes of other tunnels
- **Exact:** HTTP/1 messages pass byte for byte unless you change them
- **Streaming:** bodies are not kept in memory unless you ask for them
- **Malformed and raw requests** for security testing
- **No dependencies** outside the standard library

## Install

```
go get github.com/batikanhyt/middleman
```

There is no release yet. This installs the latest commit, and the API can still
change.

## Quick start

This proxy blocks one host and logs everything else:

```go
package main

import (
	"log"
	"strings"

	"github.com/batikanhyt/middleman/httpproxy"
	"github.com/batikanhyt/middleman/message"
)

func main() {
	p := httpproxy.New(httpproxy.Config{})

	p.OnRequest(func(ex *httpproxy.Exchange) error {
		// Clients may write ADS.example or ads.example. for the same host.
		host := strings.TrimSuffix(ex.Request.URL.Hostname(), ".")
		if strings.EqualFold(host, "ads.example") {
			ex.Response = message.NewResponse(403, "blocked\n")
		}
		return nil
	})
	p.OnComplete(func(ex *httpproxy.Exchange) {
		log.Println(ex.Request.Method, ex.Request.URL, ex.Response.StatusCode)
	})

	log.Fatal(p.ListenAndServe("127.0.0.1:8080"))
}
```

```
curl -x http://127.0.0.1:8080 http://example.com/
```

## HTTPS

Give the proxy a certificate authority that its clients trust:

```go
authority, err := ca.LoadOrCreate("ca.pem", "ca.key")
if err != nil {
	log.Fatal(err)
}
p := httpproxy.New(httpproxy.Config{CA: authority})
```

```
curl --cacert ca.pem -x http://127.0.0.1:8080 https://example.com/
```

Keep the key secret. Whoever has it can read the traffic of every client that
trusts the certificate.

Applications that pin certificates refuse to be intercepted. Return `PassThrough`
for them in `OnTunnel`.

Tunnels with other protocols are passed through without `OnRequest`. If clients could
use that to avoid your hooks, return `InterceptOrReject`, which closes such tunnels.

The proxy checks the certificates of servers. To accept a private authority, or to
send a client certificate, give it a `Transport` with other TLS settings:

```go
httpproxy.Config{CA: authority, Transport: &httpproxy.Transport{TLS: settings}}
```

## Hooks

An `Exchange` is one request and its response. All hooks of a request get the same
one, so a response hook can always look at the request.

| Hook | Runs | Can |
| --- | --- | --- |
| `OnClientConnect` | when a client connects | refuse it |
| `OnTunnel` | when a client opens a tunnel, as for HTTPS | intercept, pass through or reject it |
| `OnRequest` | before the request is sent | change it, or answer it by setting `Response` |
| `OnResponse` | before the response is sent to the client | change it |
| `OnWebSocketMessage` | for each message | change or drop it |
| `OnTunnelData` | for bytes of a tunnel that is passed through | change them |
| `OnTunnelError` | when a tunnel fails, as when a client rejects the certificate | log it |
| `OnError` | when an exchange fails | set another error response |
| `OnComplete` | when an exchange has ended | log it |
| `OnClientDisconnect` | when a client has left | clean up |

When the server has been contacted, `Server` has its address, TLS version and
certificates, and how long connecting took. `Started`, `Sent` and `Answered` show
where the rest of the time went:

```go
p.OnComplete(func(ex *httpproxy.Exchange) {
	if s := ex.Server; s != nil {
		log.Println(s.Addr, s.ConnectTime, s.Reused, ex.Answered.Sub(ex.Sent))
	}
})
```

A hook can be written in place, as above, or be a function with a name:
`p.OnRequest(blockAds)`.

Hooks of one exchange run one after the other, and may block. Different exchanges
run at the same time, so protect the data that hooks share. A panic in a hook is
logged and only ends its own exchange.

`Body` is a stream. `ReadBody` and `DecodedBody` read all of it, up to a limit, and
leave it in place for the next reader. A negative limit means no limit. `SetBody` replaces it.

`DecodedBody` can only decode gzip and deflate. Browsers also ask for `br` and `zstd`,
so change that before the request is sent:

```go
p.OnRequest(func(ex *httpproxy.Exchange) error {
	if ex.Request.Header.Has("Accept-Encoding") {
		ex.Request.Header.Set("Accept-Encoding", "gzip")
	}
	return nil
})
```

## Plugins

A plugin is a group of hooks in one Go type. Anyone can write one in their own
module, with its own dependencies, such as a database driver:

```go
type AddHeader struct{ Name, Value string }

func (a AddHeader) Register(p *httpproxy.Proxy) {
	p.OnResponse(func(ex *httpproxy.Exchange) error {
		ex.Response.Header.Set(a.Name, a.Value)
		return nil
	})
}
```

Add plugins before the proxy starts. Their hooks run in this order:

```go
p.Use(AddHeader{"X-Team", "blue"}, otherPlugin)
```

If a request hook sets `Response`, later request hooks are skipped. To log whole
exchanges, use `OnComplete`: it has the request, the response and any error.

Each plugin gets the message as the ones before it left it. If a plugin fails, its
exchange fails too, so that nothing passes a broken security check. Traffic can go
on without a plugin that is only nice to have:

```go
p.UseWith(httpproxy.PluginSettings{ContinueOnFailure: true}, accessLog)
```

Then a failure is logged, and what the plugin did to the message is undone. Other
[settings](https://pkg.go.dev/github.com/batikanhyt/middleman/httpproxy#PluginSettings)
limit how long a plugin may take, and skip one that keeps failing.

A plugin sees all traffic of the proxy, passwords included. Only use plugins that
you trust.

## Security testing

Malformed messages are refused, because two programs that read a message
differently can be tricked into mixing up requests. `Config.AllowProblems` lets the
[problems](https://pkg.go.dev/github.com/batikanhyt/middleman/message#Problem) that
you choose through, HTTP/1 byte for byte, and lists them in `Problems`:

```go
// One server sends lines that end without a carriage return.
httpproxy.Config{AllowProblems: []message.Problem{message.BareLF}}

// Security testing: allow everything.
httpproxy.Config{AllowProblems: message.AllProblems()}
```

To send exactly the bytes that you give it, use `Transport.SendRaw`.

## Timeouts and size limits

These limits keep a client or server from holding the proxy up or filling its
memory. You can change each of them, and a negative value turns it off.

| Setting | Default | Limits |
| --- | --- | --- |
| `Config.MaxHeadBytes` | 256 KB | the first line and all header fields of a request |
| `Config.MaxWebSocketMessage` | 32 MB | a message, if you use `OnWebSocketMessage` |
| `PluginSettings.MaxBodyCopy` | 8 MB | the copy of a body that a plugin reads, with `ContinueOnFailure` |
| `Config.HeadTimeout` | 30 s | receiving the head of a request, and a TLS handshake |
| `Config.IdleTimeout` | 90 s | the wait for the next request of a client |
| `Config.StallTimeout` | 5 min | how long a client may take no data, or send none in the middle of an upload |
| `Transport.MaxHeadBytes` | 256 KB | the first line and all header fields of a response |
| `Transport.DialTimeout` | 10 s | connecting to a server |
| `Transport.IdleTimeout` | 90 s | how long an unused connection to a server stays open |
| `Transport.ResponseTimeout` | 5 min | the wait for a response to start |
| `Transport.StallTimeout` | 5 min | how long a server may take no data |

Some things have no limit: the size of a streamed body, how long a server pauses
in the middle of a response, and how long a tunnel or WebSocket stays silent.

The proxy keeps up to 256 idle connections to servers for HTTP/1 and as many for
HTTP/2, and up to 32 of each for one server. You cannot change this.

To limit the number of clients, give `Serve` a listener such as
`netutil.LimitListener` from `golang.org/x/net`. To go through another proxy or
block addresses, set `Transport.Dial`.

Read [Running in production](docs/production.md) before other people can reach
your proxy.

## Packages

| Package | For |
| --- | --- |
| [httpproxy](https://pkg.go.dev/github.com/batikanhyt/middleman/httpproxy) | the proxy, its hooks and the transport to servers |
| [message](https://pkg.go.dev/github.com/batikanhyt/middleman/message) | requests, responses, headers and bodies |
| [ca](https://pkg.go.dev/github.com/batikanhyt/middleman/ca) | the certificate authority for HTTPS |
| [http1](https://pkg.go.dev/github.com/batikanhyt/middleman/http1) | reading and writing HTTP/1 without a proxy |

## Examples

| Example | Shows |
| --- | --- |
| [forward](examples/forward/main.go) | how to change and log plain HTTP |
| [intercept](examples/intercept/main.go) | how to look inside HTTPS |
| [reverse](examples/reverse/main.go) | how to stand in front of one server |
| [repeater](examples/repeater/main.go) | how to send a file as a raw request |
| [pause](examples/pause/main.go) | how to stop a request, edit it and send it on |
| [plugin](examples/plugin/main.go) | how to write and use a plugin |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the checks to run, and
[CHANGELOG.md](CHANGELOG.md) for what changed.

## Security

Only intercept traffic that you are authorized to intercept. To report a
vulnerability, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
