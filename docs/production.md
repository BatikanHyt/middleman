# Running in production

The defaults are safe for one person on one computer. Read this page before other
people or the internet can reach your proxy.

## Who may use it

- Listen on `127.0.0.1` if only local programs need the proxy.
- An open forward proxy is found and abused quickly. Set `Config.Authenticate`,
  for example to `httpproxy.BasicAuth`, or limit access with a firewall.
- Clients send the proxy password unencrypted. On a network that you do not
  trust, give `Serve` a listener from `tls.NewListener`.
- Guesses of the password are not limited. Use a long random one.

## Where it may connect

A forward proxy reaches everything that its computer can reach, such as a
database on `localhost` or the login data of a cloud server at `169.254.169.254`.
To block that, check the address in `Transport.Dial`. This
[example](https://pkg.go.dev/github.com/batikanhyt/middleman/httpproxy#example-Transport-PublicOnly)
does it after the name has been looked up, so a public name that points to a
private address is blocked too. It also covers ranges that are neither private nor
public, such as `100.64.0.0/10`.

A hook that allows or blocks hosts must cover three places:

- `OnTunnel`, or traffic that is passed through is never checked
- `Request.URL`, which decides where the request goes
- the `Host` header, which can name another site on the same server

The proxy leaves the spelling of a host as the client sent it. `EXAMPLE.com` and
`example.com.` are the same host as `example.com`, so ignore case and remove one
final dot before you compare. In `Tunnel.Host` and `Host`, first split off the port.

Two things get past such a hook unless you act:

- An intercepted tunnel that has neither TLS nor an HTTP/1 request is passed through,
  and so is one whose client does not send a whole request line within a second.
  Only `OnTunnelData` sees that traffic. If clients may try to avoid your hooks, return `InterceptOrReject` in
  `OnTunnel`. Protocols in which the server speaks first then stop working.
- In TLS, a client can ask for another server name than the host of its tunnel.
  `OnTunnel` and `OnRequest` cannot see that name. The server gets it before
  `OnRequest` runs, or with `Config.LazyConnect` together with the first request.
  From `OnResponse` on, it is in `Exchange.Server.TLS.ServerName`. If a server has sites that
  clients must not reach, block its address or check in the server.

## As a reverse proxy

- Serve HTTPS, and let clients use HTTP/2:

  ```go
  listener, err := net.Listen("tcp", ":443")
  if err != nil {
  	log.Fatal(err)
  }
  log.Fatal(p.Serve(tls.NewListener(listener, &tls.Config{
  	Certificates: []tls.Certificate{certificate},
  	NextProtos:   []string{"h2", "http/1.1"},
  })))
  ```

- `X-Forwarded-*` and `Forwarded` headers from clients are removed. If your server
  trusts another one, such as `X-Real-IP`, remove it in `OnRequest`.
- If your hook adds such a header itself, a client can still name it in `Connection`,
  and a proxy behind this one then drops it. Remove that name from `Connection` too.
- The path in `Reverse.Target` is not a wall. `/../admin` is sent on as it is, and
  your server may resolve it. Check paths in the server.

## Limits

- The [timeouts and size limits](../README.md#timeouts-and-size-limits) are on by
  default. Lower them if you know your traffic, and do not turn them off when
  strangers can reach the proxy.
- Limit the number of clients with `netutil.LimitListener`. Each client also needs
  an open file, and most need a second one for the server. Raise `ulimit -n` for
  many clients.
- `ReadBody` and `DecodedBody` hold a body in memory. Pass a limit that fits the
  number of requests at the same time.
- With `PluginSettings.ContinueOnFailure`, what the plugin reads of a body is held
  in memory once more until its hook ends, up to `MaxBodyCopy`.
- With an `OnWebSocketMessage` hook, a message is held in memory until it is
  complete. Messages over `Config.MaxWebSocketMessage` end the connection.
- An open WebSocket or tunnel may stay silent for as long as it likes.

## Keep it healthy

- Build with the latest Go release and rebuild when a new one comes out. TLS and
  HTTP/2 come from Go, so their security fixes do too.
- If a plugin uses a database or another server, set `PluginSettings.Timeout`, and
  give `Exchange.Context` to every call. If traffic may go on without the plugin,
  also set `ContinueOnFailure` and `SkipAfter`.
- Set `Config.Logger`. It gets failures, but never headers or bodies.
- On exit, let the active requests finish:

  ```go
  ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
  defer cancel()
  if err := p.Shutdown(ctx); err != nil {
  	p.Close()
  }
  ```

## If you intercept HTTPS

- Create a certificate authority for each installation. Never ship one key to
  several users.
- Whoever has the key can read the traffic of every client that trusts it. Keep
  the file away from backups and repositories, and stop trusting the certificate
  when you are done.
- Keep the certificate checks for servers on. The client cannot see a bad server
  certificate, because it only sees yours.
- Logs of requests contain passwords and session cookies. Protect them, or remove
  those fields first.
