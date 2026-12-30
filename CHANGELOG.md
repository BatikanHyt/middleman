# Changelog

Changes that matter to users of the library. Versions follow
[Semantic Versioning](https://semver.org). Before v1.0.0, a minor version can
change the API.

## Unreleased

The first release will contain:

- a forward and a reverse proxy for HTTP/1.0, HTTP/1.1 and HTTP/2
- HTTPS interception with your own certificate authority
- hooks for clients, tunnels, requests, responses and WebSocket messages
- the address, TLS details and timings of the server connection for hooks
- plugins, which are groups of hooks that anyone can publish; if one fails, its
  exchange fails, or goes on without it if you choose so, with an optional time
  limit, and is skipped for a while if it keeps failing
- HTTP/1 messages that pass byte for byte unless you change them
- malformed messages, refused unless you allow the problem, and raw requests for
  security testing
- limits for the size of heads and WebSocket messages and for slow clients and
  servers, which you can change or turn off

Changes since the first commits, for those who already use the library:

- `InterceptOrReject` is a new answer for `OnTunnel`. It closes a tunnel that cannot be
  intercepted, where `Intercept` passes it through.
- `Intercept` now recognises every request that the parser can read, also after an empty
  line, with a long first line or with an unusual method. Most malformed ones, also
  those without an HTTP version, get status 400 and no longer pass unseen. Only
  `InterceptOrReject` stops them all. A client that sends text without a line end now
  waits up to a second for the server.
- `Shutdown` no longer waits for a tunnel whose client has not sent anything.
- Only WebSocket upgrades reach a server: a request with several `Upgrade` values
  loses them all. A 101 response is refused with 502 unless its `Upgrade` header is
  the protocol that was asked for.
- A `Connection` header from a client can no longer make the next proxy drop the
  `X-Forwarded-*` headers of a reverse proxy.
- `Transport` keeps at most 256 idle HTTP/2 connections, and 32 for one server. When
  there are more, it closes the one that has been idle for longest, for HTTP/1 too.
- Many requests at once to an HTTP/2 server that allows only a few no longer wait for
  each other without end.
- `ca.Authority` refuses names of more than 253 characters.
- `Expect: 100-continue` also works in a list.
