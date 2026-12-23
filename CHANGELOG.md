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
