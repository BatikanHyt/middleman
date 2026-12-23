# middleman

A Go library for building proxies that see, change, block and answer traffic. It is for security tools, debugging and testing. It is a library only: no user interface, no traffic storage.

Users come first in the README, contributors in [CONTRIBUTING.md](CONTRIBUTING.md). This file has only what those two don't say.

## Commands

- One test while you work: `go test ./http1 -run TestName`
- Before a commit: `golangci-lint run --fix ./...` and `go test ./...`
- After changing how messages are read, in `http1` or `message`: also the fuzz tests, see CONTRIBUTING.md

## Easy to get wrong

- An HTTP/1 message keeps its exact bytes, except for what a hook changes and what the proxy must change, such as the request line, `Host` and proxy credentials. Don't replace the engine with `net/http`, which cleans messages.
- Malformed messages are refused by default, because they allow request smuggling. Those in `AllowProblems` pass and are listed in `Problems`. Don't clean them up, and never loosen the default. A connection that carried one is never used again.
- A request hook that fails must block the request, unless the user chose `ContinueOnFailure` for its plugin. Never change that default.
- Input from the network must never cause a panic.
- Every wait for a client or server needs a time limit, and everything kept in memory for them needs a size limit. If something may be unlimited, say so in its doc comment.
- The library's own log messages never contain headers or bodies, because those hold passwords and session cookies. What users log in their hooks is up to them.
- Standard library only, in tests too. Something that needs a dependency becomes its own module. No `unsafe`.

## Where new code goes

- No Go files in the root and no `pkg/`. Helpers that users don't need go in `internal/`.
- A new protocol gets its own package beside `httpproxy/`.

## Tests

- Each test catches a bug you can name in one sentence. Skip tests that repeat another one or only raise coverage.
- Don't sleep to wait for something.

## Writing

- Code should be clear at first read. Comments say why, and only where needed. Every exported name has a doc comment.
- The README covers only what users need. Changes that users will notice go in `CHANGELOG.md`.
- Code, comments and docs don't mention plans, tasks or reviews.

## Commits

- One-line Conventional Commits. Split a big feature into a few clear commits, and combine small related changes.
- No private or unrelated content.
