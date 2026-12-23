# Contributing

You need Go and [golangci-lint](https://golangci-lint.run/docs/welcome/install/)
2.16 or later. Turn on the checks once after cloning:

```
git config core.hooksPath .githooks
```

- Each commit formats the Go code with gofumpt, fixes what the linter can fix,
  and stops if something is left.
- Each push runs the same checks as CI first, except the race detector.

To run the checks by hand:

```
golangci-lint run --fix ./...
go test ./...
```

The parser has fuzz tests. Run one after changing the `http1` package:

```
go test ./http1 -run '^$' -fuzz '^FuzzRequestRoundTrip$' -fuzztime 60s
```

If it finds a failure, commit the file it writes to `http1/testdata/fuzz` together
with the fix.
