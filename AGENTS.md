# AGENTS.md: public-ingress-golib

The Go client and wire-protocol library for the public ingress
(`public-ingress-goservice`). Read `README.md` for what it does; this file is
the rules for changing it.

## Build

    go vet ./... && go test -race ./...

The `go` directive in `go.mod` follows the platform's ci-slot Go: raise it
when the ci-slot image moves, never above it.

## Rules

- **Zero dependency on `qits-integrations-golib`.** This library is a leaf
  module in project `public`, depending only on the Go standard library and
  `github.com/hashicorp/yamux`. Consumers pass `*trust.Workload` via the
  one-method `Workload` interface. Never introduce a dependency cycle back to
  `qits-integrations-golib`.
- **The domain is written once**, in the `go.mod` module line.
  `modulepath_test.go` fails on any other occurrence, docs included.
- **Control and status frames stay separate.** `Message` decodes control lines
  sent by claiming services; `StatusMessage` encodes and decodes `status`
  answers. Never merge status fields into `Message`.
- **Treat the ingress as hostile.** Never weaken the path canonicalization,
  header allowlist, cookie rebuilding, body/header/stream bounds, or yamux
  frame limiter in `guard.go` and `framelimit.go`. No negative option value
  may disable a bound.
- **Ended backlog before `issuer-keys`.** On every session, an issuer must
  finish sending its ended-key backlog before sending `issuer-keys`, and wait
  with backoff if `Ended` fails.
- **No internal registration address.** Registration dials the public host over
  TLS 1.3 with ALPN `public-ingress/1` and the workload certificate; no
  bearer token ever goes to the ingress.
