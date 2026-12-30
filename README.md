# public-ingress-golib

Go library for publishing paths at the public ingress (`public-ingress-goservice`)
and sharing the `public-ingress/1` control and status wire protocol across the
ingress, claiming services, and status askers (`qits-deployments`).

## Usage

1. Declare the `https` paths in the service's `.config/qits/endpoints.yml`. A
   claim is all or nothing, and a path counts only once approved and carried in
   the workload certificate.
2. Run `Serve` beside the service's own HTTP server, with its workload
   certificate:

   ```go
   workload := &trust.Workload{URL: trust.WorkloadURL(), Tokens: tokens}
   go workload.Run(ctx)
   go func() {
   	if err := publicingress.Serve(ctx, publicingress.Options{
   		Prefixes: []string{"/myapp/public"},
   		Handler:  publicHandler,
   		Workload: workload,
   		Version:  version,
   	}); err != nil {
   		log.Error("public ingress registration did not start", "error", err)
   	}
   }()
   ```

## Behaviour

- **Deployer variables**: `QITS_PUBLIC_ENDPOINT_HOST` (`<project>.public.<domain>`)
  and `QITS_PUBLIC_ENDPOINT_PORT` (`443` or `8443`). When both are unset,
  `Serve` logs one INFO line and returns `nil`. When only one is set or either
  is invalid, `Serve` returns an error immediately.
- **`QITS_PUBLIC_SESSION_HOST`** (optional): a name with the IPv4 addresses of
  the ingresses. While the public ingress moves to another node, two of them
  serve, and each routes only to the services registered at it. `Serve` looks
  the name up at its start and every 30 s and keeps one session at each
  address, two at most, on the port of `QITS_PUBLIC_ENDPOINT_PORT`:
  - Without the variable, or with `Options.Address` set, there is one session,
    dialled by the public host name, and no lookup. A value that is not a host
    name is logged as one WARN and then ignored.
  - While the name has never resolved, there is one session by the public host
    name. When it resolves, that session is kept if it is at one of the
    addresses.
  - When a later lookup fails, the last addresses stay. Only when no session
    holds a claim is the public host name dialled again.
  - An address that is gone is not dialled again; its session serves until that
    ingress ends it, which is logged at INFO. If the address comes back, that
    session is used again.
  - Of more than two addresses, those in use are kept, then the lowest are
    taken, with one WARN.
  - `Options.Resolver` replaces `net.DefaultResolver` for these lookups, for
    example in a test.
- **Session**: TLS 1.3 on the public port with ALPN `public-ingress/1`, verified
  against the system roots (or `Options.Roots`) and authenticated by the
  workload client certificate (never a platform bearer), followed by yamux with
  the service as the yamux client. The certificate must be that of
  `QITS_PUBLIC_ENDPOINT_HOST` (or `Options.ServerName`) at every address, never
  that of the session host. At most `MaxSessions` (2) live at one address and
  four over all; `MaxStreams` counts over all of them.
- **Control stream**: JSON lines (`claim`, `release`, `issuer-keys`, `ended`,
  `status`; `claimed`, `refused`, `goaway`, `revoked`, `status` answer).
  Status answers use `StatusMessage` so client-sent `Message` lines never
  unmarshal status fields.
- **Host forwarding**: `Handler` sees the host and port the client named in
  `Host` and `X-Forwarded-Host` when it matches the closed allowlist
  (`<project>.public.<domain>`, plus `public.qits.<domain>` for project `qits`,
  in lower case, with no port, `:443` stripped, or `:8443`). Any other `Host`
  becomes the deployer's host and port. Setting `Options.PublicHost` overrides
  this for every request.
- **Hostile-edge guard**: `guard.go` and `framelimit.go` enforce canonical
  paths inside claimed prefixes, strict header and cookie allowlisting (dropping
  `Authorization` and platform cookies), bounded header/body sizes, stream caps,
  timeouts, and yamux ping/reset/write limits.
- **Download-key issuers**: Pass `Options.Issuer` (`PublicKeys`, `Ended`, and
  `Issuer.End`). On each session, the ended backlog is sent before
  `issuer-keys` so a restarted ingress knows every ended key before verifying
  any key of the issuer. `End` reaches every session, so a used key is refused
  at both ingresses. They hear of it some milliseconds apart, and an ingress
  whose session is broken hears of it only with the backlog of its next
  session: until then it still accepts the key. So a download key must not be
  the only protection. `Ended` may be called for two sessions at once.
- **Reconnect and logging**: Transient drops of a claimed session log at INFO.
  Failed claim attempts log INFO once and escalate to WARN once after 90 s,
  resetting on recovery. With a session host this holds for each address, and
  the lines carry it as `address`. The 90 s go on when an address leaves the
  lookups and comes back within 10 minutes; the time between does not count.
- **Graceful shutdown**: On context cancellation, all sessions at the same time
  send `release`, keep accepting for `ReleaseGrace` (default 1 s), drain
  running requests up to `DrainTimeout` (default 20 s), and close.

## Module path

The module path is `qits.<QITS_DOMAIN>/public-ingress-golib`. The domain is
written in `go.mod` only (`modulepath_test.go` enforces this). This module
depends only on the Go standard library and `github.com/hashicorp/yamux`, with
zero dependency on `qits-integrations-golib`.
