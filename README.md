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
- **Session**: TLS 1.3 on the public port with ALPN `public-ingress/1`, verified
  against the system roots (or `Options.Roots`) and authenticated by the
  workload client certificate (never a platform bearer), followed by yamux with
  the service as the yamux client.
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
  any key of the issuer.
- **Reconnect and logging**: Transient drops of a claimed session log at INFO.
  Failed claim attempts log INFO once and escalate to WARN once after 90 s,
  resetting on recovery.
- **Graceful shutdown**: On context cancellation, each session sends `release`,
  keeps accepting for `ReleaseGrace` (default 1 s), drains running requests up
  to `DrainTimeout` (default 20 s), and closes.

## Module path

The module path is `qits.<QITS_DOMAIN>/public-ingress-golib`. The domain is
written in `go.mod` only (`modulepath_test.go` enforces this). This module
depends only on the Go standard library and `github.com/hashicorp/yamux`, with
zero dependency on `qits-integrations-golib`.
