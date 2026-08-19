# Vouch

[![Hex.pm](https://img.shields.io/badge/hex-vouch-purple.svg)](https://hex.pm/packages/vouch)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**A composable chain of trustworthy-connection checks for Elixir & the BEAM.**

Most tooling stops at the TLS handshake. Vouch lets you assemble a complete
*string* of trust checks — reachability, secure transport, and data integrity —
that halts the moment trust breaks, and tells you exactly which link failed.

> ⚠️ **Status: pre-release (v0.1.0).** Layers 1–3 are implemented with offline
> tests: reachability & health, secure transport / PKI, and data integrity &
> attestation. Revocation covers both CRL and OCSP (with `nextUpdate`-honoring
> response caching); over-the-network CRL/OCSP auto-fetch remains best-effort —
> see the [Roadmap](#roadmap).

> **Scope:** the near-term focus is *trust-checking*. Pure network diagnostics
> (latency, traceroute, DNS-record inspection) are a deliberate later phase — see
> the [Roadmap](ROADMAP.md).

## Why

No language ecosystem ships a single, composable library that chains all the
layers of connection trust — they exist only as disconnected, single-purpose
tools. Elixir has strong primitives (`:ssl`, `:public_key`, `x509`, `castore`)
but no composable trust layer, and a proven appetite for TLS-trust tooling.
Vouch fills that gap.

It's built for *other developers* to pull into their own code: cherry-pick a
single core (`Vouch.TLS`, `Vouch.Pinning`, `Vouch.OCSP`) as easily as you run the
full pipeline. Cores return tagged tuples and are usable and testable on their
own — no pipeline required.

## The four layers

1. **Reachability & health** — DNS, TCP/port reachability, HTTP(S) health, retry/backoff, timeouts
2. **Secure transport** — TLS handshake, X.509 chain validation, pinning, OCSP/CRL revocation, hostname verification, mTLS
3. **Data integrity & attestation** — payload signatures/hashes (RFC 9421), schema validation, provenance, remote attestation
4. **Composability** — the above assembled as a dev-defined chain of checks

## Installation

```elixir
def deps do
  [{:vouch, "~> 0.1"}]
end
```

## Usage

Every capability works three ways — pick the altitude you need.

### 1. A single check, standalone

```elixir
{:ok, chain} = Vouch.TLS.peer_chain("example.com", 443)
Vouch.Pinning.verify(chain, spki: "sha256//abc...")
#=> :ok
```

### 2. A hand-rolled subset with `with`

```elixir
with {:ok, chain} <- Vouch.TLS.peer_chain("example.com", 443),
     :ok          <- Vouch.Pinning.verify(chain, spki: "sha256//abc...") do
  :trusted
else
  error -> {:untrusted, error}
end
```

### 3. The full managed pipeline

```elixir
"example.com"
|> Vouch.connect(port: 443)
|> Vouch.resolvable()
|> Vouch.reachable()
|> Vouch.http_healthy(path: "/health")
|> Vouch.tls_handshake()
|> Vouch.pinning(spki: "sha256//abc...")
|> Vouch.ocsp()                                  # not revoked (OCSP, cached)
|> Vouch.report()
#=> %Vouch.Report{verdict: :trusted, results: [...]}
```

### Revocation: CRL or OCSP, standalone or cached

Both revocation cores work on a captured peer chain on their own. OCSP responses
are validated end to end (signature, `CertID` match, time window) and cached
until their `nextUpdate` by a supervised GenServer:

```elixir
{:ok, chain} = Vouch.TLS.peer_chain("example.com", 443)

Vouch.Revocation.check(chain, crl_der: crl)          #=> {:ok, :good} | {:error, :revoked}
Vouch.OCSP.check(chain, ocsp_response_der: stapled)  #=> {:ok, %{status: :good}} | {:error, :revoked}
Vouch.Cache.OCSPCache.status(chain)                  #=> :good | :revoked | :unknown
```

### Layer 3: verifying the payload, not just the pipe

Once bytes arrive, attach the response and keep the chain going — payload
integrity, message signatures, shape, and attestation are just more links.

```elixir
"api.example.com"
|> Vouch.connect(port: 443)
|> Vouch.tls_handshake()
|> Vouch.with_response(%{status: 200, headers: resp_headers, body: resp_body})
|> Vouch.content_digest()                       # body matches Content-Digest
|> Vouch.message_signature(key: pubkey)         # RFC 9421 signature verifies
|> Vouch.schema_valid(schema: %{"id" => :integer, "name" => :string})
|> Vouch.report()
```

Each core is equally usable on its own:

```elixir
Vouch.Digest.verify(body, "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:")
Vouch.Signature.verify(message, key: pubkey)
Vouch.Schema.validate(decoded, %{"id" => :integer})
Vouch.Attestation.verify(evidence, verifier: MyApp.NitroVerifier)
```

### A reusable trust profile

```elixir
defmodule MyApp.BankTrust do
  use Vouch.Profile

  check Vouch.Checks.Reachability.TCP, timeout: 2_000
  check Vouch.Checks.Transport.TLSHandshake
  check Vouch.Checks.Transport.Pinning, spki: "sha256//abc..."
end

MyApp.BankTrust.verify("api.bank.example.com", port: 443)
```

## The return contract

Every core follows one rule so you can cherry-pick any of them and know what
you'll get back:

- **Success** is `:ok` or `{:ok, info}`.
- **Failure** is always `{:error, %Vouch.Error{}}`.

A `Vouch.Error` carries a stable `reason` atom you can match on, a human
`message`, a `remediation` hint, and structured `meta`:

```elixir
case Vouch.Pinning.verify(chain, spki: pin) do
  :ok ->
    :trusted

  {:error, %Vouch.Error{reason: :no_pin_match}} ->
    rotate_pins()

  {:error, %Vouch.Error{} = err} ->
    Logger.warning(Exception.message(err))   # + err.remediation
end
```

Reason codes are documented in one place — `Vouch.Reason` (`describe/1`,
`remediation/1`, `all/0`). In the pipeline the same data rides along on each
result, so `report.failed.reason` and `report.failed.remediation` are just as
matchable and actionable. Time-sensitive checks take a `:now` option (via
`Vouch.Clock`) for deterministic tests.

## Architecture

Vouch is "Plug, but for connection trust." Two layers per check:

- **Functional core** (e.g. `Vouch.Pinning`) — plain functions, plain inputs,
  tagged-tuple outputs. No pipeline knowledge. Usable and testable in isolation.
- **Pipeline adapter** (e.g. `Vouch.Checks.Transport.Pinning`) — implements the
  `Vouch.Check` behaviour, pulls from `Vouch.Context`, calls the core, folds the
  result back via `Context.pass/2` / `Context.halt/2`. Translation only — no logic.

The `Vouch.Chain` runner threads an immutable `Vouch.Context` through the steps
with `Enum.reduce_while/3`, short-circuiting at the first `:error`. Stateful
concerns (OCSP/CRL caching) live in supervised GenServers under
`Vouch.Application`.

```
Vouch                     top-level API + pipe sugar
├── Vouch.Context         immutable token threaded through the chain
├── Vouch.Check           behaviour every adapter implements
├── Vouch.Chain           short-circuiting runner (+ :telemetry spans)
├── Vouch.Result/Report   structured per-check + overall verdicts
├── Vouch.Error/Reason    uniform error struct + versioned reason catalog
├── Vouch.Clock           injectable "now" for deterministic time checks
├── Vouch.Profile         `use`-macro DSL for named, reusable policies
├── functional cores (standalone): Vouch.{DNS,Reachability,HTTP,Retry,
│     TLS,Pinning,Hostname,ChainValidation,Revocation,OCSP,
│     Digest,Signature,Schema,Attestation}
├── Vouch.Checks.*        pipeline adapters (thin)
└── Vouch.Cache.*         supervised OCSP/CRL caches
```

## Telemetry

Each check emits `[:vouch, :check, :start | :stop | :exception]` with
`%{check:, host:, port:, halted?:}` metadata — attach handlers to feed your
existing dashboards.

## Development

```bash
mix deps.get
mix test                 # unit tests (network tests excluded by default)
mix test --include network
mix format
```

## Roadmap

See [ROADMAP.md](ROADMAP.md) for the current implementation status of every
check and the planned feature work.

## License

MIT © Ben Safigan
