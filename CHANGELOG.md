# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- **Layer 2 (secure transport) implemented**:
  - `Vouch.TLS` now captures the full peer chain (leaf + intermediates) and
    supports mutual TLS (`:cert`/`:key`/`:certfile`/`:keyfile`).
  - `Vouch.Hostname` — RFC 6125 hostname verification (SAN/CN).
  - `Vouch.ChainValidation` — X.509 path validation to a trust anchor
    (`:trust_anchors` or CAStore).
  - `Vouch.Revocation` — CRL-based revocation (signature check + serial match),
    with explicit `:crl_der` and best-effort CDP fetch. OCSP + caching planned.
  - Adapters `Vouch.Checks.Transport.{Hostname,ChainValidation,Revocation}`.
  - Pipe API: `hostname_verified/2`, `chain_valid/2`, `revocation/2`.
  - Offline tests using generated CA/leaf/CRL fixtures and a loopback TLS server
    (chain capture + mTLS).

- **Layer 1 (reachability & health) complete**:
  - `Vouch.DNS` — hostname resolution with family selection and timeout.
  - `Vouch.HTTP` — HTTP(S) health checks (status, expected-status ranges) via Mint.
  - `Vouch.Retry` — exponential backoff with jitter and a `retry_on` predicate.
  - Adapters `Vouch.Checks.Reachability.{DNS,TCP,HTTPHealth}`, all retry-wrapped.
  - Pipe API: `Vouch.resolvable/2`, `Vouch.reachable/2`, `Vouch.http_healthy/2`.
  - Tests for DNS (localhost), TCP (local listener), HTTP (canned server), and
    retry/backoff — all offline and deterministic.

### Added (initial scaffold)
- Core framework: `Vouch.Context`, `Vouch.Check` behaviour, `Vouch.Chain` runner
  (short-circuiting, with `:telemetry` spans), `Vouch.Result`, `Vouch.Report`.
- `Vouch.Profile` `use`-macro DSL for reusable, named trust policies.
- Top-level API with pipe-friendly sugar (`connect/2`, `reachable/2`,
  `tls_handshake/2`, `pinning/2`, `report/1`).
- Functional cores: `Vouch.Reachability` (TCP), `Vouch.TLS` (handshake, peer
  chain), `Vouch.Pinning` (SPKI pinning — implemented and tested).
- Pipeline adapters for TCP reachability, TLS handshake, and pinning.
- `Vouch.Cache.OCSPCache` supervised GenServer skeleton.
- Tests for the chain runner, profile DSL, and pinning core.
