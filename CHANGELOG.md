# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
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
