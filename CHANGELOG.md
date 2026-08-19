# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- **Tier 0: uniform return contract, stable reason codes & clock injection**:
  - `Vouch.Error` — the single error struct every core returns on failure
    (`{:error, %Vouch.Error{}}`), carrying a stable `reason` atom, human
    `message`, `remediation` hint, `check`, and structured `meta`. Also an
    `Exception`, so it can be raised or passed to `Exception.message/1`.
  - `Vouch.Reason` — the versioned catalog of every reason code, with
    `describe/1`, `remediation/1`, `known?/1`, and `all/0`. Reason atoms are the
    stable contract; the strings are advisory.
  - `Vouch.Result` gained `reason` and `remediation` fields plus
    `Result.from_error/3`, so a pipeline failure is as matchable and actionable
    as a standalone core call (`report.failed.reason` / `.remediation`).
  - `Vouch.Clock.now/1` centralizes "now"; time-sensitive checks accept `:now`
    for deterministic, reproducible results.
  - Every functional core (Layers 1–3) and pipeline adapter migrated to the
    contract. **Success shapes are unchanged** (`:ok` / `{:ok, info}`); only the
    error side is standardized. A pluggable attestation verifier's own
    `{:error, reason}` still passes through verbatim.

### Added (prior unreleased work)
- **OCSP revocation with response caching (Layer 2)**:
  - `Vouch.OCSP` — RFC 6960 client: builds OCSP requests, verifies signed
    responses end to end (successful status, `BasicOCSPResponse` signature
    against the issuer *or* an issuer-signed id-kp-OCSPSigning delegate, `CertID`
    match, and `thisUpdate`/`nextUpdate` time window), extracts responder URLs
    from the leaf's AIA extension, and best-effort fetches over HTTP.
  - `Vouch.Cache.OCSPCache` — the skeleton is now a real ETS-backed, supervised
    cache keyed by issuer+serial that honors each response's `nextUpdate` TTL,
    sweeps expired rows, and does not cache inconclusive (`:unknown`) results.
  - Adapter `Vouch.Checks.Transport.OCSP` and pipe API `Vouch.ocsp/2` (routes
    through the cache by default; `soft_fail: true` by default, but a revoked
    cert always halts).
  - Offline tests using generated, CA-signed OCSP responses (good/revoked,
    expired/not-yet-valid, wrong signer, `CertID` mismatch, delegated responder)
    plus cache TTL/negative-caching behavior.

- **Layer 3 (data integrity & attestation) implemented**:
  - `Vouch.Digest` — `Content-Digest` payload integrity (RFC 9530), compute and
    verify over SHA-256/SHA-512.
  - `Vouch.Signature` — HTTP Message Signatures (RFC 9421): byte-exact signature
    base construction plus verify/sign for ed25519, ecdsa-p256-sha256,
    ecdsa-p384-sha384, rsa-pss-sha512, rsa-v1_5-sha256, and hmac-sha256.
  - `Vouch.Schema` — dependency-free structural validation of a decoded body.
  - `Vouch.Attestation` — pluggable remote-attestation hook with a
    `Vouch.Attestation.Verifier` behaviour.
  - Adapters `Vouch.Checks.Integrity.{Digest,Signature,Schema,Attestation}`.
  - Pipe API: `with_response/2`, `content_digest/2`, `message_signature/2`,
    `schema_valid/2`, `attested/2`; `Vouch.Context.put_response/2`.
  - Offline tests, including the RFC 9421 §2.5 signature-base vector and
    sign/verify round trips per algorithm.

### Fixed
- `Vouch.Hostname` now matches wildcard SANs: it passes OTP's HTTPS match
  function to `pkix_verify_hostname/3`, so a `*.github.com` cert correctly
  identifies `api.github.com`. Previously every wildcard cert on the public web
  was rejected.
- `Vouch.ChainValidation` now orders the peer chain by issuer→subject links
  instead of assuming it arrives leaf-first. Real servers (github.com, hex.pm)
  send certificates out of order, which made validation fail with
  `:no_trust_anchor` / `:invalid_issuer`; a bundled self-signed root is trusted
  only when it is also an anchor.
- `Vouch.Chain` now loads a check module before probing for `init/1`, so option
  defaults are applied even when the adapter has not been referenced yet.

### Added (Layer 2)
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
