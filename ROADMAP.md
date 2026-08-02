# Vouch Roadmap

Feature analysis for growing Vouch from its current pre-release (Layers 1–3
implemented) into a library that fully realizes the vision: **a single Elixir
library for checking full network connectivity and trust between hosts**, usable
both as a complete managed pipeline and as individual, standalone functions.

The current architecture — functional cores + thin pipeline adapters, an
immutable `Vouch.Context` threaded through a short-circuiting `Vouch.Chain`, with
`:ok | :warn | :error` result severities and telemetry spans — is a strong
foundation. Everything below is designed to slot into that model without
reshaping it.

Items are grouped into three tiers by leverage, not chronology.

---

## Implementation status

| Layer | Check | Status |
|-------|-------|--------|
| L1 | DNS resolution | ✅ implemented + tested |
| L1 | TCP reachability | ✅ implemented + tested |
| L1 | HTTP(S) health checks | ✅ implemented + tested |
| L1 | Retry/backoff + timeouts | ✅ implemented + tested |
| L2 | TLS handshake + full chain capture | ✅ implemented + tested |
| L2 | Certificate/SPKI pinning | ✅ implemented + tested |
| L2 | Full X.509 chain validation | ✅ implemented + tested |
| L2 | Hostname verification | ✅ implemented + tested |
| L2 | Mutual TLS (mTLS) | ✅ implemented + tested |
| L2 | Certificate revocation (CRL) | ✅ implemented + tested |
| L2 | OCSP revocation + `nextUpdate` response caching | ✅ implemented + tested |
| L2 | Revocation CRL/OCSP auto-fetch (CDP/AIA) | 🚧 best-effort (network) |
| L3 | Content-Digest payload integrity (RFC 9530) | ✅ implemented + tested |
| L3 | HTTP Message Signatures (RFC 9421) | ✅ implemented + tested |
| L3 | Response schema validation | ✅ implemented + tested |
| L3 | Remote attestation hooks | ✅ implemented + tested |

---

## Tier 1 — Finish the transport-trust story

Gaps *within* the "secure transport" layer that a security-minded dev expects a
full connection-trust library to already cover.

### 1. TLS version & cipher policy enforcement
`Vouch.TLS` performs the handshake but never asserts *how* the connection was
negotiated. Add a `Vouch.TLSPolicy` core + `Vouch.Checks.Transport.Policy`
adapter that can:
- enforce a minimum protocol version (e.g. reject anything below TLS 1.2),
- flag or reject weak/deprecated cipher suites,
- detect downgrade.

Rationale: arguably the single biggest missing "secure transport" signal.

### 2. Certificate validity-window / near-expiry check
`ChainValidation` checks validity as part of path validation, but there is no
standalone "expires in N days → `:warn`" check. First natural consumer of the
already-present `Result.warn/3`. Certificate expiry is the most common cause of
production TLS incidents.

### 3. CRL/OCSP auto-fetch (CDP / AIA)
Complete the roadmap's current best-effort item: parse `CRLDistributionPoints`
and `AuthorityInfoAccess` from the leaf certificate, fetch over HTTP, and feed
the existing revocation cache. Turns revocation from "bring your own DER" into
"just works."

### 4. OCSP stapling auto-capture + Must-Staple
Capture the stapled OCSP response during the handshake (OTP `:ssl` `stapling`
option, OTP 26+) into `Context`, removing the manual `ocsp_response_der:` step.
Enforce the TLS Feature / Must-Staple extension as a trust signal.

---

## Tier 2 — Broaden the trust signals

### 5. Certificate Transparency (SCT) verification
Verify embedded SCTs in the leaf certificate — "is this certificate publicly
logged." A meaningful, standards-backed trust check.

### 6. DNS-layer trust: DANE/TLSA, CAA, DNSSEC
Layer 1 resolves DNS but performs no DNS-based *trust*. Add:
- **TLSA (DANE)** — complements existing pinning,
- **CAA** — "was this CA even authorized to issue,"
- **DNSSEC** — validated resolution.

### 7. JWT / JWS / JWKS verification + webhook-signature presets
Layer 3 covers RFC 9421/9530 but not the formats devs hit daily. Add a
`Vouch.JWT` / `Vouch.JWKS` core and preset verifiers for common webhook
signatures (Stripe/GitHub-style HMAC). High adoption value.

---

## Tier 3 — Make it a library devs reach for (composability / DX)

Currently the thinnest area, and where "maximum use to real devs" is won.

### 8. Concurrent chains + multi-host batch verification
Run independent checks (DNS, TCP, health) in parallel via `Task`; add
`Vouch.verify_all([hosts], profile)` returning `%{host => Report}`. Makes Vouch a
fleet tool, not just a one-shot check.

### 9. Continuous monitoring GenServer
A supervised worker that runs a `Profile` on a schedule and emits
telemetry/alerts on verdict change. Turns Vouch from "check once" into "watch
trust over time" — a distinct product category.

### 10. HTTP-client integration
A Req / Finch / Mint adapter, plus Tesla middleware and a Plug (inbound mTLS +
webhook verification), so Vouch drops into the stack devs already run. The single
biggest adoption lever.

### 11. CLI / mix task
`mix vouch.check example.com --profile ...` so ops can use Vouch without writing
Elixir.

### 12. JSON-serializable `Report` + pretty formatter
`Jason.Encoder` support and an `Inspect`/`to_iodata` formatter for logging,
dashboards, and CI gates.

### 13. Config-driven / runtime profiles
`Vouch.Profile` is compile-time-macro only. Add a data/config-driven profile
loader so policies can live in config or be built at runtime.

### 14. Richer verdict (`:degraded`)
`Report` is binary `:trusted | :untrusted` and ignores `:warn`. Introduce a
`:degraded` verdict (passed, but with warnings) so the `:warn` status already
modeled in `Result` becomes meaningful end-to-end. Small, high-value; pairs
naturally with #2.

---

## Suggested sequencing

For a credible open-source v0.2:

1. **#1, #2, #14** — self-contained, high-signal, and exercise the `:warn` path
   that already exists but isn't surfaced in the verdict.
2. **#10** — the adoption unlock.
3. **#3, #4** — finish revocation.

Tiers 2 and later Tier 3 items follow as the library matures.
