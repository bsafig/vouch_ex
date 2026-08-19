# Vouch Roadmap

Feature analysis for growing Vouch from its current pre-release (Layers 1–3
implemented) into a library that fully realizes the vision: **a single Elixir
library for checking full network connectivity and trust between hosts**, usable
both as a complete managed pipeline and as individual, standalone functions.

Vouch is a toolchain for *other developers* — most will cherry-pick a core
(`Vouch.TLS`, `Vouch.Pinning`, `Vouch.OCSP`) into their own code as often as they
run the full pipeline. That shapes the priorities below: the standalone-function
contract matters as much as the pipeline.

**Scope for now: trust-checking.** Pure network *diagnostics* (latency,
traceroute, DNS-record inspection, ASN/geo) are a deliberate later phase — see
[Deferred](#deferred--diagnostics-phase). Near-term work should earn its place as
a trust signal.

The current architecture — functional cores + thin pipeline adapters, an
immutable `Vouch.Context` threaded through a short-circuiting `Vouch.Chain`, with
`:ok | :warn | :error` result severities and telemetry spans — is a strong
foundation. Everything below is designed to slot into that model without
reshaping it.

Items are grouped into tiers by leverage, not chronology. See
[Suggested sequencing](#suggested-sequencing) for order.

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

## Tier 0 — Core ergonomics & contract ✅ landed

Foundations that make everything else safe and pleasant to build on. Because most
devs reach for the standalone cores first, the per-function contract *is* the
product. Cheap to do now, expensive to retrofit later.

### 1. Uniform return contract + stable reason codes ✅
Every core now follows one contract: **success is `:ok` or `{:ok, info}`; failure
is always `{:error, %Vouch.Error{}}`**. `Vouch.Error` carries a stable `reason`
atom, a human `message`, a `remediation` hint, and structured `meta`. All reason
codes live in one versioned catalog, `Vouch.Reason` (`describe/1`,
`remediation/1`, `all/0`). Success shapes were left as-is per core (a bare `:ok`
for predicate-style checks is idiomatic and already tested) — the standardized,
high-value part is the error side.

### 2. Actionable results — explanation + remediation ✅
`Vouch.Result` gained `reason` and `remediation` fields, and `Result.from_error/3`
carries a `Vouch.Error` through unchanged. A pipeline failure is now as matchable
and actionable as a standalone call: `report.failed.reason` /
`report.failed.remediation`. Pairs with the `:degraded` verdict (#19).

### 3. Injectable clock + consistent options ✅
`Vouch.Clock.now/1` centralizes "now", and time-sensitive checks accept `:now`
(OCSP already threads it end to end) so results are deterministic in tests.
Remaining consumers (expiry #5, SCT/JWT) will resolve time through the same helper
as they land.

---

## Tier 1 — Finish the transport-trust story

Gaps *within* the "secure transport" layer that a security-minded dev expects a
full connection-trust library to already cover.

### 4. TLS version & cipher policy enforcement
`Vouch.TLS` performs the handshake but never asserts *how* the connection was
negotiated. Add a `Vouch.TLSPolicy` core + `Vouch.Checks.Transport.Policy`
adapter that can:
- enforce a minimum protocol version (e.g. reject anything below TLS 1.2),
- flag or reject weak/deprecated cipher suites,
- detect downgrade.

Rationale: arguably the single biggest missing "secure transport" signal.

### 5. Certificate validity-window / near-expiry check
`ChainValidation` checks validity as part of path validation, but there is no
standalone "expires in N days → `:warn`" check. First natural consumer of
`Result.warn/3`. Certificate expiry is the most common cause of production TLS
incidents.

### 6. CRL/OCSP auto-fetch (CDP / AIA)
Complete the current best-effort item: parse `CRLDistributionPoints` and
`AuthorityInfoAccess` from the leaf certificate, fetch over HTTP (through the
SSRF-safe fetch layer, #20), and feed the existing revocation cache. Turns
revocation from "bring your own DER" into "just works."

### 7. OCSP stapling auto-capture + Must-Staple
Capture the stapled OCSP response during the handshake (OTP `:ssl` `stapling`
option, OTP 26+) into `Context`, removing the manual `ocsp_response_der:` step.
Enforce the TLS Feature / Must-Staple extension as a trust signal.

---

## Tier 2 — Broaden the trust signals

More hosts and more signals, all with the same trust guarantees.

### 8. STARTTLS protocols
SMTP, IMAP/POP3, XMPP, LDAP, and PostgreSQL negotiate TLS *after* a plaintext
preamble. A `Vouch.StartTLS` core that drives the upgrade then hands the captured
chain to the existing Layer-2 cores. Highest-leverage breadth win — it turns
Vouch from "HTTPS trust" into "network trust" while reusing everything already
built.

### 9. SSH host-key verification
`known_hosts` trust, host-key fingerprint pinning, and algorithm policy. Squarely
"trust between hosts," and there is no good composable Elixir option today.

### 10. Certificate Transparency (SCT) verification
Verify embedded SCTs in the leaf certificate — "is this certificate publicly
logged." A meaningful, standards-backed trust check.

### 11. DNS-layer trust: DANE/TLSA, CAA, DNSSEC
Layer 1 resolves DNS but performs no DNS-based *trust*. Add:
- **TLSA (DANE)** — complements existing pinning,
- **CAA** — "was this CA even authorized to issue,"
- **DNSSEC** — validated resolution.

### 12. JWT / JWS / JWKS verification + webhook-signature presets
Layer 3 covers RFC 9421/9530 but not the formats devs hit daily. Add a
`Vouch.JWT` / `Vouch.JWKS` core and preset verifiers for common webhook
signatures (Stripe/GitHub-style HMAC). JWKS fetching routes through #20.

---

## Tier 3 — Composability / DX

Where "maximum use to real devs" is won.

### 13. Concurrent chains + multi-host batch verification
Run independent checks (DNS, TCP, health) in parallel via `Task`; add
`Vouch.verify_all([hosts], profile)` returning `%{host => Report}`. Makes Vouch a
fleet tool, not just a one-shot check.

### 14. Continuous monitoring + trust-drift detection
A supervised worker that runs a `Profile` on a schedule and emits
telemetry/alerts on verdict change. Go further than pass/fail with `Report.diff/2`
and expected-fingerprint sets, so it alerts on *change* — "leaf cert rotated,"
"new intermediate," "cipher downgraded since last run." Turns Vouch from "check
once" into "watch trust over time."

### 15. HTTP-client integration
A Req / Finch / Mint adapter, plus Tesla middleware and a Plug (inbound mTLS +
webhook verification), so Vouch drops into the stack devs already run. The single
biggest adoption lever.

### 16. CLI / mix task
`mix vouch.check example.com --profile ...` so ops can use Vouch without writing
Elixir.

### 17. JSON-serializable `Report` + pretty formatter
Versioned, documented `Jason.Encoder` output plus an `Inspect`/`to_iodata`
formatter for logging, dashboards, and CI gates — so downstream tooling can
depend on the shape.

### 18. Config-driven / runtime profiles
`Vouch.Profile` is compile-time-macro only. Add a data/config-driven profile
loader so policies can live in config or be built at runtime.

### 19. Richer verdict (`:degraded`)
`Report` is binary `:trusted | :untrusted` and ignores `:warn`. Introduce a
`:degraded` verdict (passed, but with warnings) so the `:warn` status already
modeled in `Result` becomes meaningful end-to-end. Pairs with #2 and #5.

---

## Safety & project health

Cross-cutting work. #20 is a hard prerequisite, not a nice-to-have.

### 20. SSRF-safe fetch layer
Auto-fetch features (#6, #7, #12) follow URLs taken from an attacker-controllable
certificate or payload — an SSRF gadget if left unguarded. Add a `Vouch.Fetch`
policy that everything network-bound routes through: block private/link-local/
loopback addresses by default, scheme/port allowlist, redirect capping, and
response size + timeout limits. **This gates #6/#7/#12 shipping.**

### 21. Threat model + contributor docs
For a security-adjacent library others build on: a "what Vouch does and doesn't
guarantee" threat-model page, `SECURITY.md`, `CONTRIBUTING.md`, and a
check-authoring guide so third parties can ship `vouch_*` plugin checks.

---

## Suggested sequencing

For a credible open-source v0.2:

1. ~~**#1, #2, #3** — the Tier 0 contract.~~ ✅ Landed: `Vouch.Error`,
   `Vouch.Reason`, `Vouch.Clock`, and `reason`/`remediation` on `Vouch.Result`.
2. **#19, #5** — surface the `:warn` path end to end (`:degraded` + near-expiry).
3. **#20** — before any auto-fetch work lands.
4. **#6, #7** — finish revocation on top of the fetch layer.
5. **#15** — the adoption unlock.
6. **#8** — the first breadth win (STARTTLS).

Remaining Tier 2 and Tier 3 items follow as the library matures.

---

## Deferred — diagnostics phase

Trust-checking is the near-term focus. Pure network diagnostics are a later phase,
listed here so the trust work doesn't accidentally close the door on them:

- L3/L4 signals: TCP connect timing/latency, PMTU, traceroute / hop count.
- DNS-record inspection beyond resolution.
- ASN / geo of the resolved IP; MITM-proxy / TLS-interception detection.

**Design note:** keep `Vouch.Context` from hard-coding HTTP/TLS-only fields
(`socket`, `peer_chain`, `response`). If the trust cores standardize on the
neutral return contract (#1) and an `assigns`-backed evidence model now, the
diagnostics phase is additive rather than a refactor.
