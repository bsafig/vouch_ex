defmodule Vouch.Reason do
  @moduledoc """
  The versioned catalog of stable reason codes Vouch emits.

  Every `Vouch.Error` (and every failing `Vouch.Result`) carries a `reason` atom
  drawn from this catalog. Callers can pattern-match on the atom for control flow
  and, separately, surface `describe/1` / `remediation/1` to humans — the atoms
  are the stable contract, the strings are advisory and may be reworded.

  Reason codes are additive within a major version: new reasons may be introduced,
  but existing ones are not removed or repurposed without a major bump. Reasons not
  in the catalog (e.g. an OTP posix error bubbling up from a socket) still work —
  `describe/1` falls back to a generic message — they are simply not documented
  here.

  Run `Vouch.Reason.all/0` for the full list.
  """

  # {reason => {description, remediation}}
  @catalog %{
    # --- generic / pipeline preconditions ---
    unknown: {"an unspecified error occurred", nil},
    no_peer_chain:
      {"no captured peer certificate chain is available",
       "run a TLS handshake (e.g. `tls_handshake/2`) before transport-trust checks"},
    no_response:
      {"no response has been attached to the context",
       "call `with_response/2` before Layer-3 integrity checks"},
    no_body: {"the response has no body to inspect", "ensure the response includes a body"},

    # --- L1: reachability & health ---
    timeout: {"the operation timed out", "increase `:timeout`, or verify the host is reachable"},
    no_records:
      {"the hostname resolved to no addresses", "verify the DNS record exists for this host"},
    nxdomain: {"the hostname does not exist", "check the hostname for typos"},
    unreachable:
      {"a connection could not be established",
       "verify the host, port, and any firewall rules; inspect `meta.detail`"},
    unhealthy:
      {"the endpoint answered with a non-acceptable status",
       "check the service, or widen `:expected_status`"},

    # --- L2: TLS / transport ---
    tls_handshake_failed:
      {"the TLS handshake failed",
       "check the server's TLS configuration and CA trust; inspect `meta.detail`"},
    invalid_certificate:
      {"a certificate could not be parsed", "verify the peer presented a valid DER certificate"},

    # pinning
    no_pin_match:
      {"no configured pin matched any certificate in the chain",
       "update the pin set to the server's current SPKI, or confirm you reached the intended host"},

    # hostname
    hostname_mismatch:
      {"the certificate is not valid for the requested hostname",
       "connect using a name in the certificate's SAN, or reissue the certificate"},

    # chain validation
    empty_chain:
      {"the certificate chain was empty", "capture the peer chain via a TLS handshake first"},
    no_trust_anchor:
      {"no trusted anchor was found for the chain",
       "add the issuing CA to `:trust_anchors` or the system trust store"},
    chain_invalid:
      {"certificate path validation failed",
       "inspect `meta.detail`; the chain may be expired, incomplete, or untrusted"},

    # revocation (CRL)
    revoked:
      {"the certificate has been revoked",
       "the certificate must not be trusted; obtain a reissued certificate"},
    crl_signature_invalid:
      {"the CRL signature did not verify against the issuer",
       "verify the CRL corresponds to the certificate's issuer"},
    no_crl_distribution_point:
      {"the certificate names no CRL distribution point",
       "supply `:crl_der` explicitly, or use OCSP"},
    crl_fetch_failed:
      {"the CRL could not be fetched",
       "check network access to the distribution point, or supply `:crl_der`"},

    # revocation (OCSP)
    ocsp_signature_invalid:
      {"the OCSP response signature did not verify",
       "verify the responder is authorized by the certificate's issuer"},
    ocsp_no_matching_cert:
      {"no OCSP response matched the certificate",
       "verify the response corresponds to this leaf/issuer pair"},
    ocsp_not_yet_valid:
      {"the OCSP response is not yet valid",
       "check clock skew between hosts, or fetch a fresh response"},
    ocsp_response_expired: {"the OCSP response has expired", "fetch a fresh OCSP response"},
    ocsp_no_valid_responder:
      {"no valid OCSP responder certificate was found",
       "verify the delegated responder is issuer-signed and carries the OCSP-signing EKU"},
    no_ocsp_responder:
      {"the certificate names no OCSP responder",
       "supply `:ocsp_response_der` or `:responder_url`, or use CRL"},
    ocsp_response_unsuccessful:
      {"the responder returned an unsuccessful status",
       "inspect `meta.detail`; retry later if the status was `tryLater`"},
    ocsp_bad_response:
      {"the OCSP response could not be parsed",
       "verify the bytes are a valid DER-encoded OCSPResponse"},
    ocsp_fetch_failed:
      {"an OCSP response could not be fetched",
       "check network access to the responder, or supply a stapled response"},

    # --- L3: data integrity & attestation ---
    digest_mismatch:
      {"the body does not match its Content-Digest",
       "the payload may be corrupted or tampered with; re-fetch it"},
    malformed:
      {"the header could not be parsed",
       "verify the header is a well-formed RFC 9530 Content-Digest"},
    unsupported_algorithm:
      {"an unsupported cryptographic algorithm was encountered",
       "inspect `meta.detail` for the offending algorithm"},
    signature_invalid:
      {"the message signature did not verify",
       "verify the key and algorithm, and that the message was not modified in transit"},
    missing_key: {"no verification key was supplied", "pass `:key`"},
    missing_component:
      {"a covered component was absent from the message",
       "include the component named in `meta.detail`"},
    algorithm_unspecified:
      {"no signature algorithm was specified or discoverable",
       "pass `:algorithm`, or include `alg` in Signature-Input"},
    missing_header:
      {"a required signature header was missing",
       "include both `Signature` and `Signature-Input` headers"},
    ambiguous_label:
      {"several signatures are present and none was selected", "pass `:label` to choose one"},
    label_not_found:
      {"the requested signature label was not found",
       "check `:label` against the signatures present"},
    malformed_signature:
      {"the signature value could not be decoded", "verify the `Signature` header encoding"},
    malformed_signature_input:
      {"the Signature-Input value was malformed", "verify the Signature-Input syntax"},
    unsupported_component:
      {"an unsupported derived component was referenced",
       "remove or replace the component named in `meta.detail`"},
    unsupported_transform:
      {"an unsupported field transform was requested",
       "remove the transform named in `meta.detail`"},
    malformed_component:
      {"a component identifier was malformed", "verify the component identifier syntax"},
    missing_query_param:
      {"a referenced query parameter was absent from the message", "include the query parameter"},
    schema_mismatch:
      {"the payload did not match the schema", "inspect `meta.errors` for the mismatching paths"},
    no_verifier: {"no attestation verifier was supplied", "pass `:verifier`"},
    invalid_verifier:
      {"the attestation verifier is not usable",
       "pass a module implementing `Vouch.Attestation.Verifier`, or a 1-/2-arity function"},
    attestation_error:
      {"the attestation verifier raised", "inspect `meta.exception` for the cause"}
  }

  @doc "Every reason code documented in the catalog."
  @spec all() :: [atom()]
  def all, do: Map.keys(@catalog)

  @doc "True when `reason` is a documented reason code."
  @spec known?(atom()) :: boolean()
  def known?(reason), do: Map.has_key?(@catalog, reason)

  @doc """
  A human-readable, advisory description of `reason`.

  Falls back to a generic message for reasons outside the catalog (e.g. an OTP
  error atom that bubbled up from a socket), so it is always safe to call.
  """
  @spec describe(atom()) :: String.t()
  def describe(reason) when is_atom(reason) do
    case @catalog do
      %{^reason => {description, _}} -> description
      _ -> "error: #{reason}"
    end
  end

  @doc "A remediation hint for `reason`, or `nil` when none applies."
  @spec remediation(atom()) :: String.t() | nil
  def remediation(reason) when is_atom(reason) do
    case @catalog do
      %{^reason => {_, remediation}} -> remediation
      _ -> nil
    end
  end
end
