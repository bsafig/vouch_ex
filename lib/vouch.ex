defmodule Vouch do
  @moduledoc """
  Vouch — a composable chain of trustworthy-connection checks for Elixir & the BEAM.

  Validation goes beyond a bare TLS handshake: reachability, secure transport
  (TLS/PKI), and data integrity/attestation, assembled as a *string* of checks
  that halts the moment trust breaks.

  ## Three ways to use it

  ### 1. A single check, standalone (functional core)

      {:ok, chain} = Vouch.TLS.peer_chain("example.com", 443)
      Vouch.Pinning.verify(chain, spki: "sha256//abc...")

  ### 2. A hand-rolled subset with `with`

      with {:ok, chain} <- Vouch.TLS.peer_chain("example.com", 443),
           :ok <- Vouch.Pinning.verify(chain, spki: "sha256//abc...") do
        :trusted
      else
        error -> {:untrusted, error}
      end

  ### 3. The full managed pipeline

      "example.com"
      |> Vouch.connect(port: 443)
      |> Vouch.resolvable()
      |> Vouch.reachable()
      |> Vouch.tls_handshake()
      |> Vouch.pinning(spki: "sha256//abc...")
      |> Vouch.report()

  For a reusable, named policy, see `Vouch.Profile`.
  """

  alias Vouch.{Chain, Context, Report}

  @doc "Start a trust chain for `host` (see `Vouch.Context.new/2` for options)."
  @spec connect(String.t(), keyword()) :: Context.t()
  def connect(host, opts \\ []), do: Context.new(host, opts)

  @doc "Finalize a chain into a `Vouch.Report`."
  @spec report(Context.t()) :: Report.t()
  def report(%Context{} = ctx), do: Report.from_context(ctx)

  # --- Pipe-friendly sugar: each appends one adapter to the running chain. ---
  # These are the ONLY convenience layer; there is no third code path — each
  # simply runs the matching `Vouch.Checks.*` adapter via `Vouch.Chain`.

  @doc "Append a DNS resolution check (Layer 1)."
  @spec resolvable(Context.t(), keyword()) :: Context.t()
  def resolvable(%Context{} = ctx, opts \\ []),
    do: Chain.run(ctx, [{Vouch.Checks.Reachability.DNS, opts}])

  @doc "Append a TCP reachability check (Layer 1)."
  @spec reachable(Context.t(), keyword()) :: Context.t()
  def reachable(%Context{} = ctx, opts \\ []),
    do: Chain.run(ctx, [{Vouch.Checks.Reachability.TCP, opts}])

  @doc "Append an HTTP(S) health check (Layer 1)."
  @spec http_healthy(Context.t(), keyword()) :: Context.t()
  def http_healthy(%Context{} = ctx, opts \\ []),
    do: Chain.run(ctx, [{Vouch.Checks.Reachability.HTTPHealth, opts}])

  @doc "Append a TLS handshake check that captures the peer chain (Layer 2)."
  @spec tls_handshake(Context.t(), keyword()) :: Context.t()
  def tls_handshake(%Context{} = ctx, opts \\ []),
    do: Chain.run(ctx, [{Vouch.Checks.Transport.TLSHandshake, opts}])

  @doc "Append a certificate/public-key pinning check (Layer 2)."
  @spec pinning(Context.t(), keyword()) :: Context.t()
  def pinning(%Context{} = ctx, opts \\ []),
    do: Chain.run(ctx, [{Vouch.Checks.Transport.Pinning, opts}])

  @doc "Append a hostname verification check (Layer 2)."
  @spec hostname_verified(Context.t(), keyword()) :: Context.t()
  def hostname_verified(%Context{} = ctx, opts \\ []),
    do: Chain.run(ctx, [{Vouch.Checks.Transport.Hostname, opts}])

  @doc "Append an X.509 chain validation check (Layer 2)."
  @spec chain_valid(Context.t(), keyword()) :: Context.t()
  def chain_valid(%Context{} = ctx, opts \\ []),
    do: Chain.run(ctx, [{Vouch.Checks.Transport.ChainValidation, opts}])

  @doc "Append a certificate revocation (CRL) check (Layer 2)."
  @spec revocation(Context.t(), keyword()) :: Context.t()
  def revocation(%Context{} = ctx, opts \\ []),
    do: Chain.run(ctx, [{Vouch.Checks.Transport.Revocation, opts}])

  @doc "Append an OCSP revocation check with response caching (Layer 2)."
  @spec ocsp(Context.t(), keyword()) :: Context.t()
  def ocsp(%Context{} = ctx, opts \\ []),
    do: Chain.run(ctx, [{Vouch.Checks.Transport.OCSP, opts}])

  @doc "Attach a fetched response so Layer-3 checks can inspect it."
  @spec with_response(Context.t(), map()) :: Context.t()
  def with_response(%Context{} = ctx, response),
    do: Context.put_response(ctx, response)

  @doc "Append a Content-Digest payload-integrity check (Layer 3)."
  @spec content_digest(Context.t(), keyword()) :: Context.t()
  def content_digest(%Context{} = ctx, opts \\ []),
    do: Chain.run(ctx, [{Vouch.Checks.Integrity.Digest, opts}])

  @doc "Append an HTTP Message Signature check (RFC 9421, Layer 3)."
  @spec message_signature(Context.t(), keyword()) :: Context.t()
  def message_signature(%Context{} = ctx, opts \\ []),
    do: Chain.run(ctx, [{Vouch.Checks.Integrity.Signature, opts}])

  @doc "Append a response-body schema check (Layer 3)."
  @spec schema_valid(Context.t(), keyword()) :: Context.t()
  def schema_valid(%Context{} = ctx, opts \\ []),
    do: Chain.run(ctx, [{Vouch.Checks.Integrity.Schema, opts}])

  @doc "Append a remote-attestation check (Layer 3)."
  @spec attested(Context.t(), keyword()) :: Context.t()
  def attested(%Context{} = ctx, opts \\ []),
    do: Chain.run(ctx, [{Vouch.Checks.Integrity.Attestation, opts}])
end
