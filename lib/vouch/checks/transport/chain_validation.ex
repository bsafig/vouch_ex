defmodule Vouch.Checks.Transport.ChainValidation do
  @moduledoc """
  Pipeline adapter for `Vouch.ChainValidation.validate/2`: validates the captured
  peer chain up to a trusted anchor.

  Translation-only. Requires a prior `Vouch.Checks.Transport.TLSHandshake`.
  Pass `:trust_anchors` (DER CA certs) to validate against a custom root.
  """

  @behaviour Vouch.Check

  alias Vouch.{Context, Result}

  @impl true
  def init(opts), do: Keyword.validate!(opts, trust_anchors: nil)

  @impl true
  def run(%Context{peer_chain: nil} = ctx, _opts) do
    Context.halt(ctx, Result.error(:chain_validation, "no peer chain; run tls_handshake first"))
  end

  def run(%Context{peer_chain: chain} = ctx, opts) do
    # Drop nil so the core falls back to the default (CAStore) trust store.
    opts = Enum.reject(opts, fn {_k, v} -> is_nil(v) end)

    case Vouch.ChainValidation.validate(chain, opts) do
      :ok ->
        Context.pass(ctx, Result.ok(:chain_validation, "chain validated to a trusted anchor"))

      {:error, :no_trust_anchor} ->
        Context.halt(ctx, Result.error(:chain_validation, "no trusted anchor for the chain"))

      {:error, reason} ->
        Context.halt(ctx, Result.error(:chain_validation, "invalid chain: #{inspect(reason)}"))
    end
  end
end
