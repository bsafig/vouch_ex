defmodule Vouch.Checks.Transport.ChainValidation do
  @moduledoc """
  Pipeline adapter for `Vouch.ChainValidation.validate/2`: validates the captured
  peer chain up to a trusted anchor.

  Translation-only. Requires a prior `Vouch.Checks.Transport.TLSHandshake`.
  Pass `:trust_anchors` (DER CA certs) to validate against a custom root.
  """

  @behaviour Vouch.Check

  alias Vouch.{Context, Error, Result}

  @impl true
  def init(opts), do: Keyword.validate!(opts, trust_anchors: nil)

  @impl true
  def run(%Context{peer_chain: nil} = ctx, _opts) do
    Context.halt(
      ctx,
      Result.from_error(:chain_validation, Error.new(:no_peer_chain, check: :chain_validation))
    )
  end

  def run(%Context{peer_chain: chain} = ctx, opts) do
    # Drop nil so the core falls back to the default (CAStore) trust store.
    opts = Enum.reject(opts, fn {_k, v} -> is_nil(v) end)

    case Vouch.ChainValidation.validate(chain, opts) do
      :ok ->
        Context.pass(ctx, Result.ok(:chain_validation, "chain validated to a trusted anchor"))

      {:error, %Error{} = error} ->
        Context.halt(ctx, Result.from_error(:chain_validation, error))
    end
  end
end
