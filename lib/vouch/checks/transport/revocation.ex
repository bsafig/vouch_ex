defmodule Vouch.Checks.Transport.Revocation do
  @moduledoc """
  Pipeline adapter for `Vouch.Revocation.check/2`: checks that the captured leaf
  certificate has not been revoked.

  Translation-only. Requires a prior `Vouch.Checks.Transport.TLSHandshake`.

  Options:

    * `:crl_der` — an explicit CRL to check against (otherwise fetched from CDP)
    * `:soft_fail` — when true, an inconclusive/failed check warns instead of
      halting (default false)
  """

  @behaviour Vouch.Check

  alias Vouch.{Context, Error, Result}

  @impl true
  def init(opts),
    do: Keyword.validate!(opts, crl_der: nil, issuer_der: nil, timeout: 5_000, soft_fail: false)

  @impl true
  def run(%Context{peer_chain: nil} = ctx, _opts) do
    Context.halt(
      ctx,
      Result.from_error(:revocation, Error.new(:no_peer_chain, check: :revocation))
    )
  end

  def run(%Context{peer_chain: chain} = ctx, opts) do
    {soft_fail, core_opts} = Keyword.pop(opts, :soft_fail, false)
    core_opts = Enum.reject(core_opts, fn {_k, v} -> is_nil(v) end)

    case Vouch.Revocation.check(chain, core_opts) do
      {:ok, :good} ->
        Context.pass(ctx, Result.ok(:revocation, "certificate not revoked"))

      {:ok, :unknown} ->
        soft(
          ctx,
          soft_fail,
          Error.new(:no_crl_distribution_point,
            check: :revocation,
            message: "revocation status unknown (no issuer or CRL to check against)"
          )
        )

      # A revoked certificate always halts, regardless of :soft_fail.
      {:error, %Error{reason: :revoked} = error} ->
        Context.halt(ctx, Result.from_error(:revocation, error))

      {:error, %Error{} = error} ->
        soft(ctx, soft_fail, error)
    end
  end

  defp soft(ctx, true, %Error{} = error),
    do: Context.pass(ctx, Result.from_error(:revocation, error, status: :warn))

  defp soft(ctx, false, %Error{} = error),
    do: Context.halt(ctx, Result.from_error(:revocation, error))
end
