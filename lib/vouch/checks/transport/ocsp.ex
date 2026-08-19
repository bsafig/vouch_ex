defmodule Vouch.Checks.Transport.OCSP do
  @moduledoc """
  Pipeline adapter for OCSP revocation (RFC 6960): checks that the captured leaf
  certificate has not been revoked, according to its issuer's OCSP responder.

  Translation-only. Requires a prior `Vouch.Checks.Transport.TLSHandshake`.

  Options:

    * `:cache` — route through `Vouch.Cache.OCSPCache` so a `nextUpdate`-valid
      response is reused across checks (default `true`); set `false` to call
      `Vouch.OCSP` directly
    * `:ocsp_response_der` — a stapled response to verify instead of fetching
    * `:responder_url` — override the responder URL from the leaf's AIA extension
    * `:soft_fail` — when true (the default), an inconclusive/unreachable check
      warns instead of halting; a definitively *revoked* cert always halts

  A revoked certificate halts the chain regardless of `:soft_fail`.
  """

  @behaviour Vouch.Check

  alias Vouch.{Context, Error, OCSP, Result}
  alias Vouch.Cache.OCSPCache

  @impl true
  def init(opts) do
    Keyword.validate!(opts,
      cache: true,
      ocsp_response_der: nil,
      issuer_der: nil,
      responder_url: nil,
      timeout: 5_000,
      now: nil,
      soft_fail: true
    )
  end

  @impl true
  def run(%Context{peer_chain: nil} = ctx, _opts) do
    Context.halt(ctx, Result.from_error(:ocsp, Error.new(:no_peer_chain, check: :ocsp)))
  end

  def run(%Context{peer_chain: chain} = ctx, opts) do
    {soft_fail, opts} = Keyword.pop(opts, :soft_fail, true)
    {cache?, core_opts} = Keyword.pop(opts, :cache, true)
    core_opts = Enum.reject(core_opts, fn {_k, v} -> is_nil(v) end)

    case resolve(chain, cache?, core_opts) do
      :good ->
        Context.pass(ctx, Result.ok(:ocsp, "certificate not revoked (OCSP)"))

      # A revoked certificate always halts, regardless of :soft_fail.
      {:revoked, error} ->
        Context.halt(ctx, Result.from_error(:ocsp, error))

      {:unknown, error} ->
        soft(ctx, soft_fail, error)
    end
  end

  # Normalize the cache and direct paths onto :good | {:revoked | :unknown, Error}.
  defp resolve(chain, true, core_opts) do
    case OCSPCache.status(chain, core_opts) do
      :good ->
        :good

      :revoked ->
        {:revoked, Error.new(:revoked, check: :ocsp)}

      :unknown ->
        {:unknown,
         Error.new(:ocsp_fetch_failed,
           check: :ocsp,
           message: "OCSP status unknown: no conclusive response"
         )}
    end
  end

  defp resolve(chain, false, core_opts) do
    case OCSP.check(chain, core_opts) do
      {:ok, %{status: :good}} -> :good
      {:ok, %{status: :unknown}} -> {:unknown, Error.new(:no_ocsp_responder, check: :ocsp)}
      {:error, %Error{reason: :revoked} = error} -> {:revoked, error}
      {:error, %Error{} = error} -> {:unknown, error}
    end
  end

  defp soft(ctx, true, %Error{} = error),
    do: Context.pass(ctx, Result.from_error(:ocsp, error, status: :warn))

  defp soft(ctx, false, %Error{} = error),
    do: Context.halt(ctx, Result.from_error(:ocsp, error))
end
