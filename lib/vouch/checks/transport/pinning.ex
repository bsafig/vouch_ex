defmodule Vouch.Checks.Transport.Pinning do
  @moduledoc """
  Pipeline adapter for `Vouch.Pinning.verify/2`: checks the captured peer chain
  against one or more configured SPKI pins.

  Translation-only. Requires a prior `Vouch.Checks.Transport.TLSHandshake` to
  have populated `ctx.peer_chain`.
  """

  @behaviour Vouch.Check

  alias Vouch.{Context, Result}

  @impl true
  def init(opts) do
    _ = Keyword.fetch!(opts, :spki)
    opts
  end

  @impl true
  def run(%Context{peer_chain: nil} = ctx, _opts) do
    Context.halt(ctx, Result.error(:pinning, "no peer chain; run tls_handshake first"))
  end

  def run(%Context{peer_chain: chain} = ctx, opts) do
    case Vouch.Pinning.verify(chain, opts) do
      :ok ->
        Context.pass(ctx, Result.ok(:pinning, "pin matched"))

      {:error, :no_pin_match} ->
        Context.halt(ctx, Result.error(:pinning, "no configured pin matched the peer chain"))

      {:error, reason} ->
        Context.halt(ctx, Result.error(:pinning, "pinning error: #{inspect(reason)}"))
    end
  end
end
