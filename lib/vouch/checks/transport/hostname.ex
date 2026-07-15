defmodule Vouch.Checks.Transport.Hostname do
  @moduledoc """
  Pipeline adapter for `Vouch.Hostname.verify/2`: confirms the captured leaf
  certificate is valid for the target hostname.

  Translation-only. Requires a prior `Vouch.Checks.Transport.TLSHandshake`.
  Pass `:hostname` to override the name checked (defaults to the context host).
  """

  @behaviour Vouch.Check

  alias Vouch.{Context, Result}

  @impl true
  def init(opts), do: Keyword.validate!(opts, hostname: nil)

  @impl true
  def run(%Context{peer_chain: nil} = ctx, _opts) do
    Context.halt(ctx, Result.error(:hostname, "no peer chain; run tls_handshake first"))
  end

  def run(%Context{peer_chain: [leaf | _], host: host} = ctx, opts) do
    hostname = opts[:hostname] || host

    case Vouch.Hostname.verify(leaf, hostname) do
      :ok ->
        Context.pass(ctx, Result.ok(:hostname, "certificate valid for #{hostname}"))

      {:error, :hostname_mismatch} ->
        Context.halt(ctx, Result.error(:hostname, "certificate not valid for #{hostname}"))
    end
  end
end
