defmodule Vouch.Checks.Transport.TLSHandshake do
  @moduledoc """
  Pipeline adapter for `Vouch.TLS.peer_chain/3`: performs a TLS handshake and
  captures the peer certificate chain into the context for downstream checks.

  Translation-only.
  """

  @behaviour Vouch.Check

  alias Vouch.{Context, Error, Result}

  @impl true
  def init(opts), do: opts

  @impl true
  def run(%Context{host: host, port: port} = ctx, opts) do
    case Vouch.TLS.peer_chain(host, port, opts) do
      {:ok, chain} ->
        ctx
        |> Context.put_peer_chain(chain)
        |> Context.pass(Result.ok(:tls_handshake, "handshake ok, #{length(chain)} cert(s)"))

      {:error, %Error{} = error} ->
        Context.halt(ctx, Result.from_error(:tls_handshake, error))
    end
  end
end
