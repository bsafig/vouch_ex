defmodule Vouch.TLS do
  @moduledoc """
  Standalone TLS handshake helpers (Layer 2). Establishes a TLS connection and
  exposes the peer certificate chain for downstream checks (pinning, revocation,
  hostname verification, ...).

  Usable on its own, no pipeline required.
  """

  @default_timeout 5_000

  @doc """
  Perform a TLS handshake and return the connected socket. The caller owns the
  socket and is responsible for closing it with `:ssl.close/1`.

  Options:

    * `:timeout` — handshake timeout in ms (default #{@default_timeout})
    * `:verify` — `:verify_peer` (default) or `:verify_none`
    * `:cacerts` — DER-encoded CA certs (defaults to CAStore's bundle)
    * `:ssl_opts` — extra options passed straight to `:ssl.connect/4`
  """
  @spec handshake(String.t(), :inet.port_number(), keyword()) ::
          {:ok, :ssl.sslsocket()} | {:error, term()}
  def handshake(host, port, opts \\ []) when is_binary(host) and is_integer(port) do
    timeout = Keyword.get(opts, :timeout, @default_timeout)
    host_charlist = String.to_charlist(host)

    tls_opts =
      [
        :binary,
        active: false,
        verify: Keyword.get(opts, :verify, :verify_peer),
        depth: Keyword.get(opts, :depth, 10),
        cacerts: Keyword.get(opts, :cacerts, default_cacerts()),
        server_name_indication: host_charlist
      ] ++ Keyword.get(opts, :ssl_opts, [])

    :ssl.connect(host_charlist, port, tls_opts, timeout)
  end

  @doc """
  Perform a handshake and return the peer certificate chain as DER binaries
  (leaf first), closing the socket before returning.

  NOTE: `:ssl.peercert/1` returns only the leaf certificate. Capturing the full
  chain of intermediates requires OTP's `:certificate_chain` handshake callback
  or parsing the negotiated session — see the TODO below. For now this returns
  the leaf, which is sufficient for leaf pinning.
  """
  @spec peer_chain(String.t(), :inet.port_number(), keyword()) ::
          {:ok, [binary()]} | {:error, term()}
  def peer_chain(host, port, opts \\ []) do
    with {:ok, socket} <- handshake(host, port, opts),
         {:ok, der} <- :ssl.peercert(socket) do
      :ssl.close(socket)
      # TODO: return intermediates too, not just the leaf.
      {:ok, [der]}
    end
  end

  defp default_cacerts do
    if Code.ensure_loaded?(CAStore) do
      CAStore.file_path()
      |> File.read!()
      |> :public_key.pem_decode()
      |> Enum.map(fn {_type, der, _cipher} -> der end)
    else
      # OTP 25+ ships the OS trust store.
      :public_key.cacerts_get()
    end
  end
end
