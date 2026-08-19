defmodule Vouch.TLS do
  @moduledoc """
  Standalone TLS handshake helpers (Layer 2). Establishes a TLS connection and
  captures the *full* peer certificate chain (leaf + intermediates) for the
  downstream checks (pinning, hostname, chain validation, revocation).

  Supports mutual TLS: pass `:cert`/`:key` (or `:certfile`/`:keyfile`) to present
  a client certificate.

  Usable on its own, no pipeline required.
  """

  @default_timeout 5_000

  @doc """
  Perform a TLS handshake and return the connected socket. The caller owns the
  socket and must close it with `:ssl.close/1`.

  Options:

    * `:timeout` — handshake timeout in ms (default #{@default_timeout})
    * `:verify` — `:verify_peer` (default) or `:verify_none`
    * `:cacerts` — DER-encoded CA certs (default: CAStore bundle)
    * `:cert`/`:key` or `:certfile`/`:keyfile` — client certificate for mTLS
    * `:ssl_opts` — extra options merged into `:ssl.connect/4`
  """
  @spec handshake(String.t(), :inet.port_number(), keyword()) ::
          {:ok, :ssl.sslsocket()} | {:error, Vouch.Error.t()}
  def handshake(host, port, opts \\ []) when is_binary(host) and is_integer(port) do
    case connect(host, port, opts, verify: Keyword.get(opts, :verify, :verify_peer)) do
      {:ok, socket} -> {:ok, socket}
      {:error, reason} -> {:error, handshake_error(host, port, reason)}
    end
  end

  @doc """
  Perform a handshake and return the peer certificate chain as DER binaries
  (leaf first), closing the socket before returning.

  To capture the chain even for untrusted certificates (so later checks can
  render an explicit verdict), verification is deferred: bad certificates are
  accepted here and validated by `Vouch.ChainValidation`/`Vouch.Hostname`.
  """
  @spec peer_chain(String.t(), :inet.port_number(), keyword()) ::
          {:ok, [binary()]} | {:error, Vouch.Error.t()}
  def peer_chain(host, port, opts \\ []) when is_binary(host) and is_integer(port) do
    {:ok, collector} = Agent.start_link(fn -> [] end)

    try do
      verify_fun = {capture_fun(collector), []}

      case connect(host, port, opts, verify: :verify_peer, verify_fun: verify_fun) do
        {:ok, socket} ->
          leaf = leaf_der(socket)
          :ssl.close(socket)
          {:ok, order_chain(leaf, collected(collector))}

        {:error, reason} ->
          {:error, handshake_error(host, port, reason)}
      end
    after
      Agent.stop(collector)
    end
  end

  # --- internals ---

  defp handshake_error(host, port, reason) do
    Vouch.Error.new(:tls_handshake_failed,
      check: :tls_handshake,
      meta: %{host: host, port: port, detail: reason}
    )
  end

  defp connect(host, port, opts, extra) do
    timeout = Keyword.get(opts, :timeout, @default_timeout)
    :ssl.connect(String.to_charlist(host), port, connect_opts(host, opts, extra), timeout)
  end

  defp connect_opts(host, opts, extra) do
    [
      mode: :binary,
      active: false,
      depth: Keyword.get(opts, :depth, 10),
      cacerts: cacerts(opts),
      server_name_indication: String.to_charlist(host)
    ]
    |> Keyword.merge(client_auth_opts(opts))
    |> Keyword.merge(extra)
    |> Keyword.merge(Keyword.get(opts, :ssl_opts, []))
  end

  # Thread client-certificate options for mutual TLS when provided.
  defp client_auth_opts(opts) do
    Enum.reduce([:cert, :certfile, :key, :keyfile], [], fn key, acc ->
      case Keyword.get(opts, key) do
        nil -> acc
        value -> Keyword.put(acc, key, value)
      end
    end)
  end

  defp capture_fun(collector) do
    fn cert, event, state ->
      Agent.update(collector, fn acc -> [cert | acc] end)

      case event do
        {:bad_cert, _reason} -> {:valid, state}
        {:extension, _ext} -> {:unknown, state}
        :valid -> {:valid, state}
        :valid_peer -> {:valid, state}
      end
    end
  end

  defp collected(collector) do
    collector
    |> Agent.get(&Enum.reverse/1)
    |> Enum.map(&:public_key.pkix_encode(:OTPCertificate, &1, :otp))
    |> Enum.uniq()
  end

  defp leaf_der(socket) do
    case :ssl.peercert(socket) do
      {:ok, der} -> der
      _ -> nil
    end
  end

  defp order_chain(nil, collected), do: collected

  defp order_chain(leaf, collected) do
    # Re-encode the leaf the same way collected certs were, to dedup reliably,
    # but return the original leaf DER first (important for pinning).
    leaf_reencoded =
      leaf
      |> X509.Certificate.from_der!()
      |> then(&:public_key.pkix_encode(:OTPCertificate, &1, :otp))

    [leaf | Enum.reject(collected, &(&1 == leaf_reencoded))]
  end

  defp cacerts(opts) do
    case Keyword.get(opts, :cacerts) do
      nil -> default_cacerts()
      certs -> certs
    end
  end

  defp default_cacerts do
    if Code.ensure_loaded?(CAStore) do
      CAStore.file_path()
      |> File.read!()
      |> :public_key.pem_decode()
      |> Enum.map(fn {_type, der, _cipher} -> der end)
    else
      :public_key.cacerts_get()
    end
  end
end
