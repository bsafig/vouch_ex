defmodule Vouch.Reachability do
  @moduledoc """
  Standalone network-reachability checks (Layer 1). No TLS, no trust — just
  liveness. Usable on its own, no pipeline required.
  """

  @default_timeout 5_000

  @doc """
  Verify that a TCP connection to `host:port` can be established, then close it.

      Vouch.Reachability.tcp("example.com", 443)
      #=> :ok
  """
  @spec tcp(String.t(), :inet.port_number(), keyword()) :: :ok | {:error, Vouch.Error.t()}
  def tcp(host, port, opts \\ []) when is_binary(host) and is_integer(port) do
    timeout = Keyword.get(opts, :timeout, @default_timeout)

    case :gen_tcp.connect(String.to_charlist(host), port, [:binary, active: false], timeout) do
      {:ok, socket} ->
        :gen_tcp.close(socket)
        :ok

      {:error, :timeout} ->
        {:error, error(:timeout, host, port, :timeout)}

      {:error, reason} ->
        {:error, error(:unreachable, host, port, reason)}
    end
  end

  defp error(reason, host, port, detail),
    do: Vouch.Error.new(reason, check: :tcp, meta: %{host: host, port: port, detail: detail})
end
