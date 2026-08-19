defmodule Vouch.DNS do
  @moduledoc """
  Standalone DNS resolution checks (Layer 1). Confirms a hostname resolves and
  returns its addresses. No trust semantics — just name resolution.

  Usable on its own, no pipeline required.
  """

  @default_timeout 5_000

  @typedoc "Address family to resolve: IPv4, IPv6, or both."
  @type family :: :inet | :inet6 | :any

  @doc """
  Resolve `host` to a list of IP address tuples.

  Options:

    * `:family` — `:inet` (IPv4, default), `:inet6`, or `:any` (both, IPv4 first)
    * `:timeout` — resolution timeout in ms (default #{@default_timeout})

      iex> match?({:ok, [_ | _]}, Vouch.DNS.resolve("localhost"))
      true
  """
  @spec resolve(String.t(), keyword()) :: {:ok, [:inet.ip_address()]} | {:error, Vouch.Error.t()}
  def resolve(host, opts \\ []) when is_binary(host) do
    timeout = Keyword.get(opts, :timeout, @default_timeout)
    hostname = String.to_charlist(host)

    resolved =
      opts
      |> Keyword.get(:family, :inet)
      |> families()
      |> Enum.reduce({:error, :nxdomain}, fn
        family, {:error, _} -> getaddrs(hostname, family, timeout)
        _family, {:ok, _} = ok -> ok
      end)

    case resolved do
      {:ok, []} -> {:error, Vouch.Error.new(:no_records, check: :dns, meta: %{host: host})}
      {:ok, _} = ok -> ok
      {:error, reason} -> {:error, Vouch.Error.new(reason, check: :dns, meta: %{host: host})}
    end
  end

  @doc "Return true when `host` resolves to at least one address."
  @spec resolvable?(String.t(), keyword()) :: boolean()
  def resolvable?(host, opts \\ []), do: match?({:ok, [_ | _]}, resolve(host, opts))

  defp families(:any), do: [:inet, :inet6]
  defp families(family), do: [family]

  # :inet.getaddrs/2 has no timeout argument, so enforce one via a Task.
  defp getaddrs(hostname, family, timeout) do
    task = Task.async(fn -> :inet.getaddrs(hostname, family) end)

    case Task.yield(task, timeout) || Task.shutdown(task) do
      {:ok, {:ok, addrs}} -> {:ok, addrs}
      {:ok, {:error, reason}} -> {:error, reason}
      _ -> {:error, :timeout}
    end
  end
end
