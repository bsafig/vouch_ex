defmodule Vouch.HTTP do
  @moduledoc """
  Standalone HTTP(S) health checks (Layer 1). Performs a request and reports
  whether the endpoint answered with an acceptable status.

  Built on Mint. Over HTTPS this performs a TLS handshake with peer verification
  (via CAStore); to check pure liveness of an endpoint with an untrusted
  certificate, pass `transport_opts: [verify: :verify_none]`. Deeper transport
  trust is the job of the Layer-2 checks.

  Usable on its own, no pipeline required.
  """

  @default_timeout 5_000
  @default_path "/"
  @default_method "GET"
  @default_expected 200..399

  @typedoc "Health result: the observed status and whether it is acceptable."
  @type health :: %{status: non_neg_integer(), healthy?: boolean()}

  @doc """
  Request `host` and report health.

  Options:

    * `:scheme` — `:https` (default) or `:http`
    * `:port` — defaults to 443 (https) / 80 (http)
    * `:path` — request path (default "/")
    * `:method` — "GET" (default) or "HEAD"
    * `:timeout` — total timeout in ms (default #{@default_timeout})
    * `:expected_status` — a `Range` or list of acceptable statuses (default `200..399`)
    * `:transport_opts` — extra options for Mint's transport (e.g. TLS options)
  """
  @spec health(String.t(), keyword()) :: {:ok, health()} | {:error, Vouch.Error.t()}
  def health(host, opts \\ []) when is_binary(host) do
    scheme = Keyword.get(opts, :scheme, :https)
    port = Keyword.get(opts, :port, default_port(scheme))
    path = Keyword.get(opts, :path, @default_path)
    method = Keyword.get(opts, :method, @default_method)
    timeout = Keyword.get(opts, :timeout, @default_timeout)
    expected = Keyword.get(opts, :expected_status, @default_expected)
    transport_opts = Keyword.merge([timeout: timeout], Keyword.get(opts, :transport_opts, []))

    case request(scheme, host, port, method, path, timeout, transport_opts) do
      {:ok, status} ->
        {:ok, %{status: status, healthy?: acceptable?(status, expected)}}

      {:error, :timeout} ->
        {:error, Vouch.Error.new(:timeout, check: :http, meta: %{host: host, port: port})}

      {:error, reason} ->
        {:error,
         Vouch.Error.new(:unreachable,
           check: :http,
           meta: %{host: host, port: port, detail: reason}
         )}
    end
  end

  @doc "Return true when the endpoint responds with an acceptable status."
  @spec healthy?(String.t(), keyword()) :: boolean()
  def healthy?(host, opts \\ []), do: match?({:ok, %{healthy?: true}}, health(host, opts))

  defp request(scheme, host, port, method, path, timeout, transport_opts) do
    deadline = System.monotonic_time(:millisecond) + timeout

    case Mint.HTTP.connect(scheme, host, port, transport_opts: transport_opts) do
      {:ok, conn} ->
        result =
          case Mint.HTTP.request(conn, method, path, [{"user-agent", "vouch"}], nil) do
            {:ok, conn, ref} -> recv_status(conn, ref, deadline)
            {:error, _conn, reason} -> {:error, reason}
          end

        _ = Mint.HTTP.close(conn)
        result

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp recv_status(conn, ref, deadline) do
    timeout = max(deadline - System.monotonic_time(:millisecond), 0)

    receive do
      message ->
        case Mint.HTTP.stream(conn, message) do
          {:ok, conn, responses} ->
            case status_from(responses, ref) do
              nil -> recv_status(conn, ref, deadline)
              status -> {:ok, status}
            end

          {:error, _conn, reason, _responses} ->
            {:error, reason}

          :unknown ->
            recv_status(conn, ref, deadline)
        end
    after
      timeout -> {:error, :timeout}
    end
  end

  defp status_from(responses, ref) do
    Enum.find_value(responses, fn
      {:status, ^ref, status} -> status
      _ -> nil
    end)
  end

  defp acceptable?(status, %Range{} = range), do: status in range
  defp acceptable?(status, list) when is_list(list), do: status in list

  defp default_port(:https), do: 443
  defp default_port(:http), do: 80
end
