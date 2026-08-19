defmodule Vouch.Digest do
  @moduledoc """
  Standalone payload-integrity checks (Layer 3).

  Verifies that a response body matches the `Content-Digest` header defined by
  [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530). The header is an RFC 8941
  dictionary of `algorithm=:base64-digest:` entries, e.g.

      content-digest: sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:

  The logic is pure and does no I/O, so it is fully usable and testable on its
  own — feed it a body and a header value.
  """

  @typedoc "A supported digest algorithm."
  @type algorithm :: :sha256 | :sha512

  @algorithms %{"sha-256" => :sha256, "sha-512" => :sha512}
  @names %{sha256: "sha-256", sha512: "sha-512"}

  @doc """
  Compute a `Content-Digest` header value for `body` over the given `algorithms`
  (default `[:sha256]`).

      Vouch.Digest.content_digest("hello", [:sha256])
      #=> "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:"
  """
  @spec content_digest(binary(), [algorithm()]) :: String.t()
  def content_digest(body, algorithms \\ [:sha256]) when is_binary(body) do
    algorithms
    |> Enum.map(fn algo ->
      "#{@names[algo]}=:#{Base.encode64(hash(algo, body))}:"
    end)
    |> Enum.join(", ")
  end

  @doc """
  Verify `body` against a `Content-Digest` header value.

  Every algorithm we recognize in the header must match; unrecognized
  algorithms are ignored. At least one recognized algorithm must be present.

      Vouch.Digest.verify(body, "sha-256=:...:")
      #=> :ok | {:error, %Vouch.Error{reason: :digest_mismatch}}
  """
  @spec verify(binary(), String.t()) :: :ok | {:error, Vouch.Error.t()}
  def verify(body, header) when is_binary(body) and is_binary(header) do
    case do_verify(body, header) do
      :ok -> :ok
      {:error, reason} -> {:error, Vouch.Error.new(reason, check: :digest)}
    end
  end

  defp do_verify(body, header) do
    with {:ok, entries} <- parse(header) do
      recognized = Enum.filter(entries, fn {algo, _} -> Map.has_key?(@algorithms, algo) end)

      cond do
        recognized == [] ->
          {:error, :unsupported_algorithm}

        Enum.all?(recognized, fn {algo, digest} ->
          hash(@algorithms[algo], body) == digest
        end) ->
          :ok

        true ->
          {:error, :digest_mismatch}
      end
    end
  end

  @doc "Parse a `Content-Digest` header into `{algorithm, raw-digest}` pairs."
  @spec parse(String.t()) :: {:ok, [{String.t(), binary()}]} | {:error, :malformed}
  def parse(header) when is_binary(header) do
    header
    |> String.split(",")
    |> Enum.reject(&(String.trim(&1) == ""))
    |> Enum.reduce_while({:ok, []}, fn entry, {:ok, acc} ->
      case parse_entry(entry) do
        {:ok, pair} -> {:cont, {:ok, [pair | acc]}}
        :error -> {:halt, {:error, :malformed}}
      end
    end)
    |> case do
      {:ok, pairs} -> {:ok, Enum.reverse(pairs)}
      error -> error
    end
  end

  defp parse_entry(entry) do
    with [algo, value] <- String.split(String.trim(entry), "=", parts: 2),
         {:ok, raw} <- decode_byte_seq(String.trim(value)) do
      {:ok, {String.downcase(algo), raw}}
    else
      _ -> :error
    end
  end

  # RFC 8941 byte-sequence: colon-delimited base64.
  defp decode_byte_seq(":" <> rest) do
    case String.split(rest, ":", parts: 2) do
      [b64, ""] -> Base.decode64(b64)
      _ -> :error
    end
  end

  defp decode_byte_seq(_), do: :error

  defp hash(:sha256, body), do: :crypto.hash(:sha256, body)
  defp hash(:sha512, body), do: :crypto.hash(:sha512, body)
end
