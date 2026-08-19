defmodule Vouch.Attestation do
  @moduledoc """
  Standalone remote-attestation hook (Layer 3).

  Attestation formats are many and fast-moving — TPM quotes, AWS Nitro Enclave
  documents, Intel SGX/TDX quotes, Google confidential-space tokens. Rather than
  bake in one, Vouch provides the *hook*: you supply the verifier, Vouch runs it
  in the right place in the trust chain and folds its verdict into the report.

  A verifier is either:

    * a module implementing the `Vouch.Attestation.Verifier` behaviour, or
    * a function — `(evidence -> result)` or `(evidence, opts -> result)`

  where `result` is `:ok`, `{:ok, claims}`, or `{:error, reason}`. A bare `:ok`
  is normalized to `{:ok, %{}}`.

  A verifier's own `{:error, reason}` is returned *verbatim* — attestation formats
  define their own error vocabularies, so Vouch does not reinterpret them. Vouch's
  own failures (no/invalid verifier, a raising verifier) use `%Vouch.Error{}` like
  every other core.

      Vouch.Attestation.verify(quote_bytes, verifier: MyApp.NitroVerifier)
      #=> {:ok, %{pcrs: %{...}}}
  """

  @type evidence :: term()
  @type claims :: map()
  @type result :: :ok | {:ok, claims()} | {:error, term()}

  defmodule Verifier do
    @moduledoc """
    Behaviour for a pluggable attestation verifier. Implement `verify/2` to
    validate `evidence` (a token, quote, or document) and return the claims it
    establishes.
    """

    @callback verify(evidence :: term(), opts :: keyword()) :: Vouch.Attestation.result()
  end

  @doc """
  Verify `evidence` with the configured verifier.

  Options:

    * `:verifier` — a `Verifier` module or a 1-/2-arity function (required)

  Any remaining options are passed through to the verifier. Always returns
  `{:ok, claims}` or `{:error, reason}`.
  """
  @spec verify(evidence(), keyword()) :: {:ok, claims()} | {:error, term()}
  def verify(evidence, opts) do
    {verifier, rest} = Keyword.pop(opts, :verifier)

    verifier
    |> dispatch(evidence, rest)
    |> normalize()
  end

  defp dispatch(nil, _evidence, _opts),
    do: {:error, Vouch.Error.new(:no_verifier, check: :attestation)}

  defp dispatch(fun, evidence, _opts) when is_function(fun, 1),
    do: safely(fn -> fun.(evidence) end)

  defp dispatch(fun, evidence, opts) when is_function(fun, 2),
    do: safely(fn -> fun.(evidence, opts) end)

  defp dispatch(module, evidence, opts) when is_atom(module) do
    if Code.ensure_loaded?(module) and function_exported?(module, :verify, 2) do
      safely(fn -> module.verify(evidence, opts) end)
    else
      {:error, Vouch.Error.new(:invalid_verifier, check: :attestation, meta: %{module: module})}
    end
  end

  defp safely(fun) do
    fun.()
  rescue
    e -> {:error, Vouch.Error.new(:attestation_error, check: :attestation, meta: %{exception: e})}
  end

  # A verifier's own {:error, reason} passes through verbatim; only a non-conforming
  # return value becomes a Vouch error.
  defp normalize(:ok), do: {:ok, %{}}
  defp normalize({:ok, claims}) when is_map(claims), do: {:ok, claims}
  defp normalize({:error, _} = error), do: error

  defp normalize(other),
    do:
      {:error,
       Vouch.Error.new(:attestation_error,
         check: :attestation,
         meta: %{detail: {:invalid_result, other}}
       )}
end
