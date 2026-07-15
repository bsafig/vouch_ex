defmodule Vouch.ChainValidation do
  @moduledoc """
  Standalone X.509 certificate chain validation (Layer 2). Validates a peer
  certificate chain up to a trusted anchor using `:public_key.pkix_path_validation/3`
  — verifying signatures, validity periods, and basic constraints along the path.

  Trust anchors default to the CAStore bundle; pass `:trust_anchors` (a list of
  DER-encoded CA certificates) to validate against a custom root, e.g. a private
  CA or a test fixture.

  Usable on its own, no pipeline required.
  """

  @doc """
  Validate `chain` (DER-encoded certificates, leaf first) up to a trust anchor.

  Options:

    * `:trust_anchors` — list of DER-encoded CA certs (default: CAStore bundle)

      Vouch.ChainValidation.validate([leaf_der, intermediate_der], trust_anchors: [ca_der])
      #=> :ok | {:error, reason}
  """
  @spec validate([binary()], keyword()) :: :ok | {:error, term()}
  def validate(chain, opts \\ [])
  def validate([], _opts), do: {:error, :empty_chain}

  def validate(chain, opts) when is_list(chain) do
    anchors = trust_anchors(opts)
    # pkix_path_validation wants the path ordered anchor-issued -> leaf.
    path = Enum.reverse(chain)
    top = hd(path)

    case find_anchor(anchors, top) do
      nil ->
        {:error, :no_trust_anchor}

      anchor ->
        case :public_key.pkix_path_validation(anchor, path, []) do
          {:ok, _info} -> :ok
          {:error, {:bad_cert, reason}} -> {:error, {:bad_cert, reason}}
          {:error, reason} -> {:error, reason}
        end
    end
  end

  defp trust_anchors(opts) do
    case Keyword.get(opts, :trust_anchors) do
      nil -> castore_anchors()
      ders when is_list(ders) -> ders
    end
  end

  defp find_anchor(anchors, top_der) do
    issuer = top_der |> X509.Certificate.from_der!() |> X509.Certificate.issuer() |> normalize()

    Enum.find(anchors, fn anchor ->
      subject =
        anchor |> X509.Certificate.from_der!() |> X509.Certificate.subject() |> normalize()

      subject == issuer
    end)
  end

  defp normalize(rdn), do: :public_key.pkix_normalize_name(rdn)

  defp castore_anchors do
    if Code.ensure_loaded?(CAStore) do
      CAStore.file_path()
      |> File.read!()
      |> :public_key.pem_decode()
      |> Enum.map(fn {_type, der, _cipher} -> der end)
    else
      Enum.map(:public_key.cacerts_get(), &der_of/1)
    end
  end

  # OTP's cacerts_get/0 returns combined entries; extract the DER.
  defp der_of({:cert, der}), do: der
  defp der_of(der) when is_binary(der), do: der
end
