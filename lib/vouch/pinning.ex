defmodule Vouch.Pinning do
  @moduledoc """
  Standalone certificate / public-key pinning (Layer 2).

  Pins are HPKP-style SPKI fingerprints: the base64 SHA-256 of a certificate's
  DER-encoded `SubjectPublicKeyInfo`, formatted as `"sha256//<base64>"`. These
  match the pins OpenSSL and browsers produce, so operators can reuse existing
  pin values.

  The comparison logic is pure and does no I/O, so it is fully usable and
  testable on its own — the reference example of the functional-core layer.
  """

  @type pin :: String.t()

  @doc """
  Verify that at least one certificate in `chain` matches one of the configured
  `:spki` pins.

  `chain` is a list of DER-encoded certificates (leaf first). `:spki` may be a
  single pin string or a list.

      Vouch.Pinning.verify(chain, spki: "sha256//abc...")
      #=> :ok | {:error, %Vouch.Error{reason: :no_pin_match}}
  """
  @spec verify([binary()], keyword()) :: :ok | {:error, Vouch.Error.t()}
  def verify(chain, opts) when is_list(chain) do
    pins = opts |> Keyword.fetch!(:spki) |> List.wrap() |> MapSet.new()

    matched? =
      Enum.any?(chain, fn der ->
        case pin_for_cert(der) do
          {:ok, pin} -> MapSet.member?(pins, pin)
          {:error, _} -> false
        end
      end)

    if matched?,
      do: :ok,
      else:
        {:error,
         Vouch.Error.new(:no_pin_match, check: :pinning, meta: %{pins: MapSet.size(pins)})}
  end

  @doc "Compute the SPKI pin for a DER-encoded certificate."
  @spec pin_for_cert(binary()) :: {:ok, pin()} | {:error, Vouch.Error.t()}
  def pin_for_cert(cert_der) when is_binary(cert_der) do
    with {:ok, spki_der} <- spki_der(cert_der) do
      {:ok, pin_for_spki(spki_der)}
    end
  end

  @doc """
  Compute the SPKI pin from raw DER-encoded `SubjectPublicKeyInfo` bytes.

  This is the pure primitive underneath pinning — deterministic, no I/O.
  """
  @spec pin_for_spki(binary()) :: pin()
  def pin_for_spki(spki_der) when is_binary(spki_der) do
    "sha256//" <> Base.encode64(:crypto.hash(:sha256, spki_der))
  end

  @doc "True when `pin` matches the SPKI pin of the given DER `SubjectPublicKeyInfo`."
  @spec matches?(binary(), pin()) :: boolean()
  def matches?(spki_der, pin) when is_binary(spki_der) and is_binary(pin),
    do: pin_for_spki(spki_der) == pin

  # Extract the DER-encoded SubjectPublicKeyInfo from a DER certificate.
  #
  # NOTE: verify this against the installed `x509` version after `mix deps.get`.
  # `to_der(wrap: true)` must emit the SubjectPublicKeyInfo exactly as it appears
  # in the certificate for pins to match externally-generated values.
  defp spki_der(cert_der) do
    spki =
      cert_der
      |> X509.Certificate.from_der!()
      |> X509.Certificate.public_key()
      |> X509.PublicKey.to_der(wrap: true)

    {:ok, spki}
  rescue
    e -> {:error, Vouch.Error.new(:invalid_certificate, check: :pinning, meta: %{exception: e})}
  end
end
