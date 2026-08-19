defmodule Vouch.Revocation do
  @moduledoc """
  Standalone certificate revocation checking (Layer 2) via CRLs.

  Given a peer chain, this verifies the leaf has not been revoked by its issuer:
  it validates the CRL's signature against the issuer certificate and checks
  whether the leaf's serial number appears in the revoked list.

  The CRL can be supplied explicitly (`:crl_der`) — the recommended path when a
  cache or CRL feed is available — or fetched from the leaf's CRL Distribution
  Point over HTTP. OCSP support (and response caching in
  `Vouch.Cache.OCSPCache`) is the planned next step.

  Usable on its own, no pipeline required.
  """

  require Record

  Record.defrecordp(
    :otp_certificate,
    :OTPCertificate,
    Record.extract(:OTPCertificate, from_lib: "public_key/include/public_key.hrl")
  )

  Record.defrecordp(
    :otp_tbs_certificate,
    :OTPTBSCertificate,
    Record.extract(:OTPTBSCertificate, from_lib: "public_key/include/public_key.hrl")
  )

  @type status :: :good | :unknown

  @doc """
  Check the revocation status of the leaf of `chain` (DER, leaf first).

  Options:

    * `:crl_der` — a DER-encoded CRL to check against (skips fetching)
    * `:issuer_der` — the issuer cert DER (defaults to the 2nd cert in the chain)
    * `:timeout` — CRL fetch timeout in ms (default 5000)

  Returns `{:ok, :good}` (not revoked), `{:ok, :unknown}` (no issuer/CRL to
  check against), or `{:error, %Vouch.Error{}}` (notably `reason: :revoked`).
  """
  @spec check([binary()], keyword()) :: {:ok, status()} | {:error, Vouch.Error.t()}
  def check(chain, opts \\ [])
  def check([], _opts), do: {:error, error(:empty_chain)}

  def check([leaf | rest], opts) do
    issuer = Keyword.get(opts, :issuer_der) || List.first(rest)

    cond do
      is_nil(issuer) ->
        {:ok, :unknown}

      true ->
        with {:ok, crl_der} <- crl_der(leaf, opts) do
          evaluate(leaf, issuer, crl_der)
        end
    end
  end

  defp crl_der(leaf, opts) do
    case Keyword.get(opts, :crl_der) do
      nil -> fetch_crl(leaf, Keyword.get(opts, :timeout, 5_000))
      der when is_binary(der) -> {:ok, der}
    end
  end

  defp evaluate(leaf_der, issuer_der, crl_der) do
    crl = X509.CRL.from_der!(crl_der)
    issuer = X509.Certificate.from_der!(issuer_der)

    cond do
      not X509.CRL.valid?(crl, issuer) -> {:error, error(:crl_signature_invalid)}
      cert_serial(leaf_der) in revoked_serials(crl) -> {:error, error(:revoked)}
      true -> {:ok, :good}
    end
  rescue
    e -> {:error, error(:invalid_certificate, %{exception: e})}
  end

  defp revoked_serials(crl) do
    crl |> X509.CRL.list() |> Enum.map(&X509.CRL.Entry.serial/1)
  end

  defp cert_serial(der) do
    otp = :public_key.pkix_decode_cert(der, :otp)
    tbs = otp_certificate(otp, :tbsCertificate)
    otp_tbs_certificate(tbs, :serialNumber)
  end

  # --- Best-effort CRL fetch from the leaf's CRL Distribution Points. ---
  # Network-only path; the tested path supplies `:crl_der` explicitly.
  defp fetch_crl(leaf_der, timeout) do
    case cdp_urls(leaf_der) do
      [url | _] -> http_get(url, timeout)
      [] -> {:error, error(:no_crl_distribution_point)}
    end
  rescue
    e -> {:error, error(:crl_fetch_failed, %{exception: e})}
  end

  defp cdp_urls(leaf_der) do
    otp = :public_key.pkix_decode_cert(leaf_der, :otp)
    tbs = otp_certificate(otp, :tbsCertificate)
    extensions = otp_tbs_certificate(tbs, :extensions) || []

    Enum.find_value(extensions, [], fn
      {:Extension, {2, 5, 29, 31}, _critical, points} -> uris(points)
      _ -> false
    end)
  end

  defp uris(points) do
    for {:DistributionPoint, {:fullName, names}, _reason, _issuer} <- points,
        {:uniformResourceIdentifier, uri} <- names,
        url = to_string(uri),
        String.starts_with?(url, "http") do
      url
    end
  end

  defp http_get(url, timeout) do
    :inets.start()

    case :httpc.request(:get, {String.to_charlist(url), []}, [{:timeout, timeout}],
           body_format: :binary
         ) do
      {:ok, {{_v, 200, _r}, _headers, body}} ->
        {:ok, body}

      {:ok, {{_v, status, _r}, _headers, _body}} ->
        {:error, error(:crl_fetch_failed, %{detail: {:http_status, status}})}

      {:error, reason} ->
        {:error, error(:crl_fetch_failed, %{detail: reason})}
    end
  end

  defp error(reason, meta \\ %{}),
    do: Vouch.Error.new(reason, check: :revocation, meta: meta)
end
