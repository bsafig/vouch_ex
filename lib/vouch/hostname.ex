defmodule Vouch.Hostname do
  @moduledoc """
  Standalone hostname verification (Layer 2): does the leaf certificate actually
  identify the host we connected to? Checks the Subject Alternative Name (and
  legacy CN) against the expected hostname per RFC 6125, via
  `:public_key.pkix_verify_hostname/3`.

  Wildcard SANs (e.g. `*.example.com`) are matched using OTP's HTTPS match
  function, so a cert for `*.github.com` correctly identifies `api.github.com` —
  without it, `pkix_verify_hostname` does a literal comparison and rejects every
  wildcard cert on the public web.

  Usable on its own, no pipeline required.
  """

  @doc """
  Verify that `cert_der` (a DER-encoded leaf certificate) is valid for `hostname`.

      Vouch.Hostname.verify(leaf_der, "example.com")
      #=> :ok | {:error, %Vouch.Error{reason: :hostname_mismatch}}
  """
  @spec verify(binary(), String.t()) :: :ok | {:error, Vouch.Error.t()}
  def verify(cert_der, hostname) when is_binary(cert_der) and is_binary(hostname) do
    if matches?(cert_der, hostname) do
      :ok
    else
      {:error, Vouch.Error.new(:hostname_mismatch, check: :hostname, meta: %{hostname: hostname})}
    end
  rescue
    e ->
      {:error, Vouch.Error.new(:invalid_certificate, check: :hostname, meta: %{exception: e})}
  end

  @doc "Return true when `cert_der` is valid for `hostname`."
  @spec matches?(binary(), String.t()) :: boolean()
  def matches?(cert_der, hostname) when is_binary(cert_der) and is_binary(hostname) do
    cert = X509.Certificate.from_der!(cert_der)

    :public_key.pkix_verify_hostname(cert, [{:dns_id, String.to_charlist(hostname)}],
      match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
    )
  end
end
