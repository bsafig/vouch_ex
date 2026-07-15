defmodule VouchTest.Certs do
  @moduledoc """
  Test helpers for generating a throwaway CA, leaf certificates, and CRLs so the
  Layer-2 checks can be exercised fully offline.
  """

  @doc "Generate a self-signed root CA. Returns `{cert, key}`."
  def ca(cn \\ "Vouch Test CA") do
    key = X509.PrivateKey.new_ec(:secp256r1)
    cert = X509.Certificate.self_signed(key, "/CN=#{cn}", template: :root_ca)
    {cert, key}
  end

  @doc "Generate a leaf certificate signed by `ca_cert`/`ca_key` with the given DNS SANs."
  def leaf(ca_cert, ca_key, names \\ ["localhost"]) do
    key = X509.PrivateKey.new_ec(:secp256r1)
    pub = X509.PublicKey.derive(key)

    cert =
      X509.Certificate.new(
        pub,
        "/CN=#{hd(names)}",
        ca_cert,
        ca_key,
        extensions: [subject_alt_name: X509.Certificate.Extension.subject_alt_name(names)]
      )

    {cert, key}
  end

  @doc "DER-encode a certificate."
  def der(cert), do: X509.Certificate.to_der(cert)

  @doc "Build a DER-encoded CRL signed by the CA that revokes the given certificates."
  def crl(revoked_certs, ca_cert, ca_key) do
    entries = Enum.map(revoked_certs, &X509.CRL.Entry.new(&1, DateTime.utc_now()))

    entries
    |> X509.CRL.new(ca_cert, ca_key)
    |> X509.CRL.to_der()
  end

  @doc "PEM/DER private key entry suitable for `:ssl` `:key` option."
  def key_entry(key), do: {:ECPrivateKey, X509.PrivateKey.to_der(key)}
end
