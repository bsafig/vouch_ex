defmodule VouchTest.Certs do
  @moduledoc """
  Test helpers for generating a throwaway CA, leaf certificates, CRLs, and signed
  OCSP responses so the Layer-2 checks can be exercised fully offline.
  """

  require Record

  @hrl "public_key/include/OTP-PUB-KEY.hrl"

  Record.defrecordp(:ocsp_response, :OCSPResponse, Record.extract(:OCSPResponse, from_lib: @hrl))

  Record.defrecordp(
    :response_bytes,
    :ResponseBytes,
    Record.extract(:ResponseBytes, from_lib: @hrl)
  )

  Record.defrecordp(
    :basic_response,
    :BasicOCSPResponse,
    Record.extract(:BasicOCSPResponse, from_lib: @hrl)
  )

  Record.defrecordp(:response_data, :ResponseData, Record.extract(:ResponseData, from_lib: @hrl))

  Record.defrecordp(
    :single_response,
    :SingleResponse,
    Record.extract(:SingleResponse, from_lib: @hrl)
  )

  Record.defrecordp(:cert_id, :CertID, Record.extract(:CertID, from_lib: @hrl))
  Record.defrecordp(:revoked_info, :RevokedInfo, Record.extract(:RevokedInfo, from_lib: @hrl))

  Record.defrecordp(
    :alg_id,
    :AlgorithmIdentifier,
    Record.extract(:AlgorithmIdentifier, from_lib: @hrl)
  )

  Record.defrecordp(:certificate, :Certificate, Record.extract(:Certificate, from_lib: @hrl))

  Record.defrecordp(
    :tbs_certificate,
    :TBSCertificate,
    Record.extract(:TBSCertificate, from_lib: @hrl)
  )

  Record.defrecordp(
    :spki,
    :SubjectPublicKeyInfo,
    Record.extract(:SubjectPublicKeyInfo, from_lib: @hrl)
  )

  @id_pkix_ocsp_basic {1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
  @sha1_alg {1, 3, 14, 3, 2, 26}
  @ecdsa_sha256 {1, 2, 840, 10045, 4, 3, 2}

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

  @doc "Generate a subordinate CA signed by `ca_cert`/`ca_key`. Returns `{cert, key}`."
  def intermediate(ca_cert, ca_key, cn \\ "Vouch Test Sub-CA") do
    key = X509.PrivateKey.new_ec(:secp256r1)
    pub = X509.PublicKey.derive(key)
    cert = X509.Certificate.new(pub, "/CN=#{cn}", ca_cert, ca_key, template: :root_ca)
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

  @doc """
  Build a DER-encoded OCSP response for `leaf`, signed by `ca_cert`/`ca_key`.

  Options:

    * `:status` — `:good` (default) or `:revoked`
    * `:this_update` / `:next_update` — `DateTime`s bounding the response's
      validity (default: now and now + 1 day)
    * `:signer_key` — private key to sign with (default `ca_key`, i.e. the issuer
      signs directly)
    * `:certs` — a list of `X509` certificates to embed (e.g. a delegated
      responder cert); omitted by default
  """
  def ocsp_response(leaf, ca_cert, ca_key, opts \\ []) do
    now = DateTime.utc_now()
    this_update = Keyword.get(opts, :this_update, now)
    next_update = Keyword.get(opts, :next_update, DateTime.add(now, 1, :day))
    signer_key = Keyword.get(opts, :signer_key, ca_key)

    cert_status =
      case Keyword.get(opts, :status, :good) do
        :good ->
          {:good, :NULL}

        :revoked ->
          {:revoked, revoked_info(revocationTime: gtime(now), revocationReason: :asn1_NOVALUE)}
      end

    single =
      single_response(
        certID: cert_id_for(leaf, ca_cert),
        certStatus: cert_status,
        thisUpdate: gtime(this_update),
        nextUpdate: gtime(next_update),
        singleExtensions: :asn1_NOVALUE
      )

    ca_subject = certificate(:public_key.pkix_decode_cert(der(ca_cert), :plain), :tbsCertificate)

    tbs =
      response_data(
        version: 0,
        responderID: {:byName, tbs_certificate(ca_subject, :subject)},
        producedAt: gtime(now),
        responses: [single],
        responseExtensions: :asn1_NOVALUE
      )

    signature = :public_key.sign(:public_key.der_encode(:ResponseData, tbs), :sha256, signer_key)

    embedded =
      case Keyword.get(opts, :certs) do
        nil -> :asn1_NOVALUE
        list -> Enum.map(list, &:public_key.der_decode(:Certificate, der(&1)))
      end

    basic =
      basic_response(
        tbsResponseData: tbs,
        signatureAlgorithm: alg_id(algorithm: @ecdsa_sha256, parameters: :asn1_NOVALUE),
        signature: signature,
        certs: embedded
      )

    ocsp_response(
      responseStatus: :successful,
      responseBytes:
        response_bytes(
          responseType: @id_pkix_ocsp_basic,
          response: :public_key.der_encode(:BasicOCSPResponse, basic)
        )
    )
    |> then(&:public_key.der_encode(:OCSPResponse, &1))
  end

  @doc "Build a DER OCSP response whose top-level `responseStatus` is not successful."
  def ocsp_unsuccessful(status \\ :tryLater) do
    ocsp_response(responseStatus: status, responseBytes: :asn1_NOVALUE)
    |> then(&:public_key.der_encode(:OCSPResponse, &1))
  end

  @doc "Generate a delegated OCSP responder leaf carrying the id-kp-OCSPSigning EKU."
  def ocsp_responder(ca_cert, ca_key) do
    key = X509.PrivateKey.new_ec(:secp256r1)
    pub = X509.PublicKey.derive(key)

    cert =
      X509.Certificate.new(pub, "/CN=Vouch OCSP Responder", ca_cert, ca_key,
        extensions: [
          ext_key_usage: X509.Certificate.Extension.ext_key_usage([:ocspSigning])
        ]
      )

    {cert, key}
  end

  # OCSP CertID over SHA-1 issuer name/key hashes + leaf serial.
  defp cert_id_for(leaf, ca_cert) do
    ca_plain = :public_key.pkix_decode_cert(der(ca_cert), :plain)
    ca_tbs = certificate(ca_plain, :tbsCertificate)
    name_der = :public_key.der_encode(:Name, tbs_certificate(ca_tbs, :subject))
    key_bits = spki(tbs_certificate(ca_tbs, :subjectPublicKeyInfo), :subjectPublicKey)

    leaf_tbs = certificate(:public_key.pkix_decode_cert(der(leaf), :plain), :tbsCertificate)

    cert_id(
      hashAlgorithm: alg_id(algorithm: @sha1_alg, parameters: :asn1_NOVALUE),
      issuerNameHash: :crypto.hash(:sha, name_der),
      issuerKeyHash: :crypto.hash(:sha, key_bits),
      serialNumber: tbs_certificate(leaf_tbs, :serialNumber)
    )
  end

  defp gtime(dt), do: dt |> Calendar.strftime("%Y%m%d%H%M%SZ") |> String.to_charlist()
end
