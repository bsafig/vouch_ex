defmodule Vouch.OCSP do
  @moduledoc """
  Standalone OCSP revocation checking (Layer 2) via RFC 6960.

  Where `Vouch.Revocation` answers "is this cert on a CRL?", this answers the
  same question through the Online Certificate Status Protocol: it builds an OCSP
  request for a leaf/issuer pair, sends it to the responder named in the leaf's
  Authority Information Access (AIA) extension, and verifies the signed response.

  A response can be supplied explicitly (`:ocsp_response_der` — the tested,
  offline path, e.g. an OCSP-stapled response from the TLS handshake) or fetched
  over HTTP from the responder URL. Responses are validated end to end:

    * the top-level `responseStatus` is `:successful`
    * the `BasicOCSPResponse` signature verifies against the issuer, or against a
      delegated responder certificate the issuer signed that carries the
      id-kp-OCSPSigning extended-key-usage
    * a `SingleResponse` matches the leaf's `CertID`
    * the response is time-valid (`thisUpdate <= now <= nextUpdate`)

  Usable on its own, no pipeline required. `Vouch.Cache.OCSPCache` layers
  `nextUpdate`-honoring caching on top of `check/2`.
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

  Record.defrecordp(
    :alg_id,
    :AlgorithmIdentifier,
    Record.extract(:AlgorithmIdentifier, from_lib: @hrl)
  )

  Record.defrecordp(:ocsp_request, :OCSPRequest, Record.extract(:OCSPRequest, from_lib: @hrl))
  Record.defrecordp(:tbs_request, :TBSRequest, Record.extract(:TBSRequest, from_lib: @hrl))
  Record.defrecordp(:request, :Request, Record.extract(:Request, from_lib: @hrl))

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

  # OIDs
  @id_pkix_ocsp_basic {1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
  @id_ad_ocsp {1, 3, 6, 1, 5, 5, 7, 48, 1}
  @id_pe_authority_info_access {1, 3, 6, 1, 5, 5, 7, 1, 1}
  @id_kp_ocsp_signing {1, 3, 6, 1, 5, 5, 7, 3, 9}
  @id_ce_ext_key_usage {2, 5, 29, 37}
  @sha1_alg {1, 3, 14, 3, 2, 26}

  @type status :: :good | :unknown
  @type outcome :: %{status: status(), next_update: DateTime.t() | nil, this_update: DateTime.t()}

  @doc """
  Resolve the revocation status of the leaf of `chain` (DER, leaf first).

  Options:

    * `:ocsp_response_der` — a DER-encoded OCSP response to verify (skips the
      network fetch; use this to check a stapled response)
    * `:issuer_der` — the issuer cert DER (defaults to the 2nd cert in the chain)
    * `:responder_url` — override the responder URL from the leaf's AIA extension
    * `:timeout` — HTTP fetch timeout in ms (default 5000)
    * `:now` — `DateTime` used for the validity window (default `DateTime.utc_now/0`)

  Returns `{:ok, outcome}` where `outcome.status` is `:good` (not revoked) or
  `:unknown` (no issuer/responder to ask), or `{:error, %Vouch.Error{}}` (notably
  `reason: :revoked`).
  """
  @spec check([binary()], keyword()) :: {:ok, outcome()} | {:error, Vouch.Error.t()}
  def check(chain, opts \\ [])
  def check([], _opts), do: {:error, error(:empty_chain)}

  def check([leaf | rest], opts) do
    issuer = Keyword.get(opts, :issuer_der) || List.first(rest)

    cond do
      is_nil(issuer) ->
        {:ok, %{status: :unknown, next_update: nil, this_update: nil}}

      true ->
        with {:ok, response_der} <- response_der(leaf, issuer, opts) do
          verify_response(response_der, leaf, issuer, opts)
        end
        |> normalize()
    end
  end

  @doc """
  Build a DER-encoded OCSP request for `leaf_der` against `issuer_der`.

  The request carries a single `CertID` (SHA-1 issuer name/key hashes plus the
  leaf serial), the shape a responder expects.
  """
  @spec build_request(binary(), binary(), keyword()) ::
          {:ok, binary()} | {:error, Vouch.Error.t()}
  def build_request(leaf_der, issuer_der, _opts \\ []) do
    {name_der, key_bits} = issuer_identity(issuer_der)
    serial = cert_serial(leaf_der)
    cert_id = build_cert_id(:sha, name_der, key_bits, serial)

    tbs =
      tbs_request(
        version: 0,
        requestorName: :asn1_NOVALUE,
        requestList: [request(reqCert: cert_id, singleRequestExtensions: :asn1_NOVALUE)],
        requestExtensions: :asn1_NOVALUE
      )

    der =
      :public_key.der_encode(
        :OCSPRequest,
        ocsp_request(tbsRequest: tbs, optionalSignature: :asn1_NOVALUE)
      )

    {:ok, der}
  rescue
    e -> {:error, error(:ocsp_bad_response, %{exception: e})}
  end

  @doc """
  Verify a DER-encoded OCSP `response_der` for `leaf_der` issued by `issuer_der`.

  See `check/2` for the accepted `opts` (`:now` is the relevant one here). Returns
  `{:ok, outcome}` or `{:error, %Vouch.Error{}}`.
  """
  @spec verify_response(binary(), binary(), binary(), keyword()) ::
          {:ok, outcome()} | {:error, Vouch.Error.t()}
  def verify_response(response_der, leaf_der, issuer_der, opts \\ []) do
    now = Vouch.Clock.now(opts)

    with {:ok, basic} <- to_basic(response_der),
         :ok <- verify_signature(basic, issuer_der),
         {:ok, single} <- find_single_response(basic, leaf_der, issuer_der),
         {:ok, this_update, next_update} <- validity(single, now) do
      evaluate_status(single, this_update, next_update)
    end
    |> normalize()
  end

  @doc """
  Return the OCSP responder URLs from the leaf's Authority Information Access
  (AIA) extension, in the order they appear.
  """
  @spec responder_urls(binary()) :: [String.t()]
  def responder_urls(leaf_der) do
    otp = :public_key.pkix_decode_cert(leaf_der, :otp)
    tbs = otp_certificate(otp, :tbsCertificate)
    extensions = otp_tbs_certificate(tbs, :extensions) || []

    Enum.find_value(extensions, [], fn
      {:Extension, @id_pe_authority_info_access, _critical, descriptions} ->
        for {:AccessDescription, @id_ad_ocsp, {:uniformResourceIdentifier, uri}} <- descriptions,
            url = to_string(uri),
            String.starts_with?(url, "http") do
          url
        end

      _ ->
        false
    end)
  rescue
    _ -> []
  end

  # --- response acquisition ---

  defp response_der(leaf, issuer, opts) do
    case Keyword.get(opts, :ocsp_response_der) do
      der when is_binary(der) -> {:ok, der}
      nil -> fetch(leaf, issuer, opts)
    end
  end

  # Network-only path; the tested path supplies `:ocsp_response_der` explicitly.
  defp fetch(leaf, issuer, opts) do
    urls =
      Keyword.get(opts, :responder_url)
      |> List.wrap()
      |> case do
        [] -> responder_urls(leaf)
        list -> list
      end

    case urls do
      [url | _] ->
        with {:ok, request_der} <- build_request(leaf, issuer, opts) do
          http_post(url, request_der, Keyword.get(opts, :timeout, 5_000))
        end

      [] ->
        {:error, :no_ocsp_responder}
    end
  end

  defp http_post(url, request_der, timeout) do
    :inets.start()

    headers = [{~c"accept", ~c"application/ocsp-response"}]
    body = {String.to_charlist(url), headers, ~c"application/ocsp-request", request_der}

    case :httpc.request(:post, body, [{:timeout, timeout}], body_format: :binary) do
      {:ok, {{_v, 200, _r}, _headers, resp}} -> {:ok, resp}
      {:ok, {{_v, status, _r}, _headers, _resp}} -> {:error, {:ocsp_http_status, status}}
      {:error, reason} -> {:error, reason}
    end
  rescue
    error -> {:error, error}
  end

  # --- response parsing ---

  defp to_basic(response_der) do
    case :public_key.der_decode(:OCSPResponse, response_der) do
      ocsp_response(responseStatus: :successful, responseBytes: bytes) ->
        decode_basic(bytes)

      ocsp_response(responseStatus: other) ->
        {:error, {:ocsp_response_status, other}}
    end
  rescue
    error -> {:error, error}
  end

  defp decode_basic(response_bytes(responseType: @id_pkix_ocsp_basic, response: der)) do
    {:ok, :public_key.der_decode(:BasicOCSPResponse, der)}
  end

  defp decode_basic(response_bytes(responseType: other)),
    do: {:error, {:ocsp_response_type, other}}

  defp decode_basic(_), do: {:error, :ocsp_no_response_bytes}

  # --- signature verification ---

  defp verify_signature(basic, issuer_der) do
    tbs = basic_response(basic, :tbsResponseData)
    alg = basic_response(basic, :signatureAlgorithm)
    signature = basic_response(basic, :signature)
    certs = basic_response(basic, :certs)

    with {:ok, digest_type} <- digest_type(alg_id(alg, :algorithm)),
         {:ok, signer_key} <- signer_public_key(basic, certs, issuer_der) do
      tbs_der = :public_key.der_encode(:ResponseData, tbs)

      if :public_key.verify(tbs_der, digest_type, signature, signer_key) do
        :ok
      else
        {:error, :ocsp_signature_invalid}
      end
    end
  rescue
    error -> {:error, error}
  end

  # The response is signed directly by the issuer, or by a delegated responder
  # certificate embedded in `certs` that the issuer signed and marked for OCSP.
  defp signer_public_key(_basic, certs, issuer_der)
       when certs == :asn1_NOVALUE or certs == [] do
    {:ok, public_key(issuer_der)}
  end

  defp signer_public_key(_basic, certs, issuer_der) do
    issuer_key = public_key(issuer_der)

    Enum.find_value(certs, {:error, :ocsp_no_valid_responder}, fn responder ->
      responder_der = :public_key.der_encode(:Certificate, responder)

      if delegated_responder?(responder_der, issuer_key) do
        {:ok, public_key(responder_der)}
      else
        false
      end
    end)
  end

  # A delegated responder cert must be signed by the issuer *and* carry the
  # id-kp-OCSPSigning extended-key-usage, per RFC 6960 §4.2.2.2.
  defp delegated_responder?(responder_der, issuer_key) do
    :public_key.pkix_verify(responder_der, issuer_key) and ocsp_signing?(responder_der)
  rescue
    _ -> false
  end

  defp ocsp_signing?(cert_der) do
    otp = :public_key.pkix_decode_cert(cert_der, :otp)
    tbs = otp_certificate(otp, :tbsCertificate)
    extensions = otp_tbs_certificate(tbs, :extensions) || []

    Enum.any?(extensions, fn
      {:Extension, @id_ce_ext_key_usage, _critical, usages} -> @id_kp_ocsp_signing in usages
      _ -> false
    end)
  end

  # --- CertID matching ---

  defp find_single_response(basic, leaf_der, issuer_der) do
    tbs = basic_response(basic, :tbsResponseData)
    responses = response_data(tbs, :responses)
    serial = cert_serial(leaf_der)
    {name_der, key_bits} = issuer_identity(issuer_der)

    Enum.find_value(responses, {:error, :ocsp_no_matching_cert}, fn single ->
      if matches_cert_id?(single_response(single, :certID), serial, name_der, key_bits) do
        {:ok, single}
      else
        false
      end
    end)
  end

  defp matches_cert_id?(id, serial, name_der, key_bits) do
    with {:ok, digest_type} <- hash_alg(alg_id(cert_id(id, :hashAlgorithm), :algorithm)) do
      cert_id(id, :serialNumber) == serial and
        cert_id(id, :issuerNameHash) == :crypto.hash(digest_type, name_der) and
        cert_id(id, :issuerKeyHash) == :crypto.hash(digest_type, key_bits)
    else
      _ -> false
    end
  end

  # --- validity + status ---

  defp validity(single, now) do
    this_update = parse_time(single_response(single, :thisUpdate))
    next_update = single_response(single, :nextUpdate) |> maybe_parse_time()

    cond do
      is_nil(this_update) ->
        {:error, :ocsp_bad_this_update}

      DateTime.compare(now, this_update) == :lt ->
        {:error, :ocsp_not_yet_valid}

      not is_nil(next_update) and DateTime.compare(now, next_update) == :gt ->
        {:error, :ocsp_response_expired}

      true ->
        {:ok, this_update, next_update}
    end
  end

  defp evaluate_status(single, this_update, next_update) do
    case single_response(single, :certStatus) do
      {:good, _} ->
        {:ok, %{status: :good, next_update: next_update, this_update: this_update}}

      {:revoked, _} ->
        {:error, :revoked}

      {:unknown, _} ->
        {:ok, %{status: :unknown, next_update: next_update, this_update: this_update}}
    end
  end

  # --- CertID / issuer helpers ---

  defp build_cert_id(hash, name_der, key_bits, serial) do
    cert_id(
      hashAlgorithm: alg_id(algorithm: @sha1_alg, parameters: :asn1_NOVALUE),
      issuerNameHash: :crypto.hash(hash, name_der),
      issuerKeyHash: :crypto.hash(hash, key_bits),
      serialNumber: serial
    )
  end

  defp issuer_identity(issuer_der) do
    plain = :public_key.pkix_decode_cert(issuer_der, :plain)
    tbs = certificate(plain, :tbsCertificate)
    name_der = :public_key.der_encode(:Name, tbs_certificate(tbs, :subject))
    key_bits = spki(tbs_certificate(tbs, :subjectPublicKeyInfo), :subjectPublicKey)
    {name_der, key_bits}
  end

  defp public_key(cert_der), do: X509.Certificate.public_key(X509.Certificate.from_der!(cert_der))

  defp cert_serial(der) do
    otp = :public_key.pkix_decode_cert(der, :otp)
    tbs = otp_certificate(otp, :tbsCertificate)
    otp_tbs_certificate(tbs, :serialNumber)
  end

  # --- OID → digest mappings ---

  defp digest_type({1, 2, 840, 10045, 4, 3, 2}), do: {:ok, :sha256}
  defp digest_type({1, 2, 840, 10045, 4, 3, 3}), do: {:ok, :sha384}
  defp digest_type({1, 2, 840, 10045, 4, 3, 4}), do: {:ok, :sha512}
  defp digest_type({1, 2, 840, 10045, 4, 1}), do: {:ok, :sha}
  defp digest_type({1, 2, 840, 113_549, 1, 1, 11}), do: {:ok, :sha256}
  defp digest_type({1, 2, 840, 113_549, 1, 1, 12}), do: {:ok, :sha384}
  defp digest_type({1, 2, 840, 113_549, 1, 1, 13}), do: {:ok, :sha512}
  defp digest_type({1, 2, 840, 113_549, 1, 1, 5}), do: {:ok, :sha}
  defp digest_type(other), do: {:error, {:unsupported_signature_alg, other}}

  defp hash_alg(@sha1_alg), do: {:ok, :sha}
  defp hash_alg({2, 16, 840, 1, 101, 3, 4, 2, 1}), do: {:ok, :sha256}
  defp hash_alg({2, 16, 840, 1, 101, 3, 4, 2, 2}), do: {:ok, :sha384}
  defp hash_alg({2, 16, 840, 1, 101, 3, 4, 2, 3}), do: {:ok, :sha512}
  defp hash_alg(other), do: {:error, {:unsupported_hash_alg, other}}

  # --- ASN.1 time parsing (GeneralizedTime / UTCTime) ---

  defp maybe_parse_time(:asn1_NOVALUE), do: nil
  defp maybe_parse_time(time), do: parse_time(time)

  defp parse_time(time) when is_list(time), do: time |> to_string() |> parse_time()

  defp parse_time(time) when is_binary(time) do
    digits = String.trim_trailing(time, "Z")

    cond do
      # GeneralizedTime: YYYYMMDDHHMMSS (what OCSP responders emit)
      String.length(digits) >= 14 ->
        <<y::binary-4, mo::binary-2, d::binary-2, h::binary-2, mi::binary-2, s::binary-2,
          _::binary>> =
          digits

        build_datetime(y, mo, d, h, mi, s)

      # UTCTime: YYMMDDHHMMSS (assume 2000s)
      String.length(digits) >= 12 ->
        <<y::binary-2, mo::binary-2, d::binary-2, h::binary-2, mi::binary-2, s::binary-2,
          _::binary>> =
          digits

        build_datetime("20" <> y, mo, d, h, mi, s)

      true ->
        nil
    end
  end

  defp parse_time(_), do: nil

  defp build_datetime(y, mo, d, h, mi, s) do
    with {:ok, date} <- Date.new(to_int(y), to_int(mo), to_int(d)),
         {:ok, time} <- Time.new(to_int(h), to_int(mi), to_int(s)),
         {:ok, dt} <- DateTime.new(date, time, "Etc/UTC") do
      dt
    else
      _ -> nil
    end
  end

  defp to_int(bin), do: String.to_integer(bin)

  # --- error normalization: raw internal reasons -> %Vouch.Error{} ----------

  defp normalize({:ok, _} = ok), do: ok
  defp normalize({:error, %Vouch.Error{} = error}), do: {:error, error}
  defp normalize({:error, reason}), do: {:error, map_error(reason)}

  defp map_error(:empty_chain), do: error(:empty_chain)
  defp map_error(:revoked), do: error(:revoked)
  defp map_error(:ocsp_signature_invalid), do: error(:ocsp_signature_invalid)
  defp map_error(:ocsp_no_matching_cert), do: error(:ocsp_no_matching_cert)
  defp map_error(:ocsp_no_valid_responder), do: error(:ocsp_no_valid_responder)
  defp map_error(:ocsp_not_yet_valid), do: error(:ocsp_not_yet_valid)
  defp map_error(:ocsp_response_expired), do: error(:ocsp_response_expired)
  defp map_error(:no_ocsp_responder), do: error(:no_ocsp_responder)

  defp map_error(:ocsp_bad_this_update),
    do: error(:ocsp_bad_response, %{detail: :bad_this_update})

  defp map_error(:ocsp_no_response_bytes),
    do: error(:ocsp_bad_response, %{detail: :no_response_bytes})

  defp map_error({:ocsp_response_status, status}),
    do: error(:ocsp_response_unsuccessful, %{detail: status})

  defp map_error({:ocsp_response_type, type}),
    do: error(:ocsp_bad_response, %{detail: {:response_type, type}})

  defp map_error({:ocsp_http_status, status}),
    do: error(:ocsp_fetch_failed, %{detail: {:http_status, status}})

  defp map_error({:unsupported_signature_alg, alg}),
    do: error(:unsupported_algorithm, %{detail: alg})

  defp map_error({:unsupported_hash_alg, alg}),
    do: error(:unsupported_algorithm, %{detail: alg})

  defp map_error(%{__exception__: true} = exception),
    do: error(:ocsp_bad_response, %{exception: exception})

  defp map_error(other), do: error(:ocsp_fetch_failed, %{detail: other})

  defp error(reason, meta \\ %{}), do: Vouch.Error.new(reason, check: :ocsp, meta: meta)
end
