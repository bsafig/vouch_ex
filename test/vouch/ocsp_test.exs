defmodule Vouch.OCSPTest do
  use ExUnit.Case, async: true

  alias Vouch.OCSP
  alias VouchTest.Certs

  setup do
    {ca, ca_key} = Certs.ca()
    {leaf, _key} = Certs.leaf(ca, ca_key)

    %{
      ca: ca,
      ca_key: ca_key,
      ca_der: Certs.der(ca),
      leaf: leaf,
      leaf_der: Certs.der(leaf)
    }
  end

  describe "verify_response/4 & check/2" do
    test "good status when the responder vouches for the leaf", ctx do
      resp = Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key)

      assert {:ok, %{status: :good, next_update: %DateTime{}}} =
               OCSP.verify_response(resp, ctx.leaf_der, ctx.ca_der)

      assert {:ok, %{status: :good}} =
               OCSP.check([ctx.leaf_der, ctx.ca_der], ocsp_response_der: resp)
    end

    test "revoked status halts with :revoked", ctx do
      resp = Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key, status: :revoked)

      assert {:error, %Vouch.Error{reason: :revoked}} =
               OCSP.verify_response(resp, ctx.leaf_der, ctx.ca_der)

      assert {:error, %Vouch.Error{reason: :revoked}} =
               OCSP.check([ctx.leaf_der, ctx.ca_der], ocsp_response_der: resp)
    end

    test "rejects a response signed by the wrong key", ctx do
      {_other_ca, other_key} = Certs.ca("Other CA")
      resp = Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key, signer_key: other_key)

      assert {:error, %Vouch.Error{reason: :ocsp_signature_invalid}} =
               OCSP.verify_response(resp, ctx.leaf_der, ctx.ca_der)
    end

    test "rejects an unsuccessful top-level response", ctx do
      resp = Certs.ocsp_unsuccessful(:tryLater)

      assert {:error,
              %Vouch.Error{reason: :ocsp_response_unsuccessful, meta: %{detail: :tryLater}}} =
               OCSP.verify_response(resp, ctx.leaf_der, ctx.ca_der)
    end

    test "rejects an expired response", ctx do
      past = DateTime.add(DateTime.utc_now(), -10, :day)

      resp =
        Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key,
          this_update: DateTime.add(past, -1, :day),
          next_update: past
        )

      assert {:error, %Vouch.Error{reason: :ocsp_response_expired}} =
               OCSP.verify_response(resp, ctx.leaf_der, ctx.ca_der)
    end

    test "rejects a not-yet-valid response", ctx do
      future = DateTime.add(DateTime.utc_now(), 10, :day)

      resp =
        Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key,
          this_update: future,
          next_update: DateTime.add(future, 1, :day)
        )

      assert {:error, %Vouch.Error{reason: :ocsp_not_yet_valid}} =
               OCSP.verify_response(resp, ctx.leaf_der, ctx.ca_der)
    end

    test "the :now option controls the validity window", ctx do
      base = ~U[2020-01-01 00:00:00Z]

      resp =
        Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key,
          this_update: base,
          next_update: DateTime.add(base, 1, :day)
        )

      assert {:ok, %{status: :good}} =
               OCSP.verify_response(resp, ctx.leaf_der, ctx.ca_der,
                 now: DateTime.add(base, 1, :hour)
               )

      assert {:error, %Vouch.Error{reason: :ocsp_response_expired}} =
               OCSP.verify_response(resp, ctx.leaf_der, ctx.ca_der,
                 now: DateTime.add(base, 2, :day)
               )
    end

    test "no matching CertID when the response is for a different cert", ctx do
      {other_leaf, _} = Certs.leaf(ctx.ca, ctx.ca_key, ["other.example"])
      resp = Certs.ocsp_response(other_leaf, ctx.ca, ctx.ca_key)

      assert {:error, %Vouch.Error{reason: :ocsp_no_matching_cert}} =
               OCSP.verify_response(resp, ctx.leaf_der, ctx.ca_der)
    end

    test "unknown when there is no issuer to ask", ctx do
      assert {:ok, %{status: :unknown}} = OCSP.check([ctx.leaf_der], [])
    end
  end

  describe "delegated responder" do
    test "accepts a response from an OCSP-signing delegate the issuer signed", ctx do
      {responder, responder_key} = Certs.ocsp_responder(ctx.ca, ctx.ca_key)

      resp =
        Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key,
          signer_key: responder_key,
          certs: [responder]
        )

      assert {:ok, %{status: :good}} = OCSP.verify_response(resp, ctx.leaf_der, ctx.ca_der)
    end

    test "rejects a delegate lacking the OCSP-signing usage", ctx do
      {plain_leaf, plain_key} = Certs.leaf(ctx.ca, ctx.ca_key, ["not-a-responder"])

      resp =
        Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key,
          signer_key: plain_key,
          certs: [plain_leaf]
        )

      assert {:error, %Vouch.Error{reason: :ocsp_no_valid_responder}} =
               OCSP.verify_response(resp, ctx.leaf_der, ctx.ca_der)
    end
  end

  describe "build_request/3 & responder_urls/1" do
    test "builds a decodable OCSP request", ctx do
      assert {:ok, der} = OCSP.build_request(ctx.leaf_der, ctx.ca_der)
      assert {:OCSPRequest, _tbs, _sig} = :public_key.der_decode(:OCSPRequest, der)
    end

    test "returns [] when the leaf has no AIA extension", ctx do
      assert OCSP.responder_urls(ctx.leaf_der) == []
    end
  end
end
