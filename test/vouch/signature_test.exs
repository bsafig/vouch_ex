defmodule Vouch.SignatureTest do
  use ExUnit.Case, async: true

  alias Vouch.Signature

  describe "signature_base/3" do
    test "reproduces the RFC 9421 §2.5 example base byte-for-byte" do
      digest =
        "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+" <>
          "TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:"

      message = %{
        method: "POST",
        authority: "example.com",
        path: "/foo",
        headers: [
          {"content-digest", digest},
          {"content-length", "18"},
          {"content-type", "application/json"}
        ]
      }

      sig_input =
        ~s[sig1=("@method" "@authority" "@path" "content-digest" "content-length" "content-type");created=1618884473;keyid="test-key-rsa-pss"]

      expected =
        Enum.join(
          [
            ~s("@method": POST),
            ~s("@authority": example.com),
            ~s("@path": /foo),
            ~s("content-digest": #{digest}),
            ~s("content-length": 18),
            ~s("content-type": application/json),
            ~s|"@signature-params": ("@method" "@authority" "@path" "content-digest" "content-length" "content-type");created=1618884473;keyid="test-key-rsa-pss"|
          ],
          "\n"
        )

      assert {:ok, expected} == Signature.signature_base(message, sig_input)
    end

    test "derives @query and @status" do
      message = %{query: "?a=1&b=2", status: 404, headers: []}
      sig_input = ~s[s=("@query" "@status")]
      {:ok, base} = Signature.signature_base(message, sig_input)
      assert base =~ ~s("@query": ?a=1&b=2)
      assert base =~ ~s("@status": 404)
    end

    test "reports a missing component" do
      sig_input = ~s[s=("content-type")]

      assert {:error, %Vouch.Error{reason: :missing_component, meta: %{detail: "content-type"}}} =
               Signature.signature_base(%{headers: []}, sig_input)
    end
  end

  # A request-style message signed over derived + field components.
  defp request_message do
    %{
      method: "GET",
      authority: "api.example.com",
      scheme: "https",
      path: "/resource",
      query: "?id=42",
      headers: [{"content-type", "application/json"}]
    }
  end

  defp roundtrip(alg, priv, pub, components) do
    message = request_message()

    {:ok, headers} =
      Signature.sign(message,
        key: priv,
        algorithm: alg,
        components: components,
        created: 1_600_000_000,
        keyid: "k1"
      )

    signed = %{message | headers: message.headers ++ Enum.to_list(headers)}
    {signed, pub}
  end

  describe "sign/2 + verify/2 round trip" do
    @components ["@method", "@authority", "@path", "@query", "content-type"]

    test "ed25519" do
      {pub, priv} = :crypto.generate_key(:eddsa, :ed25519)
      {signed, pub} = roundtrip(:ed25519, priv, pub, @components)
      assert :ok == Signature.verify(signed, key: pub)
    end

    test "ecdsa-p256-sha256 (raw r||s signature encoding)" do
      {pub, priv} = :crypto.generate_key(:ecdh, :secp256r1)
      {signed, pub} = roundtrip(:ecdsa_p256, priv, pub, @components)
      assert :ok == Signature.verify(signed, key: pub)
    end

    test "ecdsa-p384-sha384" do
      {pub, priv} = :crypto.generate_key(:ecdh, :secp384r1)
      {signed, pub} = roundtrip(:ecdsa_p384, priv, pub, @components)
      assert :ok == Signature.verify(signed, key: pub)
    end

    test "rsa-pss-sha512" do
      {pub, priv} = :crypto.generate_key(:rsa, {2048, 65_537})
      {signed, pub} = roundtrip(:rsa_pss, priv, pub, @components)
      assert :ok == Signature.verify(signed, key: pub)
    end

    test "rsa-v1_5-sha256" do
      {pub, priv} = :crypto.generate_key(:rsa, {2048, 65_537})
      {signed, pub} = roundtrip(:rsa_v1_5, priv, pub, @components)
      assert :ok == Signature.verify(signed, key: pub)
    end

    test "hmac-sha256 (symmetric)" do
      secret = :crypto.strong_rand_bytes(32)
      {signed, _} = roundtrip(:hmac, secret, secret, @components)
      assert :ok == Signature.verify(signed, key: secret)
    end
  end

  describe "verify/2 failure modes" do
    setup do
      {pub, priv} = :crypto.generate_key(:eddsa, :ed25519)
      {signed, _} = roundtrip(:ed25519, priv, pub, ["@method", "@path", "content-type"])
      %{signed: signed, pub: pub}
    end

    test "rejects a tampered covered component", %{signed: signed, pub: pub} do
      tampered = %{signed | path: "/evil"}

      assert {:error, %Vouch.Error{reason: :signature_invalid}} =
               Signature.verify(tampered, key: pub)
    end

    test "rejects a signature verified with the wrong key", %{signed: signed} do
      {other_pub, _} = :crypto.generate_key(:eddsa, :ed25519)

      assert {:error, %Vouch.Error{reason: :signature_invalid}} =
               Signature.verify(signed, key: other_pub)
    end

    test "reports a missing key" do
      assert {:error, %Vouch.Error{reason: :missing_key}} =
               Signature.verify(request_message(), [])
    end
  end
end
