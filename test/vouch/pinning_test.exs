defmodule Vouch.PinningTest do
  use ExUnit.Case, async: true

  alias Vouch.Pinning

  doctest Vouch.Pinning

  describe "pin_for_spki/1" do
    test "is deterministic and correctly prefixed" do
      spki = <<1, 2, 3, 4, 5>>
      pin = Pinning.pin_for_spki(spki)

      assert pin == Pinning.pin_for_spki(spki)
      assert String.starts_with?(pin, "sha256//")
    end

    test "computes the base64 SHA-256 of the SPKI bytes" do
      spki = "the-public-key-info"
      expected = "sha256//" <> Base.encode64(:crypto.hash(:sha256, spki))

      assert Pinning.pin_for_spki(spki) == expected
    end
  end

  describe "matches?/2" do
    test "true for the SPKI's own pin, false otherwise" do
      spki = <<9, 8, 7, 6>>
      pin = Pinning.pin_for_spki(spki)

      assert Pinning.matches?(spki, pin)
      refute Pinning.matches?(spki, "sha256//not-the-pin")
    end
  end

  describe "verify/2 over a real self-signed certificate" do
    setup do
      key = X509.PrivateKey.new_ec(:secp256r1)
      cert = X509.Certificate.self_signed(key, "/CN=vouch.test")
      %{der: X509.Certificate.to_der(cert)}
    end

    test "accepts a chain whose leaf matches a configured pin", %{der: der} do
      {:ok, pin} = Pinning.pin_for_cert(der)
      assert :ok == Pinning.verify([der], spki: pin)
    end

    test "accepts when the matching pin is one of several", %{der: der} do
      {:ok, pin} = Pinning.pin_for_cert(der)
      assert :ok == Pinning.verify([der], spki: ["sha256//other", pin])
    end

    test "rejects a chain with no matching pin", %{der: der} do
      assert {:error, %Vouch.Error{reason: :no_pin_match}} =
               Pinning.verify([der], spki: "sha256//nope")
    end
  end
end
