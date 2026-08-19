defmodule Vouch.ResultTest do
  use ExUnit.Case, async: true

  alias Vouch.{Context, Error, Report, Result}

  describe "from_error/3" do
    test "carries the error's reason, message, remediation, and meta" do
      error = Error.new(:no_pin_match, check: :pinning, meta: %{pins: 2})
      result = Result.from_error(:pinning, error)

      assert result.status == :error
      assert result.reason == :no_pin_match
      assert result.message == error.message
      assert result.remediation == error.remediation
      assert result.meta == %{pins: 2}
    end

    test "can downgrade to a :warn status" do
      result = Result.from_error(:ocsp, Error.new(:ocsp_fetch_failed), status: :warn)
      assert result.status == :warn
      assert result.reason == :ocsp_fetch_failed
    end
  end

  describe "reason/remediation surface through the pipeline" do
    setup do
      key = X509.PrivateKey.new_ec(:secp256r1)
      cert = X509.Certificate.self_signed(key, "/CN=vouch.test")
      %{der: X509.Certificate.to_der(cert)}
    end

    test "a failed pinning check exposes a matchable reason on Report.failed", %{der: der} do
      report =
        "vouch.test"
        |> Context.new(port: 443)
        |> Map.put(:peer_chain, [der])
        |> Vouch.pinning(spki: "sha256//definitely-not-a-match")
        |> Report.from_context()

      assert report.verdict == :untrusted
      assert report.failed.check == :pinning
      assert report.failed.reason == :no_pin_match
      assert is_binary(report.failed.remediation)
    end
  end
end
