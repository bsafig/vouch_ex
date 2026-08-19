defmodule Vouch.DigestTest do
  use ExUnit.Case, async: true

  alias Vouch.Digest

  describe "content_digest/2" do
    test "produces an RFC 9530 structured-field dictionary entry" do
      body = "hello"
      expected = "sha-256=:#{Base.encode64(:crypto.hash(:sha256, body))}:"
      assert Digest.content_digest(body, [:sha256]) == expected
    end

    test "emits multiple algorithms comma-separated" do
      header = Digest.content_digest("x", [:sha256, :sha512])
      assert header =~ "sha-256=:"
      assert header =~ ", sha-512=:"
    end
  end

  describe "verify/2" do
    test "accepts a body that matches its digest" do
      body = ~s({"ok":true})
      assert :ok == Digest.verify(body, Digest.content_digest(body, [:sha256]))
    end

    test "round-trips over every supported algorithm at once" do
      body = "payload"
      assert :ok == Digest.verify(body, Digest.content_digest(body, [:sha256, :sha512]))
    end

    test "rejects a tampered body" do
      header = Digest.content_digest("original", [:sha256])
      assert {:error, %Vouch.Error{reason: :digest_mismatch}} = Digest.verify("tampered", header)
    end

    test "ignores unknown algorithms but still checks known ones" do
      body = "data"
      good = Digest.content_digest(body, [:sha256])
      header = "unknown-99=:AAAA:, " <> good
      assert :ok == Digest.verify(body, header)
    end

    test "errors when no recognized algorithm is present" do
      assert {:error, %Vouch.Error{reason: :unsupported_algorithm}} =
               Digest.verify("data", "md5=:AAAA:")
    end

    test "errors on a malformed header" do
      assert {:error, %Vouch.Error{reason: :malformed}} =
               Digest.verify("data", "sha-256=not-a-byte-seq")
    end
  end
end
