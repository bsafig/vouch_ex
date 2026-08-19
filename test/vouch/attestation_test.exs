defmodule Vouch.AttestationTest do
  use ExUnit.Case, async: true

  alias Vouch.Attestation

  defmodule StubVerifier do
    @behaviour Vouch.Attestation.Verifier

    @impl true
    def verify("valid-quote", opts) do
      {:ok, %{nonce: opts[:nonce], pcr0: "abc"}}
    end

    def verify(_evidence, _opts), do: {:error, :bad_quote}
  end

  test "dispatches to a Verifier module and returns claims" do
    assert {:ok, %{nonce: "n", pcr0: "abc"}} =
             Attestation.verify("valid-quote", verifier: StubVerifier, nonce: "n")
  end

  test "propagates a verifier error" do
    assert {:error, :bad_quote} == Attestation.verify("forged", verifier: StubVerifier)
  end

  test "accepts a 1-arity function verifier" do
    verifier = fn evidence -> if evidence == :trusted, do: :ok, else: {:error, :nope} end
    assert {:ok, %{}} == Attestation.verify(:trusted, verifier: verifier)
    assert {:error, :nope} == Attestation.verify(:other, verifier: verifier)
  end

  test "accepts a 2-arity function verifier and passes options through" do
    verifier = fn _evidence, opts -> {:ok, %{aud: opts[:audience]}} end
    assert {:ok, %{aud: "svc"}} == Attestation.verify("e", verifier: verifier, audience: "svc")
  end

  test "normalizes a bare :ok to empty claims" do
    assert {:ok, %{}} == Attestation.verify("e", verifier: fn _ -> :ok end)
  end

  test "errors when no verifier is configured" do
    assert {:error, %Vouch.Error{reason: :no_verifier}} = Attestation.verify("e", [])
  end

  test "errors on an invalid verifier module" do
    assert {:error, %Vouch.Error{reason: :invalid_verifier, meta: %{module: NotAModule}}} =
             Attestation.verify("e", verifier: NotAModule)
  end

  test "captures a raising verifier as an error" do
    assert {:error, %Vouch.Error{reason: :attestation_error, meta: %{exception: %RuntimeError{}}}} =
             Attestation.verify("e", verifier: fn _ -> raise "boom" end)
  end
end
