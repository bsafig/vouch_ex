defmodule Vouch.ChainValidationTest do
  use ExUnit.Case, async: true

  alias Vouch.ChainValidation
  alias VouchTest.Certs

  setup do
    {ca, ca_key} = Certs.ca()
    {leaf, _key} = Certs.leaf(ca, ca_key)
    %{ca: Certs.der(ca), leaf: Certs.der(leaf)}
  end

  test "validates a leaf against its issuing CA", %{ca: ca, leaf: leaf} do
    assert :ok == ChainValidation.validate([leaf], trust_anchors: [ca])
  end

  test "fails when no trust anchor matches", %{leaf: leaf} do
    {other_ca, _key} = Certs.ca("Other CA")

    assert {:error, :no_trust_anchor} ==
             ChainValidation.validate([leaf], trust_anchors: [Certs.der(other_ca)])
  end

  test "errors on an empty chain" do
    assert {:error, :empty_chain} == ChainValidation.validate([])
  end
end
