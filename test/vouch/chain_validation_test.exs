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

    assert {:error, %Vouch.Error{reason: :no_trust_anchor}} =
             ChainValidation.validate([leaf], trust_anchors: [Certs.der(other_ca)])
  end

  test "errors on an empty chain" do
    assert {:error, %Vouch.Error{reason: :empty_chain}} = ChainValidation.validate([])
  end

  describe "out-of-order chains" do
    setup do
      {ca, ca_key} = Certs.ca()
      {inter, inter_key} = Certs.intermediate(ca, ca_key)
      {leaf, _key} = Certs.leaf(inter, inter_key, ["leaf.test"])

      %{
        ca: Certs.der(ca),
        inter: Certs.der(inter),
        leaf: Certs.der(leaf)
      }
    end

    test "validates a leaf/intermediate chain sent in reverse order", ctx do
      # Server sends [intermediate, leaf] instead of [leaf, intermediate].
      assert :ok == ChainValidation.validate([ctx.inter, ctx.leaf], trust_anchors: [ctx.ca])
    end

    test "validates a scrambled chain that bundles the root", ctx do
      scrambled = [ctx.inter, ctx.ca, ctx.leaf]
      assert :ok == ChainValidation.validate(scrambled, trust_anchors: [ctx.ca])
    end

    test "does not trust a bundled root that isn't an anchor", ctx do
      {other_ca, _key} = Certs.ca("Other CA")

      assert {:error, %Vouch.Error{reason: :no_trust_anchor}} =
               ChainValidation.validate([ctx.leaf, ctx.inter, ctx.ca],
                 trust_anchors: [Certs.der(other_ca)]
               )
    end
  end
end
