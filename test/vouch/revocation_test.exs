defmodule Vouch.RevocationTest do
  use ExUnit.Case, async: true

  alias Vouch.Revocation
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

  test "reports good when the leaf is not in the CRL", ctx do
    crl = Certs.crl([], ctx.ca, ctx.ca_key)
    assert {:ok, :good} == Revocation.check([ctx.leaf_der, ctx.ca_der], crl_der: crl)
  end

  test "reports revoked when the leaf is in the CRL", ctx do
    crl = Certs.crl([ctx.leaf], ctx.ca, ctx.ca_key)

    assert {:error, %Vouch.Error{reason: :revoked}} =
             Revocation.check([ctx.leaf_der, ctx.ca_der], crl_der: crl)
  end

  test "unknown when no issuer is available", ctx do
    assert {:ok, :unknown} == Revocation.check([ctx.leaf_der], [])
  end

  test "rejects a CRL signed by the wrong issuer", ctx do
    {other_ca, other_key} = Certs.ca("Other CA")
    crl = Certs.crl([], other_ca, other_key)

    assert {:error, %Vouch.Error{reason: :crl_signature_invalid}} =
             Revocation.check([ctx.leaf_der, ctx.ca_der], crl_der: crl)
  end
end
