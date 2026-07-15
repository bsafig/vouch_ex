defmodule Vouch.HostnameTest do
  use ExUnit.Case, async: true

  alias Vouch.Hostname
  alias VouchTest.Certs

  setup do
    {ca, ca_key} = Certs.ca()
    {leaf, _key} = Certs.leaf(ca, ca_key, ["localhost", "example.test"])
    %{leaf: Certs.der(leaf)}
  end

  test "matches a SAN name", %{leaf: leaf} do
    assert Hostname.matches?(leaf, "localhost")
    assert Hostname.matches?(leaf, "example.test")
    assert :ok == Hostname.verify(leaf, "example.test")
  end

  test "rejects a non-matching name", %{leaf: leaf} do
    refute Hostname.matches?(leaf, "evil.test")
    assert {:error, :hostname_mismatch} == Hostname.verify(leaf, "evil.test")
  end
end
