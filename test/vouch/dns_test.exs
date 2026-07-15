defmodule Vouch.DNSTest do
  use ExUnit.Case, async: true

  alias Vouch.DNS

  doctest Vouch.DNS

  test "resolves localhost to at least one address" do
    assert {:ok, addresses} = DNS.resolve("localhost")
    assert addresses != []
    assert Enum.all?(addresses, &is_tuple/1)
  end

  test "resolvable?/2 is true for localhost" do
    assert DNS.resolvable?("localhost")
  end

  @tag :network
  test "returns an error for a non-existent host" do
    assert {:error, _reason} = DNS.resolve("does-not-exist.vouch.invalid")
  end
end
