defmodule Vouch.ReasonTest do
  use ExUnit.Case, async: true

  alias Vouch.Reason

  test "all/0 lists documented reasons" do
    all = Reason.all()
    assert :no_pin_match in all
    assert :revoked in all
  end

  test "known?/1 distinguishes cataloged reasons from unknown ones" do
    assert Reason.known?(:hostname_mismatch)
    refute Reason.known?(:econnrefused)
  end

  test "describe/1 returns the catalog text for known reasons" do
    assert Reason.describe(:revoked) =~ "revoked"
  end

  test "describe/1 falls back gracefully for uncataloged reasons" do
    assert Reason.describe(:econnrefused) == "error: econnrefused"
  end

  test "remediation/1 returns a hint or nil" do
    assert is_binary(Reason.remediation(:no_pin_match))
    assert Reason.remediation(:unknown) == nil
    assert Reason.remediation(:not_a_real_reason) == nil
  end
end
