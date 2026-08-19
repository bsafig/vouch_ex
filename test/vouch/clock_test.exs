defmodule Vouch.ClockTest do
  use ExUnit.Case, async: true

  alias Vouch.Clock

  test "returns the injected :now when given a DateTime" do
    fixed = ~U[2020-01-01 00:00:00Z]
    assert Clock.now(now: fixed) == fixed
  end

  test "defaults to the wall clock when :now is absent" do
    before = DateTime.utc_now()
    now = Clock.now([])
    later = DateTime.utc_now()

    assert %DateTime{} = now
    assert DateTime.compare(now, before) in [:eq, :gt]
    assert DateTime.compare(now, later) in [:eq, :lt]
  end

  test "ignores a non-DateTime :now and falls back to the wall clock" do
    assert %DateTime{} = Clock.now(now: :not_a_datetime)
  end
end
