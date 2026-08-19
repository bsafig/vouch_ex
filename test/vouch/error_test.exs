defmodule Vouch.ErrorTest do
  use ExUnit.Case, async: true

  alias Vouch.Error

  test "new/2 fills message and remediation from the reason catalog" do
    error = Error.new(:no_pin_match, check: :pinning)

    assert error.reason == :no_pin_match
    assert error.check == :pinning
    assert error.message =~ "pin"
    assert is_binary(error.remediation)
    assert error.meta == %{}
  end

  test "new/2 honors explicit overrides" do
    error = Error.new(:revoked, message: "custom", remediation: "do X", meta: %{serial: 7})

    assert error.message == "custom"
    assert error.remediation == "do X"
    assert error.meta == %{serial: 7}
  end

  test "new/2 leaves remediation nil when the reason has none" do
    assert Error.new(:unknown).remediation == nil
  end

  test "is an Exception whose message/1 uses the human message" do
    error = Error.new(:hostname_mismatch, check: :hostname)
    assert Exception.message(error) == error.message
    assert is_binary(Exception.message(error))
  end

  test "message/1 falls back to the reason when no message is set" do
    assert Exception.message(%Error{reason: :whatever, message: ""}) == "vouch error: whatever"
  end

  test "can be raised and rescued" do
    assert_raise Error, fn -> raise Error.new(:revoked) end
  end
end
