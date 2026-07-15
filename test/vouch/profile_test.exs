defmodule Vouch.ProfileTest do
  use ExUnit.Case, async: true

  defmodule OkCheck do
    @behaviour Vouch.Check
    @impl true
    def run(ctx, _opts),
      do: Vouch.Context.pass(ctx, Vouch.Result.ok(:ok_check, "ok"))
  end

  defmodule TestProfile do
    use Vouch.Profile

    check OkCheck
    check OkCheck, msg: "again"
  end

  test "exposes its checks in declaration order" do
    assert TestProfile.checks() == [{OkCheck, []}, {OkCheck, [msg: "again"]}]
  end

  test "verify/2 runs the chain and returns a report" do
    report = TestProfile.verify("example.test", port: 8443)

    assert report.verdict == :trusted
    assert report.host == "example.test"
    assert report.port == 8443
    assert length(report.results) == 2
  end
end
