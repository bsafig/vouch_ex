defmodule Vouch.ChainTest do
  use ExUnit.Case, async: true

  alias Vouch.{Chain, Context, Report, Result}

  defmodule PassCheck do
    @behaviour Vouch.Check
    @impl true
    def run(ctx, opts),
      do: Context.pass(ctx, Result.ok(:pass, Keyword.get(opts, :msg, "ok")))
  end

  defmodule HaltCheck do
    @behaviour Vouch.Check
    @impl true
    def run(ctx, _opts),
      do: Context.halt(ctx, Result.error(:halt, "stop"))
  end

  test "runs every check when none halt" do
    ctx =
      "example.test"
      |> Context.new(port: 443)
      |> Chain.run([PassCheck, {PassCheck, msg: "second"}])

    refute ctx.halted?
    assert length(ctx.results) == 2
  end

  test "halts at the first failing check and skips the rest" do
    ctx =
      "example.test"
      |> Context.new()
      |> Chain.run([PassCheck, HaltCheck, PassCheck])

    assert ctx.halted?
    # PassCheck + HaltCheck recorded; the trailing PassCheck is skipped.
    assert length(ctx.results) == 2
    assert List.last(ctx.results).status == :error
  end

  test "an already-halted context is a no-op (pipe-style short-circuit)" do
    halted = %Context{host: "h", halted?: true}
    assert Chain.run(halted, [PassCheck]) == halted
  end

  describe "Report.from_context/1" do
    test "reflects a trusted verdict" do
      report = "h" |> Context.new() |> Chain.run([PassCheck]) |> Report.from_context()

      assert report.verdict == :trusted
      assert Report.trusted?(report)
      assert report.failed == nil
    end

    test "reflects an untrusted verdict and the failing check" do
      report = "h" |> Context.new() |> Chain.run([HaltCheck]) |> Report.from_context()

      assert report.verdict == :untrusted
      refute Report.trusted?(report)
      assert report.failed.check == :halt
    end
  end
end
