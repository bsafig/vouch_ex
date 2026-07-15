defmodule Vouch.ReachabilityTest do
  use ExUnit.Case, async: true

  alias Vouch.Reachability

  setup do
    {:ok, listen} =
      :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true, ip: {127, 0, 0, 1}])

    {:ok, port} = :inet.port(listen)
    on_exit(fn -> :gen_tcp.close(listen) end)
    %{listen: listen, port: port}
  end

  test "tcp/3 succeeds for a listening port", %{port: port} do
    assert :ok == Reachability.tcp("127.0.0.1", port, timeout: 1_000)
  end

  test "tcp/3 errors for a closed port", %{listen: listen, port: port} do
    :gen_tcp.close(listen)
    assert {:error, _reason} = Reachability.tcp("127.0.0.1", port, timeout: 500)
  end

  describe "pipeline adapters" do
    test "resolvable |> reachable passes for a live local port", %{port: port} do
      report =
        "localhost"
        |> Vouch.connect(port: port)
        |> Vouch.resolvable(retries: 0)
        |> Vouch.reachable(retries: 0, timeout: 1_000)
        |> Vouch.report()

      assert report.verdict == :trusted
      checks = Enum.map(report.results, & &1.check)
      assert :dns in checks
      assert :tcp in checks
    end

    test "reachable halts as untrusted for a closed port", %{listen: listen, port: port} do
      :gen_tcp.close(listen)

      report =
        "localhost"
        |> Vouch.connect(port: port)
        |> Vouch.reachable(retries: 0, timeout: 500)
        |> Vouch.report()

      assert report.verdict == :untrusted
      assert report.failed.check == :tcp
    end
  end
end
