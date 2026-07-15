defmodule Vouch.RetryTest do
  use ExUnit.Case, async: true

  alias Vouch.Retry

  # base_backoff: 0 keeps these tests fast (no real sleeping).

  test "returns immediately on success without retrying" do
    {:ok, counter} = Agent.start_link(fn -> 0 end)

    result =
      Retry.run(
        fn ->
          Agent.update(counter, &(&1 + 1))
          :ok
        end,
        base_backoff: 0
      )

    assert result == :ok
    assert Agent.get(counter, & &1) == 1
  end

  test "retries until success within the limit" do
    {:ok, counter} = Agent.start_link(fn -> 0 end)

    fun = fn ->
      n = Agent.get_and_update(counter, fn n -> {n + 1, n + 1} end)
      if n >= 3, do: {:ok, n}, else: {:error, :flaky}
    end

    assert {:ok, 3} = Retry.run(fun, retries: 5, base_backoff: 0)
    assert Agent.get(counter, & &1) == 3
  end

  test "exhausts retries and returns the last error" do
    {:ok, counter} = Agent.start_link(fn -> 0 end)

    fun = fn ->
      Agent.update(counter, &(&1 + 1))
      {:error, :nope}
    end

    assert {:error, :nope} = Retry.run(fun, retries: 2, base_backoff: 0)
    # 1 initial attempt + 2 retries
    assert Agent.get(counter, & &1) == 3
  end

  test "does not retry when retry_on returns false" do
    {:ok, counter} = Agent.start_link(fn -> 0 end)

    fun = fn ->
      Agent.update(counter, &(&1 + 1))
      {:error, :fatal}
    end

    assert {:error, :fatal} =
             Retry.run(fun, retries: 5, base_backoff: 0, retry_on: fn r -> r != :fatal end)

    assert Agent.get(counter, & &1) == 1
  end

  describe "backoff/2" do
    test "is exponential and capped, without jitter" do
      opts = [base_backoff: 100, max_backoff: 2_000, jitter: false]
      assert Retry.backoff(0, opts) == 100
      assert Retry.backoff(1, opts) == 200
      assert Retry.backoff(2, opts) == 400
      assert Retry.backoff(10, opts) == 2_000
    end

    test "jitter keeps the value within 1..computed" do
      value = Retry.backoff(3, base_backoff: 100, max_backoff: 10_000, jitter: true)
      # computed (unjittered) is 100 * 2^3 = 800
      assert value >= 1 and value <= 800
    end
  end
end
