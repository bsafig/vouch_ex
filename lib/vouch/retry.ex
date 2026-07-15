defmodule Vouch.Retry do
  @moduledoc """
  Retry with exponential backoff and optional jitter.

  Layer-1 checks are inherently flaky (transient DNS blips, dropped SYNs), so
  every reachability adapter runs its core through this helper to avoid false
  negatives. It is a standalone utility — usable to wrap any function that
  returns `:ok | {:ok, term} | {:error, term}`.

      Vouch.Retry.run(fn -> Vouch.Reachability.tcp("example.com", 443) end, retries: 3)
  """

  @type result :: :ok | {:ok, term()} | {:error, term()}

  @defaults [retries: 2, base_backoff: 100, max_backoff: 2_000, jitter: true, retry_on: nil]

  @doc """
  Run `fun` up to `retries + 1` times, backing off between attempts.

  Options:

    * `:retries` — max retries after the first attempt (default 2)
    * `:base_backoff` — base backoff in ms; doubles each attempt (default 100)
    * `:max_backoff` — backoff ceiling in ms (default 2000)
    * `:jitter` — randomize each backoff in `1..computed` (default true)
    * `:retry_on` — `(reason -> boolean)` predicate; when it returns false the
      error is returned immediately without retrying (default: retry all errors)

  Returns the last result produced by `fun`.
  """
  @spec run((-> result()), keyword()) :: result()
  def run(fun, opts \\ []) when is_function(fun, 0) do
    opts = Keyword.merge(@defaults, opts)
    do_run(fun, opts, 0)
  end

  defp do_run(fun, opts, attempt) do
    case fun.() do
      {:error, reason} = err ->
        if attempt < opts[:retries] and retry?(opts, reason) do
          attempt |> backoff(opts) |> sleep()
          do_run(fun, opts, attempt + 1)
        else
          err
        end

      ok ->
        ok
    end
  end

  defp retry?(opts, reason) do
    case Keyword.get(opts, :retry_on) do
      nil -> true
      pred when is_function(pred, 1) -> pred.(reason)
    end
  end

  @doc """
  Compute the backoff (ms) for a zero-based `attempt`:
  `min(max_backoff, base_backoff * 2^attempt)`, optionally jittered.
  """
  @spec backoff(non_neg_integer(), keyword()) :: non_neg_integer()
  def backoff(attempt, opts) do
    opts = Keyword.merge(@defaults, opts)
    raw = min(opts[:max_backoff], opts[:base_backoff] * Integer.pow(2, attempt))
    if opts[:jitter], do: jitter(raw), else: raw
  end

  defp jitter(0), do: 0
  defp jitter(ms), do: :rand.uniform(ms)

  defp sleep(0), do: :ok
  defp sleep(ms), do: Process.sleep(ms)
end
