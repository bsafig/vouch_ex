defmodule Vouch.Clock do
  @moduledoc """
  A single place to read "now", so time-sensitive checks are deterministic.

  Every check that reasons about time (OCSP `thisUpdate`/`nextUpdate`, certificate
  expiry, signature `created`/`expires`) resolves the current instant through here
  and accepts a `:now` option. Pass a fixed `DateTime` in tests to make the outcome
  reproducible; leave it out in production to use the wall clock.

      Vouch.Clock.now(opts)          # opts[:now] || DateTime.utc_now()
      Vouch.Clock.now(now: fixed)    #=> fixed
  """

  @doc "Resolve the current time from `opts[:now]`, defaulting to `DateTime.utc_now/0`."
  @spec now(keyword()) :: DateTime.t()
  def now(opts \\ []) when is_list(opts) do
    case Keyword.get(opts, :now) do
      %DateTime{} = now -> now
      _ -> DateTime.utc_now()
    end
  end
end
