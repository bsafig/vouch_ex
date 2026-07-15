defmodule Vouch.Checks.Reachability.TCP do
  @moduledoc """
  Pipeline adapter for `Vouch.Reachability.tcp/3`.

  Translation-only, wrapped in `Vouch.Retry`: pulls host/port from the context,
  calls the core with retries, folds the result back in. All logic lives in the
  core.
  """

  @behaviour Vouch.Check

  alias Vouch.{Context, Result, Retry}

  @impl true
  def init(opts) do
    Keyword.validate!(opts,
      timeout: 5_000,
      retries: 2,
      base_backoff: 100,
      max_backoff: 2_000,
      jitter: true
    )
  end

  @impl true
  def run(%Context{host: host, port: port} = ctx, opts) do
    case Retry.run(fn -> Vouch.Reachability.tcp(host, port, opts) end, opts) do
      :ok ->
        Context.pass(ctx, Result.ok(:tcp, "reachable at #{host}:#{port}"))

      {:error, reason} ->
        Context.halt(ctx, Result.error(:tcp, "unreachable: #{inspect(reason)}"))
    end
  end
end
