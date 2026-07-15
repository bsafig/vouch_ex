defmodule Vouch.Checks.Reachability.TCP do
  @moduledoc """
  Pipeline adapter for `Vouch.Reachability.tcp/3`.

  Translation-only: pulls host/port from the context, calls the core, folds the
  result back in. All logic lives in the core.
  """

  @behaviour Vouch.Check

  alias Vouch.{Context, Result}

  @impl true
  def init(opts), do: Keyword.validate!(opts, timeout: 5_000)

  @impl true
  def run(%Context{host: host, port: port} = ctx, opts) do
    case Vouch.Reachability.tcp(host, port, opts) do
      :ok ->
        Context.pass(ctx, Result.ok(:tcp, "reachable at #{host}:#{port}"))

      {:error, reason} ->
        Context.halt(ctx, Result.error(:tcp, "unreachable: #{inspect(reason)}"))
    end
  end
end
