defmodule Vouch.Chain do
  @moduledoc """
  Runs an ordered list of checks against a context, halting at the first failure.

  This is the heart of the library — the "let the chain break where trust breaks"
  model, implemented with `Enum.reduce_while/3`.
  """

  alias Vouch.Context

  @typedoc "A check module, or a `{module, opts}` pair."
  @type step :: module() | {module(), keyword()}

  @doc """
  Run `steps` against `ctx`, stopping as soon as a check halts the context.

  Already-halted contexts pass through untouched, so pipe-style chaining
  (`ctx |> Vouch.reachable() |> Vouch.tls_handshake()`) short-circuits correctly.

  Emits `[:vouch, :check, :start | :stop | :exception]` telemetry per step.
  """
  @spec run(Context.t(), [step()]) :: Context.t()
  def run(%Context{halted?: true} = ctx, _steps), do: ctx

  def run(%Context{} = ctx, steps) when is_list(steps) do
    Enum.reduce_while(steps, ctx, fn step, acc ->
      {mod, opts} = normalize(step)
      metadata = %{check: mod, host: acc.host, port: acc.port}

      next =
        :telemetry.span([:vouch, :check], metadata, fn ->
          result = mod.run(acc, opts)
          {result, Map.put(metadata, :halted?, result.halted?)}
        end)

      if next.halted?, do: {:halt, next}, else: {:cont, next}
    end)
  end

  defp normalize({mod, opts}) when is_atom(mod) and is_list(opts), do: {mod, init(mod, opts)}
  defp normalize(mod) when is_atom(mod), do: {mod, init(mod, [])}

  defp init(mod, opts) do
    Code.ensure_loaded(mod)
    if function_exported?(mod, :init, 1), do: mod.init(opts), else: opts
  end
end
