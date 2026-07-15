defmodule Vouch.Report do
  @moduledoc """
  A human- and machine-friendly summary of a completed trust chain.

  Callers get a structured verdict — not a bare boolean — so they can see exactly
  which link in the chain broke.
  """

  alias Vouch.{Context, Result}

  @type verdict :: :trusted | :untrusted

  @type t :: %__MODULE__{
          verdict: verdict(),
          host: String.t() | nil,
          port: :inet.port_number(),
          results: [Result.t()],
          failed: Result.t() | nil
        }

  @enforce_keys [:verdict, :results]
  defstruct [:verdict, :host, :port, :failed, results: []]

  @doc "Fold a finished context into a report."
  @spec from_context(Context.t()) :: t()
  def from_context(%Context{} = ctx) do
    failed = Enum.find(ctx.results, &(&1.status == :error))

    %__MODULE__{
      verdict: if(failed, do: :untrusted, else: :trusted),
      host: ctx.host,
      port: ctx.port,
      results: ctx.results,
      failed: failed
    }
  end

  @doc "True when every check passed (no `:error` result)."
  @spec trusted?(t()) :: boolean()
  def trusted?(%__MODULE__{verdict: :trusted}), do: true
  def trusted?(%__MODULE__{}), do: false
end
