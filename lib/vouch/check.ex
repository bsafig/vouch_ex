defmodule Vouch.Check do
  @moduledoc """
  The contract every pipeline check implements.

  A check is a thin *adapter*: it pulls what it needs out of the `Vouch.Context`,
  delegates to a standalone functional core (e.g. `Vouch.Pinning`), and folds the
  outcome back into the context via `Vouch.Context.pass/2` or `Vouch.Context.halt/2`.

  Keep logic in the core, not the adapter — that is what keeps every capability
  usable on its own, outside the pipeline.
  """

  @doc "Validate and normalize options once, before the chain runs."
  @callback init(opts :: keyword()) :: keyword()

  @doc "Run against the current context and return an enriched context."
  @callback run(ctx :: Vouch.Context.t(), opts :: keyword()) :: Vouch.Context.t()

  @optional_callbacks init: 1
end
