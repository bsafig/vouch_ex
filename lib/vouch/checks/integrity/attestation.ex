defmodule Vouch.Checks.Integrity.Attestation do
  @moduledoc """
  Pipeline adapter for `Vouch.Attestation.verify/2`: runs a pluggable remote
  attestation verifier and records the established claims (Layer 3).

  On success the verifier's claims are stored under `ctx.assigns.attestation`
  for later checks or the caller to inspect.

  Options:

    * `:verifier` — a `Vouch.Attestation.Verifier` module or function (required)
    * `:evidence` — the evidence to verify (overrides `ctx.response.body`)

  Remaining options are forwarded to the verifier.
  """

  @behaviour Vouch.Check

  alias Vouch.{Context, Error, Result}

  @impl true
  def init(opts) do
    _ = Keyword.fetch!(opts, :verifier)
    opts
  end

  @impl true
  def run(%Context{} = ctx, opts) do
    {evidence, verify_opts} = Keyword.pop(opts, :evidence)
    evidence = evidence || (ctx.response && ctx.response[:body])

    case Vouch.Attestation.verify(evidence, verify_opts) do
      {:ok, claims} ->
        ctx
        |> Context.assign(:attestation, claims)
        |> Context.pass(Result.ok(:attestation, "attestation verified", claims))

      {:error, %Error{} = error} ->
        Context.halt(ctx, Result.from_error(:attestation, error))

      # A verifier's own error reason — wrap it so the report carries a stable code.
      {:error, reason} ->
        Context.halt(
          ctx,
          Result.from_error(
            :attestation,
            Error.new(:attestation_error, check: :attestation, meta: %{detail: reason})
          )
        )
    end
  end
end
