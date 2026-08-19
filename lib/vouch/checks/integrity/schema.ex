defmodule Vouch.Checks.Integrity.Schema do
  @moduledoc """
  Pipeline adapter for `Vouch.Schema.validate/2`: confirms the response body has
  the expected shape (Layer 3).

  By default the body is decoded as JSON (via Jason) before validation. Provide
  the value directly with `:data`, or disable decoding with `decode: false`.

  Options:

    * `:schema` — the schema to validate against (required)
    * `:data` — the value to validate (overrides `ctx.response.body`)
    * `:decode` — `:json` (default) or `false` to validate the raw body
  """

  @behaviour Vouch.Check

  alias Vouch.{Context, Error, Result}

  @impl true
  def init(opts) do
    _ = Keyword.fetch!(opts, :schema)
    Keyword.put_new(opts, :decode, :json)
  end

  @impl true
  def run(%Context{} = ctx, opts) do
    with {:ok, data} <- resolve_data(ctx, opts),
         :ok <- Vouch.Schema.validate(data, opts[:schema]) do
      Context.pass(ctx, Result.ok(:schema, "body matches schema"))
    else
      {:error, :no_body} ->
        Context.halt(ctx, Result.from_error(:schema, Error.new(:no_body, check: :schema)))

      {:error, {:decode, reason}} ->
        Context.halt(
          ctx,
          Result.from_error(
            :schema,
            Error.new(:malformed,
              check: :schema,
              message: "body is not valid JSON",
              remediation: "ensure the response body is well-formed JSON, or set `decode: false`",
              meta: %{detail: reason}
            )
          )
        )

      {:error, %Error{} = error} ->
        Context.halt(ctx, Result.from_error(:schema, error))
    end
  end

  defp resolve_data(ctx, opts) do
    cond do
      Keyword.has_key?(opts, :data) -> {:ok, opts[:data]}
      true -> decode(ctx.response && ctx.response[:body], opts[:decode])
    end
  end

  defp decode(nil, _mode), do: {:error, :no_body}
  defp decode(body, false), do: {:ok, body}

  defp decode(body, :json) do
    case Jason.decode(body) do
      {:ok, data} -> {:ok, data}
      {:error, reason} -> {:error, {:decode, reason}}
    end
  end
end
