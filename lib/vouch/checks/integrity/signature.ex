defmodule Vouch.Checks.Integrity.Signature do
  @moduledoc """
  Pipeline adapter for `Vouch.Signature.verify/2`: verifies the response's
  HTTP Message Signature (RFC 9421) (Layer 3).

  Assembles the signed message from the context (host as `@authority`, transport
  as `@scheme`, the stored response status and headers) and the check options,
  then delegates. Anything on the message can be overridden via options, or the
  whole message supplied with `:message`.

  Options:

    * `:key` — verification key (required; see `Vouch.Signature`)
    * `:algorithm`, `:label` — passed through
    * `:message` — supply the full message map, bypassing assembly
    * `:method`, `:authority`, `:scheme`, `:path`, `:query`, `:target_uri`,
      `:status`, `:headers` — individual message overrides
  """

  @behaviour Vouch.Check

  alias Vouch.{Context, Result}

  @impl true
  def init(opts) do
    _ = Keyword.fetch!(opts, :key)
    opts
  end

  @impl true
  def run(%Context{} = ctx, opts) do
    message = opts[:message] || assemble(ctx, opts)

    case Vouch.Signature.verify(message, opts) do
      :ok ->
        Context.pass(ctx, Result.ok(:signature, "message signature verified"))

      {:error, reason} ->
        Context.halt(
          ctx,
          Result.error(:signature, "signature verification failed: #{inspect(reason)}")
        )
    end
  end

  defp assemble(%Context{} = ctx, opts) do
    response = ctx.response || %{}
    headers = (response[:headers] || []) ++ (opts[:headers] || [])

    %{
      method: opts[:method],
      authority: opts[:authority] || ctx.host,
      scheme: opts[:scheme] || scheme(ctx.transport),
      path: opts[:path],
      query: opts[:query],
      target_uri: opts[:target_uri],
      status: opts[:status] || response[:status],
      headers: headers
    }
  end

  defp scheme(:tls), do: "https"
  defp scheme(_), do: "http"
end
