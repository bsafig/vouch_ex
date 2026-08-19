defmodule Vouch.Checks.Integrity.Digest do
  @moduledoc """
  Pipeline adapter for `Vouch.Digest.verify/2`: confirms the response body
  matches its `Content-Digest` header (Layer 3).

  Translation-only. Reads the body and header from the check options, falling
  back to the response stored on the context via `Vouch.Context.put_response/2`.

  Options:

    * `:body` — the raw body (overrides `ctx.response.body`)
    * `:content_digest` — the header value (overrides the response header)
  """

  @behaviour Vouch.Check

  alias Vouch.{Context, Error, Result}

  @impl true
  def init(opts), do: Keyword.validate!(opts, body: nil, content_digest: nil)

  @impl true
  def run(%Context{} = ctx, opts) do
    response = ctx.response || %{}
    body = opts[:body] || response[:body]
    header = opts[:content_digest] || header_value(response[:headers], "content-digest")

    cond do
      is_nil(body) ->
        Context.halt(ctx, Result.from_error(:digest, Error.new(:no_body, check: :digest)))

      is_nil(header) ->
        Context.halt(
          ctx,
          Result.from_error(
            :digest,
            Error.new(:malformed,
              check: :digest,
              message: "no Content-Digest header present",
              remediation: "ensure the response carries a Content-Digest header (RFC 9530)"
            )
          )
        )

      true ->
        verify(ctx, body, header)
    end
  end

  defp verify(ctx, body, header) do
    case Vouch.Digest.verify(body, header) do
      :ok ->
        Context.pass(ctx, Result.ok(:digest, "body matches Content-Digest"))

      {:error, %Error{} = error} ->
        Context.halt(ctx, Result.from_error(:digest, error))
    end
  end

  defp header_value(nil, _name), do: nil

  defp header_value(headers, name) do
    Enum.find_value(headers, fn {n, v} ->
      if to_string(n) |> String.downcase() == name, do: v
    end)
  end
end
