defmodule Vouch.Checks.Reachability.HTTPHealth do
  @moduledoc """
  Pipeline adapter for `Vouch.HTTP.health/2`: checks that the target answers an
  HTTP(S) request with an acceptable status.

  Defaults to the context's port over HTTPS. Translation-only, wrapped in
  `Vouch.Retry`.
  """

  @behaviour Vouch.Check

  alias Vouch.{Context, Error, Result, Retry}

  @impl true
  def init(opts) do
    Keyword.validate!(opts,
      scheme: :https,
      port: nil,
      path: "/",
      method: "GET",
      timeout: 5_000,
      expected_status: 200..399,
      transport_opts: [],
      retries: 2,
      base_backoff: 100,
      max_backoff: 2_000,
      jitter: true
    )
  end

  @impl true
  def run(%Context{host: host, port: port} = ctx, opts) do
    # Default to the context's connection port unless one was given explicitly.
    opts = Keyword.update(opts, :port, port, fn given -> given || port end)

    case Retry.run(fn -> Vouch.HTTP.health(host, opts) end, opts) do
      {:ok, %{status: status, healthy?: true}} ->
        Context.pass(ctx, Result.ok(:http_health, "healthy (HTTP #{status})", %{status: status}))

      {:ok, %{status: status, healthy?: false}} ->
        Context.halt(
          ctx,
          Result.from_error(
            :http_health,
            Error.new(:unhealthy,
              check: :http_health,
              message: "unhealthy status HTTP #{status}",
              meta: %{status: status}
            )
          )
        )

      {:error, %Error{} = error} ->
        Context.halt(ctx, Result.from_error(:http_health, error))
    end
  end
end
