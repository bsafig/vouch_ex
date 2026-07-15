defmodule Vouch.Checks.Reachability.DNS do
  @moduledoc """
  Pipeline adapter for `Vouch.DNS.resolve/2`: confirms the target host resolves,
  stashing the resolved addresses in the context for later checks.

  Translation-only, wrapped in `Vouch.Retry` for resilience to transient
  resolution failures.
  """

  @behaviour Vouch.Check

  alias Vouch.{Context, Result, Retry}

  @impl true
  def init(opts) do
    Keyword.validate!(opts,
      family: :inet,
      timeout: 5_000,
      retries: 2,
      base_backoff: 100,
      max_backoff: 2_000,
      jitter: true
    )
  end

  @impl true
  def run(%Context{host: host} = ctx, opts) do
    case Retry.run(fn -> Vouch.DNS.resolve(host, opts) end, opts) do
      {:ok, addresses} ->
        ctx
        |> Context.assign(:dns_addresses, addresses)
        |> Context.pass(
          Result.ok(:dns, "resolved to #{format(addresses)}", %{addresses: addresses})
        )

      {:error, reason} ->
        Context.halt(ctx, Result.error(:dns, "resolution failed: #{inspect(reason)}"))
    end
  end

  defp format(addresses) do
    addresses
    |> Enum.map(fn addr -> addr |> :inet.ntoa() |> to_string() end)
    |> Enum.join(", ")
  end
end
