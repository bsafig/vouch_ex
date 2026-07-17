defmodule Vouch.Context do
  @moduledoc """
  Immutable state threaded through a trust chain. Each check receives a context
  and returns an enriched copy — checks never mutate, they transform.
  """

  alias Vouch.Result

  @type t :: %__MODULE__{
          host: String.t() | nil,
          port: :inet.port_number(),
          transport: :tcp | :tls,
          socket: term() | nil,
          peer_chain: [binary()] | nil,
          response: map() | nil,
          results: [Result.t()],
          halted?: boolean(),
          opts: keyword(),
          assigns: map()
        }

  defstruct host: nil,
            port: 443,
            transport: :tls,
            socket: nil,
            peer_chain: nil,
            response: nil,
            results: [],
            halted?: false,
            opts: [],
            assigns: %{}

  @doc "Build a fresh context for `host`."
  @spec new(String.t(), keyword()) :: t()
  def new(host, opts \\ []) when is_binary(host) do
    %__MODULE__{
      host: host,
      port: Keyword.get(opts, :port, 443),
      transport: Keyword.get(opts, :transport, :tls),
      opts: opts
    }
  end

  @doc "Record a passing (or warning) result and continue the chain."
  @spec pass(t(), Result.t()) :: t()
  def pass(%__MODULE__{} = ctx, %Result{} = result),
    do: %{ctx | results: ctx.results ++ [result]}

  @doc "Record a result and halt the chain — no further checks run."
  @spec halt(t(), Result.t()) :: t()
  def halt(%__MODULE__{} = ctx, %Result{} = result),
    do: %{ctx | halted?: true, results: ctx.results ++ [result]}

  @doc "Store the peer certificate chain (DER binaries, leaf first)."
  @spec put_peer_chain(t(), [binary()]) :: t()
  def put_peer_chain(%__MODULE__{} = ctx, chain) when is_list(chain),
    do: %{ctx | peer_chain: chain}

  @doc """
  Store the fetched response so Layer-3 (data-integrity) checks can inspect it.

  `response` is a map with any of `:status`, `:headers` (a list of
  `{name, value}` pairs) and `:body` (a raw binary).
  """
  @spec put_response(t(), map()) :: t()
  def put_response(%__MODULE__{} = ctx, response) when is_map(response),
    do: %{ctx | response: response}

  @doc "Store a value in the scratch space for later checks."
  @spec assign(t(), atom(), term()) :: t()
  def assign(%__MODULE__{} = ctx, key, value) when is_atom(key),
    do: %{ctx | assigns: Map.put(ctx.assigns, key, value)}
end
