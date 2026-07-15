defmodule Vouch.Cache.OCSPCache do
  @moduledoc """
  Supervised cache for OCSP revocation responses.

  OTP's built-in CRL cache does not actually retain responses, so every TLS
  handshake triggers a fresh network lookup. This GenServer caches validated
  OCSP statuses keyed by certificate serial, honoring the response's `nextUpdate`
  TTL — the ergonomic gap the Elixir ecosystem is missing today, and a core
  reason this library exists.

  Currently a skeleton: `status/2` returns `:unknown` until the OCSP client is
  implemented (see TODOs in `handle_call/3`).
  """

  use GenServer

  @type status :: :good | :revoked | :unknown

  @doc false
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc """
  Return the cached (or freshly fetched) revocation status for a cert `chain`
  (DER binaries, leaf first).
  """
  @spec status([binary()], keyword()) :: status()
  def status(_chain, _opts \\ []) do
    # TODO: route through GenServer.call/2 once the OCSP client lands.
    :unknown
  end

  @impl true
  def init(_opts) do
    # TODO: back the store with :ets for concurrent reads; sweep expired entries.
    {:ok, %{entries: %{}}}
  end

  @impl true
  def handle_call({:status, _chain, _opts}, _from, state) do
    # TODO:
    #   1. locate the OCSP responder URL from the leaf cert's AIA extension
    #   2. build + send an OCSP request (DER over HTTP via :inets/Mint)
    #   3. verify the responder's signature against the issuer
    #   4. cache by serial until `nextUpdate`, then answer :good | :revoked
    {:reply, :unknown, state}
  end
end
