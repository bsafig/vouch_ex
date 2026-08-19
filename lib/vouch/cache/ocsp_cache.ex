defmodule Vouch.Cache.OCSPCache do
  @moduledoc """
  Supervised, TTL-honoring cache for OCSP revocation responses.

  OTP's built-in CRL cache does not actually retain OCSP responses, so every TLS
  handshake would trigger a fresh network lookup. This GenServer caches validated
  OCSP statuses keyed by `{issuer_key_hash, serial}`, honoring each response's
  `nextUpdate` as its TTL — the ergonomic gap the Elixir ecosystem is missing
  today, and a core reason this library exists.

  Reads hit a public ETS table directly (no GenServer round-trip); misses and
  expired entries fall through to `Vouch.OCSP.check/2` and are written back. The
  owning process periodically sweeps expired rows.

      Vouch.Cache.OCSPCache.status([leaf_der, issuer_der])
      #=> :good | :revoked | :unknown

  Pass `ocsp_response_der: der` in `opts` to seed the cache from a stapled
  response instead of fetching over the network.
  """

  use GenServer

  alias Vouch.OCSP

  @table __MODULE__
  @sweep_interval :timer.minutes(10)
  # A status with no nextUpdate still gets a short TTL so we recheck reasonably.
  @default_ttl_seconds 300

  @type status :: :good | :revoked | :unknown

  @doc false
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc """
  Return the cached (or freshly fetched) revocation status for a cert `chain`
  (DER binaries, leaf first).

  On a cache miss (or expired entry) this runs `Vouch.OCSP.check/2` and caches a
  `:good`/`:revoked` verdict until the response's `nextUpdate`. `:unknown` results
  are not cached, so a transient inability to reach the responder is retried.
  """
  @spec status([binary()], keyword()) :: status()
  def status(chain, opts \\ [])
  def status([], _opts), do: :unknown

  def status([_leaf | _] = chain, opts) do
    case lookup(cache_key(chain, opts)) do
      {:hit, status} -> status
      :miss -> resolve_and_cache(chain, opts)
    end
  end

  @doc "Drop all cached entries. Mainly useful in tests."
  @spec flush() :: :ok
  def flush, do: GenServer.call(__MODULE__, :flush)

  @doc false
  # The write path is serialized through the owner so concurrent misses for the
  # same cert don't race; reads stay lock-free against the public table.
  def put(key, status, expires_at),
    do: GenServer.call(__MODULE__, {:put, key, status, expires_at})

  # --- Server ---

  @impl true
  def init(_opts) do
    table =
      :ets.new(@table, [
        :named_table,
        :public,
        :set,
        read_concurrency: true
      ])

    schedule_sweep()
    {:ok, %{table: table}}
  end

  @impl true
  def handle_call({:put, key, status, expires_at}, _from, state) do
    :ets.insert(@table, {key, status, expires_at})
    {:reply, :ok, state}
  end

  def handle_call(:flush, _from, state) do
    :ets.delete_all_objects(@table)
    {:reply, :ok, state}
  end

  @impl true
  def handle_info(:sweep, state) do
    sweep_expired()
    schedule_sweep()
    {:noreply, state}
  end

  # --- Internals ---

  defp resolve_and_cache(chain, opts) do
    case OCSP.check(chain, opts) do
      {:ok, %{status: :good} = outcome} ->
        cache(chain, opts, :good, outcome.next_update)
        :good

      {:ok, %{status: :unknown}} ->
        # Don't cache "unknown" — it usually means we couldn't reach the responder.
        :unknown

      {:error, %Vouch.Error{reason: :revoked}} ->
        # Revocation is monotonic; cache it for the default window.
        cache(chain, opts, :revoked, nil)
        :revoked

      {:error, %Vouch.Error{}} ->
        :unknown
    end
  end

  defp cache(chain, opts, status, next_update) do
    if table_started?() do
      put(cache_key(chain, opts), status, expires_at(next_update))
    end
  end

  defp lookup(key) do
    with true <- table_started?(),
         [{^key, status, expires_at}] <- :ets.lookup(@table, key),
         false <- expired?(expires_at) do
      {:hit, status}
    else
      _ -> :miss
    end
  end

  defp cache_key([leaf | rest], opts) do
    issuer = Keyword.get(opts, :issuer_der) || List.first(rest)
    :crypto.hash(:sha256, [leaf, issuer || <<>>])
  end

  defp expires_at(%DateTime{} = next_update), do: DateTime.to_unix(next_update)
  defp expires_at(nil), do: now_unix() + @default_ttl_seconds

  defp expired?(expires_at), do: expires_at <= now_unix()

  defp now_unix, do: System.system_time(:second)

  defp sweep_expired do
    now = now_unix()
    :ets.select_delete(@table, [{{:_, :_, :"$1"}, [{:"=<", :"$1", now}], [true]}])
  end

  defp table_started?, do: :ets.whereis(@table) != :undefined

  defp schedule_sweep, do: Process.send_after(self(), :sweep, @sweep_interval)
end
