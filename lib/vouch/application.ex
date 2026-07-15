defmodule Vouch.Application do
  @moduledoc false

  use Application

  @impl true
  def start(_type, _args) do
    children = [
      # Stateful trust caches live under supervision so they restart cleanly.
      Vouch.Cache.OCSPCache
    ]

    opts = [strategy: :one_for_one, name: Vouch.Supervisor]
    Supervisor.start_link(children, opts)
  end
end
