defmodule Vouch.Error do
  @moduledoc """
  The uniform error every Vouch core returns on failure.

  Cores follow one contract: success is `:ok` or `{:ok, info}`; **failure is
  always `{:error, %Vouch.Error{}}`**. That lets callers pattern-match on a stable
  `reason` atom (see `Vouch.Reason`) without parsing free text:

      case Vouch.Pinning.verify(chain, spki: pin) do
        :ok -> :trusted
        {:error, %Vouch.Error{reason: :no_pin_match}} -> rotate_pins()
        {:error, %Vouch.Error{} = err} -> Logger.warning(Exception.message(err))
      end

  Fields:

    * `:reason` — a stable atom from `Vouch.Reason` (the contract)
    * `:message` — human-readable description (advisory)
    * `:remediation` — a hint on how to fix it, when one applies (advisory)
    * `:check` — the check/core that produced it, when known
    * `:meta` — structured detail (e.g. `%{detail: ...}`, `%{errors: [...]}`)

  It is also an `Exception`, so it can be raised or passed to `Exception.message/1`.
  """

  alias Vouch.Reason

  @type t :: %__MODULE__{
          reason: atom(),
          check: atom() | nil,
          message: String.t(),
          remediation: String.t() | nil,
          meta: map()
        }

  defexception [:reason, :check, :remediation, message: "", meta: %{}]

  @doc """
  Build an error for `reason`, filling `message`/`remediation` from `Vouch.Reason`
  unless overridden.

  Options: `:check`, `:message`, `:remediation`, `:meta`.

      Vouch.Error.new(:no_pin_match, check: :pinning, meta: %{pins: 2})
  """
  @spec new(atom(), keyword() | map()) :: t()
  def new(reason, opts \\ []) when is_atom(reason) do
    opts = Map.new(opts)

    %__MODULE__{
      reason: reason,
      check: Map.get(opts, :check),
      message: Map.get(opts, :message) || Reason.describe(reason),
      remediation: Map.get(opts, :remediation, Reason.remediation(reason)),
      meta: Map.get(opts, :meta, %{})
    }
  end

  @impl true
  def message(%__MODULE__{message: message, reason: reason}) do
    if message in [nil, ""], do: "vouch error: #{reason}", else: message
  end
end
