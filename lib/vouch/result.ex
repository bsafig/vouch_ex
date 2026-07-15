defmodule Vouch.Result do
  @moduledoc """
  The outcome of a single check. A running chain accumulates a list of these.
  """

  @type status :: :ok | :warn | :error

  @type t :: %__MODULE__{
          check: atom(),
          status: status(),
          message: String.t(),
          meta: map()
        }

  @enforce_keys [:check, :status, :message]
  defstruct [:check, :status, :message, meta: %{}]

  @doc "A passing result."
  @spec ok(atom(), String.t(), map()) :: t()
  def ok(check, message, meta \\ %{}),
    do: %__MODULE__{check: check, status: :ok, message: message, meta: meta}

  @doc "A non-fatal warning (e.g. a soft-failed revocation check)."
  @spec warn(atom(), String.t(), map()) :: t()
  def warn(check, message, meta \\ %{}),
    do: %__MODULE__{check: check, status: :warn, message: message, meta: meta}

  @doc "A fatal result that halts the chain."
  @spec error(atom(), String.t(), map()) :: t()
  def error(check, message, meta \\ %{}),
    do: %__MODULE__{check: check, status: :error, message: message, meta: meta}
end
