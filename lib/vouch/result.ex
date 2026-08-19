defmodule Vouch.Result do
  @moduledoc """
  The outcome of a single check. A running chain accumulates a list of these.

  Alongside a human `message`, a result carries the same machine-stable `reason`
  (see `Vouch.Reason`) and `remediation` hint that `Vouch.Error` does, so a
  pipeline failure is as matchable and actionable as a standalone core call:
  `report.failed.reason` and `report.failed.remediation`.
  """

  alias Vouch.Error

  @type status :: :ok | :warn | :error

  @type t :: %__MODULE__{
          check: atom(),
          status: status(),
          message: String.t(),
          reason: atom() | nil,
          remediation: String.t() | nil,
          meta: map()
        }

  @enforce_keys [:check, :status, :message]
  defstruct [:check, :status, :message, :reason, :remediation, meta: %{}]

  @doc "A passing result."
  @spec ok(atom(), String.t(), map()) :: t()
  def ok(check, message, meta \\ %{}),
    do: %__MODULE__{check: check, status: :ok, message: message, meta: meta}

  @doc """
  A non-fatal warning (e.g. a soft-failed revocation check, or a near-expiry cert).

  Accepts `:reason`, `:remediation`, and `:meta` as options.
  """
  @spec warn(atom(), String.t(), keyword()) :: t()
  def warn(check, message, opts \\ []),
    do: build(check, :warn, message, opts)

  @doc """
  A fatal result that halts the chain.

  Accepts `:reason`, `:remediation`, and `:meta` as options. Prefer `from_error/3`
  when you already hold a `Vouch.Error`.
  """
  @spec error(atom(), String.t(), keyword()) :: t()
  def error(check, message, opts \\ []),
    do: build(check, :error, message, opts)

  @doc """
  Build a result from a `Vouch.Error`, carrying its reason, message, remediation,
  and meta through unchanged. Defaults to an `:error` status; pass `status: :warn`
  for a soft failure.

      Result.from_error(:pinning, error)
      Result.from_error(:ocsp, error, status: :warn)
  """
  @spec from_error(atom(), Error.t(), keyword()) :: t()
  def from_error(check, %Error{} = error, opts \\ []) do
    %__MODULE__{
      check: check,
      status: Keyword.get(opts, :status, :error),
      message: Keyword.get(opts, :message, error.message),
      reason: error.reason,
      remediation: error.remediation,
      meta: error.meta
    }
  end

  defp build(check, status, message, opts) do
    # Back-compat: earlier callers passed a bare meta map as the 3rd positional arg.
    opts = if is_map(opts), do: [meta: opts], else: opts

    %__MODULE__{
      check: check,
      status: status,
      message: message,
      reason: Keyword.get(opts, :reason),
      remediation: Keyword.get(opts, :remediation),
      meta: Keyword.get(opts, :meta, %{})
    }
  end
end
