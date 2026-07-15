defmodule Vouch.Profile do
  @moduledoc """
  Define a reusable, named trust profile — a compile-time chain of checks.

      defmodule MyApp.BankTrust do
        use Vouch.Profile

        check Vouch.Checks.Reachability.TCP, timeout: 2_000
        check Vouch.Checks.Transport.TLSHandshake
        check Vouch.Checks.Transport.Pinning, spki: "sha256//abc..."
      end

      MyApp.BankTrust.verify("api.bank.example.com", port: 443)
      #=> %Vouch.Report{verdict: :trusted, ...}

  A profile is a shareable, testable, observable policy — the "company trust
  policy" endpoint of the on-ramp that starts with a single standalone check.
  """

  @doc false
  defmacro __using__(_opts) do
    quote do
      import Vouch.Profile, only: [check: 1, check: 2]
      Module.register_attribute(__MODULE__, :vouch_checks, accumulate: true)
      @before_compile Vouch.Profile
    end
  end

  @doc "Append a check (optionally with options) to the profile."
  defmacro check(module, opts \\ []) do
    quote do
      @vouch_checks {unquote(module), unquote(opts)}
    end
  end

  @doc false
  defmacro __before_compile__(_env) do
    quote do
      @doc "Run this profile's trust chain against `host`."
      @spec verify(String.t(), keyword()) :: Vouch.Report.t()
      def verify(host, opts \\ []) do
        host
        |> Vouch.Context.new(opts)
        |> Vouch.Chain.run(checks())
        |> Vouch.Report.from_context()
      end

      @doc "The ordered list of checks in this profile."
      @spec checks() :: [Vouch.Chain.step()]
      def checks, do: Enum.reverse(@vouch_checks)
    end
  end
end
