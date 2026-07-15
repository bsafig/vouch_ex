defmodule Vouch.MixProject do
  use Mix.Project

  @version "0.1.0"
  @source_url "https://github.com/bsafig/vouch_ex"

  def project do
    [
      app: :vouch,
      version: @version,
      elixir: "~> 1.15",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      name: "Vouch",
      description: description(),
      package: package(),
      source_url: @source_url,
      docs: docs()
    ]
  end

  def application do
    [
      extra_applications: [:logger, :ssl, :public_key, :crypto, :inets],
      mod: {Vouch.Application, []}
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    [
      {:x509, "~> 0.9"},
      {:castore, "~> 1.0"},
      {:mint, "~> 1.6"},
      {:telemetry, "~> 1.2"},
      {:jason, "~> 1.4"},
      {:ex_doc, "~> 0.34", only: :dev, runtime: false},
      {:stream_data, "~> 1.1", only: [:dev, :test]}
    ]
  end

  defp description do
    "Composable, multi-layer trustworthy-connection checks for Elixir & the BEAM: " <>
      "reachability, TLS/PKI, and data integrity as an assemblable chain."
  end

  defp package do
    [
      licenses: ["MIT"],
      links: %{"GitHub" => @source_url},
      maintainers: ["Ben Safigan"]
    ]
  end

  defp docs do
    [
      main: "readme",
      extras: ["README.md"],
      source_ref: "v#{@version}",
      source_url: @source_url
    ]
  end
end
