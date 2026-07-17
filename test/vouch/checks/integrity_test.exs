defmodule Vouch.Checks.IntegrityTest do
  use ExUnit.Case, async: true

  alias Vouch.{Digest, Report, Signature}

  defmodule OkVerifier do
    @behaviour Vouch.Attestation.Verifier
    @impl true
    def verify("good", _opts), do: {:ok, %{level: :high}}
    def verify(_, _opts), do: {:error, :untrusted}
  end

  defp ctx(response) do
    "svc.example.com"
    |> Vouch.connect(port: 443)
    |> Vouch.with_response(response)
  end

  describe "content_digest/2 adapter" do
    test "passes when the body matches the header" do
      body = ~s({"a":1})
      header = Digest.content_digest(body, [:sha256])

      report =
        %{body: body, headers: [{"content-digest", header}]}
        |> ctx()
        |> Vouch.content_digest()
        |> Vouch.report()

      assert %Report{verdict: :trusted} = report
    end

    test "halts on a mismatch" do
      report =
        %{body: "tampered", headers: [{"content-digest", Digest.content_digest("real")}]}
        |> ctx()
        |> Vouch.content_digest()
        |> Vouch.report()

      assert %Report{verdict: :untrusted, failed: %{check: :digest}} = report
    end
  end

  describe "message_signature/2 adapter" do
    setup do
      {pub, priv} = :crypto.generate_key(:eddsa, :ed25519)

      {:ok, sig_headers} =
        Signature.sign(%{status: 200, headers: [{"content-type", "application/json"}]},
          key: priv,
          algorithm: :ed25519,
          components: ["@status", "content-type"],
          keyid: "k1"
        )

      headers = [{"content-type", "application/json"}] ++ Enum.to_list(sig_headers)
      %{pub: pub, headers: headers}
    end

    test "verifies a signed response", %{pub: pub, headers: headers} do
      report =
        %{status: 200, headers: headers}
        |> ctx()
        |> Vouch.message_signature(key: pub)
        |> Vouch.report()

      assert %Report{verdict: :trusted} = report
    end

    test "halts when the status was tampered", %{pub: pub, headers: headers} do
      report =
        %{status: 500, headers: headers}
        |> ctx()
        |> Vouch.message_signature(key: pub)
        |> Vouch.report()

      assert %Report{verdict: :untrusted, failed: %{check: :signature}} = report
    end
  end

  describe "schema_valid/2 adapter" do
    test "decodes JSON and validates" do
      report =
        %{body: ~s({"id":1,"name":"a"})}
        |> ctx()
        |> Vouch.schema_valid(schema: %{"id" => :integer, "name" => :string})
        |> Vouch.report()

      assert %Report{verdict: :trusted} = report
    end

    test "halts with structured errors on a shape mismatch" do
      report =
        %{body: ~s({"id":"nope"})}
        |> ctx()
        |> Vouch.schema_valid(schema: %{"id" => :integer})
        |> Vouch.report()

      assert %Report{verdict: :untrusted, failed: %{check: :schema, meta: %{errors: [_ | _]}}} =
               report
    end
  end

  describe "attested/2 adapter" do
    test "passes and stashes claims" do
      ctx =
        %{body: "good"}
        |> ctx()
        |> Vouch.attested(verifier: OkVerifier)

      assert %Report{verdict: :trusted} = Vouch.report(ctx)
      assert ctx.assigns.attestation == %{level: :high}
    end

    test "halts on an untrusted attestation" do
      report =
        %{body: "forged"}
        |> ctx()
        |> Vouch.attested(verifier: OkVerifier)
        |> Vouch.report()

      assert %Report{verdict: :untrusted, failed: %{check: :attestation}} = report
    end
  end

  test "a full L3 chain short-circuits at the first broken link" do
    report =
      %{body: "tampered", headers: [{"content-digest", Digest.content_digest("real")}]}
      |> ctx()
      |> Vouch.content_digest()
      |> Vouch.schema_valid(schema: %{"id" => :integer})
      |> Vouch.report()

    # Digest fails first; schema never runs.
    assert %Report{verdict: :untrusted, failed: %{check: :digest}} = report
    assert Enum.map(report.results, & &1.check) == [:digest]
  end
end
