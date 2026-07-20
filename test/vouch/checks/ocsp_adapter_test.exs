defmodule Vouch.Checks.Transport.OCSPTest do
  use ExUnit.Case, async: true

  alias Vouch.Context
  alias VouchTest.Certs

  setup do
    {ca, ca_key} = Certs.ca()
    {leaf, _key} = Certs.leaf(ca, ca_key)

    ctx = %Context{host: "example.test", peer_chain: [Certs.der(leaf), Certs.der(ca)]}
    %{ca: ca, ca_key: ca_key, leaf: leaf, ctx: ctx}
  end

  test "passes for a good stapled response", ctx do
    resp = Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key, status: :good)

    report = ctx.ctx |> Vouch.ocsp(cache: false, ocsp_response_der: resp) |> Vouch.report()

    assert report.verdict == :trusted
    assert Enum.any?(report.results, &(&1.check == :ocsp and &1.status == :ok))
  end

  test "halts for a revoked response", ctx do
    resp = Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key, status: :revoked)

    report = ctx.ctx |> Vouch.ocsp(cache: false, ocsp_response_der: resp) |> Vouch.report()

    assert report.verdict == :untrusted
    assert report.failed.check == :ocsp
  end

  test "halts when no peer chain has been captured" do
    report = %Context{host: "h"} |> Vouch.ocsp(cache: false) |> Vouch.report()

    assert report.verdict == :untrusted
    assert report.failed.check == :ocsp
  end

  test "soft-fails an inconclusive check by default", ctx do
    {_other, other_key} = Certs.ca("Other CA")
    bad = Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key, signer_key: other_key)

    report = ctx.ctx |> Vouch.ocsp(cache: false, ocsp_response_der: bad) |> Vouch.report()

    assert report.verdict == :trusted
    assert Enum.any?(report.results, &(&1.check == :ocsp and &1.status == :warn))
  end

  test "soft_fail: false hard-fails an inconclusive check", ctx do
    {_other, other_key} = Certs.ca("Other CA")
    bad = Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key, signer_key: other_key)

    report =
      ctx.ctx
      |> Vouch.ocsp(cache: false, soft_fail: false, ocsp_response_der: bad)
      |> Vouch.report()

    assert report.verdict == :untrusted
    assert report.failed.check == :ocsp
  end
end
