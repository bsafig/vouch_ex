defmodule Vouch.Cache.OCSPCacheTest do
  # Not async: the cache is a single named, app-supervised process.
  use ExUnit.Case, async: false

  alias Vouch.Cache.OCSPCache
  alias VouchTest.Certs

  setup do
    :ok = OCSPCache.flush()
    {ca, ca_key} = Certs.ca()
    {leaf, _key} = Certs.leaf(ca, ca_key)
    chain = [Certs.der(leaf), Certs.der(ca)]
    %{ca: ca, ca_key: ca_key, leaf: leaf, chain: chain}
  end

  test "caches a good verdict until nextUpdate", ctx do
    good = Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key, status: :good)
    revoked = Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key, status: :revoked)

    assert OCSPCache.status(ctx.chain, ocsp_response_der: good) == :good

    # A subsequent (contradictory) response is ignored while the cache is warm.
    assert OCSPCache.status(ctx.chain, ocsp_response_der: revoked) == :good
  end

  test "caches a revoked verdict", ctx do
    revoked = Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key, status: :revoked)
    good = Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key, status: :good)

    assert OCSPCache.status(ctx.chain, ocsp_response_der: revoked) == :revoked
    assert OCSPCache.status(ctx.chain, ocsp_response_der: good) == :revoked
  end

  test "does not cache unknown results", ctx do
    {_other, other_key} = Certs.ca("Other CA")
    bad = Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key, signer_key: other_key)
    good = Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key, status: :good)

    # Signature fails to verify -> unknown, and must NOT poison the cache.
    assert OCSPCache.status(ctx.chain, ocsp_response_der: bad) == :unknown
    assert OCSPCache.status(ctx.chain, ocsp_response_der: good) == :good
  end

  test "unknown when there is no issuer to ask", ctx do
    assert OCSPCache.status([hd(ctx.chain)]) == :unknown
  end

  test "re-fetches once an entry has expired", ctx do
    past = DateTime.add(DateTime.utc_now(), -1, :day)

    expired =
      Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key,
        this_update: DateTime.add(past, -1, :day),
        next_update: past
      )

    good = Certs.ocsp_response(ctx.leaf, ctx.ca, ctx.ca_key, status: :good)

    # The expired response can't be verified now, so nothing is cached...
    assert OCSPCache.status(ctx.chain, ocsp_response_der: expired) == :unknown
    # ...and a fresh, valid response is honored.
    assert OCSPCache.status(ctx.chain, ocsp_response_der: good) == :good
  end
end
