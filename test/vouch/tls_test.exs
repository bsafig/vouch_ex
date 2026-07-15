defmodule Vouch.TLSTest do
  use ExUnit.Case, async: false

  alias VouchTest.Certs

  setup do
    {ca, ca_key} = Certs.ca()
    {leaf, leaf_key} = Certs.leaf(ca, ca_key, ["localhost"])

    %{
      ca: ca,
      ca_key: ca_key,
      ca_der: Certs.der(ca),
      leaf_der: Certs.der(leaf),
      leaf_key: leaf_key
    }
  end

  # Start a loopback TLS server that completes one handshake, then closes.
  defp start_server(cert_der, key, ca_der, extra \\ []) do
    opts =
      [
        :binary,
        active: false,
        reuseaddr: true,
        ip: {127, 0, 0, 1},
        cert: cert_der,
        key: Certs.key_entry(key),
        cacerts: [ca_der]
      ] ++ extra

    {:ok, lsock} = :ssl.listen(0, opts)
    {:ok, {_addr, port}} = :ssl.sockname(lsock)

    spawn_link(fn ->
      case :ssl.transport_accept(lsock, 5_000) do
        {:ok, tsock} ->
          _ = :ssl.handshake(tsock, 5_000)
          Process.sleep(100)
          :ssl.close(tsock)

        _ ->
          :ok
      end

      :ssl.close(lsock)
    end)

    port
  end

  test "captures the peer certificate chain", ctx do
    port = start_server(ctx.leaf_der, ctx.leaf_key, ctx.ca_der)

    assert {:ok, chain} =
             Vouch.TLS.peer_chain("localhost", port, cacerts: [ctx.ca_der], timeout: 2_000)

    assert [captured_leaf | _] = chain
    assert captured_leaf == ctx.leaf_der
  end

  test "mutual TLS: presenting a client certificate succeeds", ctx do
    {client, client_key} = Certs.leaf(ctx.ca, ctx.ca_key, ["client"])

    port =
      start_server(ctx.leaf_der, ctx.leaf_key, ctx.ca_der,
        verify: :verify_peer,
        fail_if_no_peer_cert: true
      )

    assert {:ok, _chain} =
             Vouch.TLS.peer_chain("localhost", port,
               cacerts: [ctx.ca_der],
               cert: Certs.der(client),
               key: Certs.key_entry(client_key),
               timeout: 2_000
             )
  end
end
