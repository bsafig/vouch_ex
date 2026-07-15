defmodule Vouch.HTTPTest do
  use ExUnit.Case, async: true

  alias Vouch.HTTP

  # A one-shot TCP server that ignores the request and returns a canned HTTP/1.1
  # response, so these tests exercise the real Mint request path fully offline.
  defp canned_server(response) do
    {:ok, listen} =
      :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true, ip: {127, 0, 0, 1}])

    {:ok, port} = :inet.port(listen)

    spawn_link(fn ->
      {:ok, socket} = :gen_tcp.accept(listen)
      _ = :gen_tcp.recv(socket, 0, 1_000)
      :gen_tcp.send(socket, response)
      :gen_tcp.close(socket)
      :gen_tcp.close(listen)
    end)

    port
  end

  @ok "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"
  @err "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"

  test "reports healthy for a 2xx response" do
    port = canned_server(@ok)

    assert {:ok, %{status: 200, healthy?: true}} =
             HTTP.health("127.0.0.1", scheme: :http, port: port, timeout: 2_000)
  end

  test "reports unhealthy for a 5xx response" do
    port = canned_server(@err)

    assert {:ok, %{status: 503, healthy?: false}} =
             HTTP.health("127.0.0.1", scheme: :http, port: port, timeout: 2_000)
  end

  test "a custom expected_status can accept an otherwise-unhealthy code" do
    port = canned_server(@err)

    assert {:ok, %{status: 503, healthy?: true}} =
             HTTP.health("127.0.0.1",
               scheme: :http,
               port: port,
               timeout: 2_000,
               expected_status: [503]
             )
  end

  test "healthy?/2 returns a bare boolean" do
    port = canned_server(@ok)
    assert HTTP.healthy?("127.0.0.1", scheme: :http, port: port, timeout: 2_000)
  end
end
