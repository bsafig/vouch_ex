defmodule Vouch.Signature do
  @moduledoc """
  Standalone HTTP Message Signatures (Layer 3), per
  [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421).

  Verifies (and can produce) `Signature` / `Signature-Input` headers over a
  reconstructed *signature base*. The base construction is pure and byte-exact:
  the `@signature-params` line and each covered-component identifier are taken
  verbatim from the `Signature-Input` value, so a base we build always matches
  the one the signer signed — regardless of serialization quirks.

  ## The message

  A message is a plain map describing the HTTP request or response the signature
  covers. Provide whatever the covered components reference:

      %{
        method: "POST",
        authority: "example.com",
        scheme: "https",
        path: "/foo",
        query: "?a=1",
        target_uri: "https://example.com/foo?a=1",
        status: 200,
        headers: [{"content-type", "application/json"}, {"content-digest", "..."}]
      }

  ## Supported algorithms

  `ed25519`, `ecdsa-p256-sha256`, `ecdsa-p384-sha384`, `rsa-pss-sha512`,
  `rsa-v1_5-sha256`, and `hmac-sha256`. The algorithm is taken from the `alg`
  parameter in `Signature-Input`, or from the `:algorithm` option.

  ## Key formats

  Keys are passed through to `:crypto` per algorithm; the shapes match what
  `:crypto.generate_key/2` returns:

    * `ed25519` — the raw 32-byte public key binary
    * `ecdsa-*` — the raw EC point binary (curve inferred from the algorithm)
    * `rsa-*`   — `[e, n]` (also accepts an `{:RSAPublicKey, n, e}` record)
    * `hmac-*`  — the shared secret binary

  Common X.509 key records are normalized automatically.
  """

  @type message :: map()
  @type algorithm ::
          :ed25519 | :ecdsa_p256 | :ecdsa_p384 | :rsa_pss | :rsa_v1_5 | :hmac

  @alg_names %{
    "ed25519" => :ed25519,
    "ecdsa-p256-sha256" => :ecdsa_p256,
    "ecdsa-p384-sha384" => :ecdsa_p384,
    "rsa-pss-sha512" => :rsa_pss,
    "rsa-v1_5-sha256" => :rsa_v1_5,
    "hmac-sha256" => :hmac
  }

  @doc """
  Verify a signature over `message`.

  Options:

    * `:key` — the verification key (required; see "Key formats")
    * `:signature_input` — the `Signature-Input` header value; defaults to the
      one found in `message.headers`
    * `:signature` — the `Signature` header value; defaults to `message.headers`
    * `:label` — which signature to verify when several are present (defaults to
      the sole label)
    * `:algorithm` — override the algorithm rather than read `alg`

  Returns `:ok` or `{:error, %Vouch.Error{}}`.
  """
  @spec verify(message(), keyword()) :: :ok | {:error, Vouch.Error.t()}
  def verify(message, opts) when is_map(message) do
    headers = normalize_headers(message[:headers] || [])
    sig_input = opts[:signature_input] || header_value(headers, "signature-input")
    sig_header = opts[:signature] || header_value(headers, "signature")

    with {:ok, key} <- fetch_key(opts),
         {:ok, label, raw_params} <- pick(sig_input, opts[:label], "signature-input"),
         {:ok, ^label, sig_value} <- pick(sig_header, label, "signature"),
         {:ok, sig_bytes} <- decode_signature(sig_value),
         {:ok, alg} <- resolve_algorithm(opts[:algorithm], raw_params),
         {:ok, base} <- build_base(message, headers, raw_params) do
      do_verify(alg, base, sig_bytes, key)
    end
    |> normalize()
  end

  @doc """
  Build the RFC 9421 signature base for `message` from a `Signature-Input`
  value. Useful on its own for debugging and interop testing.
  """
  @spec signature_base(message(), String.t(), String.t() | nil) ::
          {:ok, String.t()} | {:error, Vouch.Error.t()}
  def signature_base(message, signature_input, label \\ nil) do
    headers = normalize_headers(message[:headers] || [])

    with {:ok, _label, raw_params} <- pick(signature_input, label, "signature-input") do
      build_base(message, headers, raw_params)
    end
    |> normalize()
  end

  @doc """
  Sign `message`, returning `%{"signature-input" => ..., "signature" => ...}`.

  Options:

    * `:key` — the signing (private) key (required)
    * `:algorithm` — an `t:algorithm/0` (required)
    * `:components` — ordered component identifiers, e.g.
      `["@method", "@path", "content-digest"]` (required)
    * `:label` — signature label (default `"sig1"`)
    * `:created` — unix-second timestamp to emit as the `created` parameter
    * `:keyid` — key identifier to emit as the `keyid` parameter
  """
  @spec sign(message(), keyword()) ::
          {:ok, %{String.t() => String.t()}} | {:error, Vouch.Error.t()}
  def sign(message, opts) when is_map(message) do
    headers = normalize_headers(message[:headers] || [])
    alg = Keyword.fetch!(opts, :algorithm)
    components = Keyword.fetch!(opts, :components)
    label = Keyword.get(opts, :label, "sig1")
    key = Keyword.fetch!(opts, :key)

    raw_params = serialize_params(components, opts, alg)

    with {:ok, base} <- build_base(message, headers, raw_params),
         {:ok, sig} <- do_sign(alg, base, key) do
      {:ok,
       %{
         "signature-input" => "#{label}=#{raw_params}",
         "signature" => "#{label}=:#{Base.encode64(sig)}:"
       }}
    end
    |> normalize()
  end

  # --- signature base construction -----------------------------------------

  defp build_base(message, headers, raw_params) do
    with {:ok, inner_raw, _rest} <- split_inner_list(raw_params),
         members = split_members(inner_raw),
         {:ok, lines} <- component_lines(members, message, headers) do
      base =
        (lines ++ [~s("@signature-params": ) <> raw_params])
        |> Enum.join("\n")

      {:ok, base}
    end
  end

  defp component_lines(members, message, headers) do
    Enum.reduce_while(members, {:ok, []}, fn member, {:ok, acc} ->
      with {:ok, name, params} <- parse_member(member),
           {:ok, value} <- component_value(name, params, message, headers) do
        {:cont, {:ok, [member <> ": " <> value | acc]}}
      else
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, lines} -> {:ok, Enum.reverse(lines)}
      error -> error
    end
  end

  defp component_value("@" <> _ = name, params, message, _headers),
    do: derived_value(name, params, message)

  defp component_value(name, params, _message, headers) do
    case Map.keys(params) -- ["req"] do
      [] -> field_value(name, headers)
      unsupported -> {:error, {:unsupported_transform, name, unsupported}}
    end
  end

  defp field_value(name, headers) do
    case Enum.filter(headers, fn {n, _} -> n == name end) do
      [] -> {:error, {:missing_component, name}}
      matches -> {:ok, matches |> Enum.map(fn {_, v} -> String.trim(v) end) |> Enum.join(", ")}
    end
  end

  defp derived_value("@method", _p, m), do: with_field(m, :method, &String.upcase/1)
  defp derived_value("@authority", _p, m), do: with_field(m, :authority, &String.downcase/1)
  defp derived_value("@scheme", _p, m), do: with_field(m, :scheme, &String.downcase/1)
  defp derived_value("@target-uri", _p, m), do: with_field(m, :target_uri)
  defp derived_value("@request-target", _p, m), do: with_field(m, :request_target)
  defp derived_value("@path", _p, m), do: with_field(m, :path)
  defp derived_value("@status", _p, m), do: with_field(m, :status, &to_string/1)

  defp derived_value("@query", _p, m) do
    case m[:query] do
      nil -> {:error, {:missing_component, "@query"}}
      "" -> {:ok, "?"}
      q -> {:ok, if(String.starts_with?(q, "?"), do: q, else: "?" <> q)}
    end
  end

  defp derived_value("@query-param", %{"name" => pname}, m) do
    query = (m[:query] || "") |> String.trim_leading("?")

    query
    |> String.split("&", trim: true)
    |> Enum.find_value(fn pair ->
      case String.split(pair, "=", parts: 2) do
        [k, v] -> if URI.decode_www_form(k) == pname, do: URI.decode_www_form(v)
        [k] -> if URI.decode_www_form(k) == pname, do: ""
      end
    end)
    |> case do
      nil -> {:error, {:missing_query_param, pname}}
      value -> {:ok, value}
    end
  end

  defp derived_value(name, _p, _m), do: {:error, {:unsupported_component, name}}

  defp with_field(message, key, fun \\ & &1) do
    case Map.get(message, key) do
      nil -> {:error, {:missing_component, key}}
      value -> {:ok, fun.(value)}
    end
  end

  # --- structured-field parsing (the subset RFC 9421 needs) ----------------

  # Split a dictionary/inner-list string on `sep` at depth 0, ignoring
  # separators inside parentheses or double-quoted strings.
  defp split_top(string, sep) do
    do_split(String.to_charlist(string), sep, 0, false, [], [])
  end

  defp do_split([], _sep, _depth, _q, cur, acc),
    do: Enum.reverse([finish(cur) | acc])

  defp do_split([?\\, c | rest], sep, depth, true, cur, acc),
    do: do_split(rest, sep, depth, true, [c, ?\\ | cur], acc)

  defp do_split([?" | rest], sep, depth, q, cur, acc),
    do: do_split(rest, sep, depth, not q, [?" | cur], acc)

  defp do_split([?( | rest], sep, depth, false, cur, acc),
    do: do_split(rest, sep, depth + 1, false, [?( | cur], acc)

  defp do_split([?) | rest], sep, depth, false, cur, acc),
    do: do_split(rest, sep, depth - 1, false, [?) | cur], acc)

  defp do_split([c | rest], sep, 0, false, cur, acc) when c == sep,
    do: do_split(rest, sep, 0, false, [], [finish(cur) | acc])

  defp do_split([c | rest], sep, depth, q, cur, acc),
    do: do_split(rest, sep, depth, q, [c | cur], acc)

  defp finish(cur), do: cur |> Enum.reverse() |> List.to_string() |> String.trim()

  # A dictionary member is `label=value`; split on the first `=`.
  defp pick(nil, _label, which), do: {:error, {:missing_header, which}}

  defp pick(header, wanted, which) do
    entries =
      header
      |> split_top(?,)
      |> Enum.reject(&(&1 == ""))
      |> Enum.map(fn entry ->
        case String.split(entry, "=", parts: 2) do
          [label, value] -> {String.trim(label), String.trim(value)}
          [label] -> {String.trim(label), ""}
        end
      end)

    cond do
      wanted != nil ->
        find_label(entries, wanted, which)

      match?([_], entries) ->
        {label, value} = hd(entries)
        {:ok, label, value}

      entries == [] ->
        {:error, {:missing_header, which}}

      true ->
        {:error, {:ambiguous_label, which, Enum.map(entries, &elem(&1, 0))}}
    end
  end

  defp find_label(entries, wanted, which) do
    case List.keyfind(entries, wanted, 0) do
      {label, value} -> {:ok, label, value}
      nil -> {:error, {:label_not_found, which, wanted}}
    end
  end

  # Split `(a b c);params` → {:ok, "a b c", ";params"}
  defp split_inner_list(raw_params) do
    case String.trim_leading(raw_params) do
      "(" <> _ = trimmed -> take_paren(String.to_charlist(trimmed), 0, [])
      _ -> {:error, :malformed_signature_input}
    end
  end

  defp take_paren([?( | rest], 0, []), do: take_paren(rest, 1, [])

  defp take_paren([?) | rest], 1, acc),
    do: {:ok, acc |> Enum.reverse() |> List.to_string(), List.to_string(rest)}

  defp take_paren([?( | rest], depth, acc), do: take_paren(rest, depth + 1, [?( | acc])
  defp take_paren([?) | rest], depth, acc), do: take_paren(rest, depth - 1, [?) | acc])
  defp take_paren([c | rest], depth, acc), do: take_paren(rest, depth, [c | acc])
  defp take_paren([], _depth, _acc), do: {:error, :malformed_signature_input}

  # Members are space-separated at depth 0 (params attach with `;`, no spaces).
  defp split_members(inner) do
    inner |> split_top(?\s) |> Enum.reject(&(&1 == ""))
  end

  # `"name";p1;p2="v"` → {:ok, name, %{"p1" => true, "p2" => "v"}}
  defp parse_member(member) do
    case String.split(member, ";") do
      [quoted | params] ->
        case unquote_string(String.trim(quoted)) do
          {:ok, name} -> {:ok, name, parse_params(params)}
          :error -> {:error, {:malformed_component, member}}
        end

      _ ->
        {:error, {:malformed_component, member}}
    end
  end

  defp parse_params(params) do
    Map.new(params, fn param ->
      case String.split(String.trim(param), "=", parts: 2) do
        [k] -> {k, true}
        [k, v] -> {k, param_value(String.trim(v))}
      end
    end)
  end

  defp param_value(v) do
    case unquote_string(v) do
      {:ok, s} -> s
      :error -> v
    end
  end

  defp unquote_string(<<?", rest::binary>>) do
    if String.ends_with?(rest, "\"") do
      unquoted =
        rest
        |> String.slice(0..-2//1)
        |> String.replace("\\\"", "\"")
        |> String.replace("\\\\", "\\")

      {:ok, unquoted}
    else
      :error
    end
  end

  defp unquote_string(_), do: :error

  # --- algorithm resolution + crypto ---------------------------------------

  defp resolve_algorithm(nil, raw_params) do
    case Regex.run(~r/;alg="([^"]+)"/, raw_params) do
      [_, name] -> map_alg(name)
      nil -> {:error, :algorithm_unspecified}
    end
  end

  defp resolve_algorithm(alg, _raw_params) when is_atom(alg), do: {:ok, alg}
  defp resolve_algorithm(alg, _raw_params) when is_binary(alg), do: map_alg(alg)

  defp map_alg(name) do
    case Map.fetch(@alg_names, name) do
      {:ok, alg} -> {:ok, alg}
      :error -> {:error, {:unsupported_algorithm, name}}
    end
  end

  defp do_verify(:ed25519, base, sig, key),
    do: ok_if(:crypto.verify(:eddsa, :none, base, sig, [key, :ed25519]), :signature_invalid)

  defp do_verify(:hmac, base, sig, key) do
    expected = :crypto.mac(:hmac, :sha256, key, base)
    ok_if(constant_time_equal?(expected, sig), :signature_invalid)
  end

  defp do_verify(ecdsa, base, sig, key) when ecdsa in [:ecdsa_p256, :ecdsa_p384] do
    {curve, hash, size} = ecdsa_params(ecdsa)

    with {:ok, der} <- ecdsa_raw_to_der(sig, size) do
      point = ec_point(key)
      ok_if(:crypto.verify(:ecdsa, hash, base, der, [point, curve]), :signature_invalid)
    end
  end

  defp do_verify(rsa, base, sig, key) when rsa in [:rsa_pss, :rsa_v1_5] do
    ok_if(
      :crypto.verify(:rsa, rsa_hash(rsa), base, sig, rsa_key(key), rsa_opts(rsa)),
      :signature_invalid
    )
  end

  defp do_sign(:ed25519, base, key),
    do: {:ok, :crypto.sign(:eddsa, :none, base, [key, :ed25519])}

  defp do_sign(:hmac, base, key),
    do: {:ok, :crypto.mac(:hmac, :sha256, key, base)}

  defp do_sign(ecdsa, base, key) when ecdsa in [:ecdsa_p256, :ecdsa_p384] do
    {curve, hash, size} = ecdsa_params(ecdsa)
    der = :crypto.sign(:ecdsa, hash, base, [key, curve])
    ecdsa_der_to_raw(der, size)
  end

  defp do_sign(rsa, base, key) when rsa in [:rsa_pss, :rsa_v1_5] do
    {:ok, :crypto.sign(:rsa, rsa_hash(rsa), base, rsa_key(key), rsa_opts(rsa))}
  rescue
    e -> {:error, e}
  end

  defp ecdsa_params(:ecdsa_p256), do: {:secp256r1, :sha256, 32}
  defp ecdsa_params(:ecdsa_p384), do: {:secp384r1, :sha384, 48}

  defp rsa_hash(:rsa_pss), do: :sha512
  defp rsa_hash(:rsa_v1_5), do: :sha256

  defp rsa_opts(:rsa_v1_5), do: [{:rsa_padding, :rsa_pkcs1_padding}]

  defp rsa_opts(:rsa_pss),
    do: [
      {:rsa_padding, :rsa_pkcs1_pss_padding},
      {:rsa_pss_saltlen, 64},
      {:rsa_mgf1_md, :sha512}
    ]

  defp ok_if(true, _reason), do: :ok
  defp ok_if(false, reason), do: {:error, reason}

  # --- key normalization ----------------------------------------------------

  defp fetch_key(opts) do
    case Keyword.fetch(opts, :key) do
      {:ok, key} -> {:ok, key}
      :error -> {:error, :missing_key}
    end
  end

  defp ec_point({point, _curve}) when is_binary(point), do: point
  defp ec_point({{:ECPoint, point}, _params}), do: point
  defp ec_point(point) when is_binary(point), do: point

  defp rsa_key({:RSAPublicKey, n, e}), do: [e, n]
  defp rsa_key(key), do: key

  # --- ECDSA raw <-> DER (RFC 9421 uses fixed-width r||s, :crypto uses DER) --

  defp ecdsa_raw_to_der(raw, size) when byte_size(raw) == 2 * size do
    <<r::binary-size(^size), s::binary-size(^size)>> = raw
    body = der_integer(r) <> der_integer(s)
    {:ok, <<0x30>> <> der_length(byte_size(body)) <> body}
  end

  defp ecdsa_raw_to_der(_raw, _size), do: {:error, :malformed_signature}

  defp ecdsa_der_to_raw(der, size) do
    <<0x30, rest::binary>> = der
    {_len, body} = read_length(rest)
    <<0x02, r_rest::binary>> = body
    {rlen, after_rlen} = read_length(r_rest)
    <<r::binary-size(^rlen), s_part::binary>> = after_rlen
    <<0x02, s_rest::binary>> = s_part
    {slen, after_slen} = read_length(s_rest)
    <<s::binary-size(^slen), _::binary>> = after_slen
    {:ok, pad(r, size) <> pad(s, size)}
  rescue
    _ -> {:error, :malformed_signature}
  end

  defp der_integer(bytes) do
    trimmed = trim_leading_zeros(bytes)
    trimmed = if high_bit_set?(trimmed), do: <<0>> <> trimmed, else: trimmed
    <<0x02>> <> der_length(byte_size(trimmed)) <> trimmed
  end

  defp der_length(len) when len < 128, do: <<len>>

  defp der_length(len) do
    bytes = :binary.encode_unsigned(len)
    <<0x80 + byte_size(bytes)>> <> bytes
  end

  defp read_length(<<len, rest::binary>>) when len < 128, do: {len, rest}

  defp read_length(<<first, rest::binary>>) do
    n = first - 0x80
    <<len_bytes::binary-size(^n), body::binary>> = rest
    {:binary.decode_unsigned(len_bytes), body}
  end

  defp trim_leading_zeros(<<0, rest::binary>>) when byte_size(rest) > 0,
    do: trim_leading_zeros(rest)

  defp trim_leading_zeros(bytes), do: bytes

  defp high_bit_set?(<<b, _::binary>>) when b >= 0x80, do: true
  defp high_bit_set?(_), do: false

  defp pad(bytes, size) do
    stripped = trim_leading_zeros(bytes)
    padding = size - byte_size(stripped)
    :binary.copy(<<0>>, max(padding, 0)) <> stripped
  end

  # --- misc helpers ----------------------------------------------------------

  defp serialize_params(components, opts, alg) do
    inner = components |> Enum.map(&~s("#{&1}")) |> Enum.join(" ")

    params =
      [
        opts[:created] && ";created=#{opts[:created]}",
        opts[:keyid] && ~s(;keyid="#{opts[:keyid]}"),
        alg_name(alg) && ~s(;alg="#{alg_name(alg)}")
      ]
      |> Enum.reject(&(&1 in [nil, false]))
      |> Enum.join()

    "(#{inner})" <> params
  end

  defp alg_name(alg) do
    Enum.find_value(@alg_names, fn {name, a} -> a == alg && name end)
  end

  defp decode_signature(":" <> rest) do
    case String.split(rest, ":", parts: 2) do
      [b64, ""] -> Base.decode64(b64) |> wrap(:malformed_signature)
      _ -> {:error, :malformed_signature}
    end
  end

  defp decode_signature(_), do: {:error, :malformed_signature}

  defp wrap({:ok, _} = ok, _reason), do: ok
  defp wrap(:error, reason), do: {:error, reason}

  defp normalize_headers(headers) when is_map(headers),
    do: normalize_headers(Map.to_list(headers))

  defp normalize_headers(headers) when is_list(headers),
    do: Enum.map(headers, fn {n, v} -> {n |> to_string() |> String.downcase(), to_string(v)} end)

  defp header_value(headers, name) do
    case List.keyfind(headers, name, 0) do
      {_, value} -> value
      nil -> nil
    end
  end

  defp constant_time_equal?(a, b) when byte_size(a) == byte_size(b) do
    :crypto.exor(a, b) == :binary.copy(<<0>>, byte_size(a))
  end

  defp constant_time_equal?(_a, _b), do: false

  # --- error normalization: raw internal reasons -> %Vouch.Error{} ----------

  defp normalize(:ok), do: :ok
  defp normalize({:ok, _} = ok), do: ok
  defp normalize({:error, %Vouch.Error{} = error}), do: {:error, error}
  defp normalize({:error, reason}), do: {:error, map_error(reason)}

  defp map_error(:missing_key), do: error(:missing_key)
  defp map_error(:signature_invalid), do: error(:signature_invalid)
  defp map_error(:algorithm_unspecified), do: error(:algorithm_unspecified)
  defp map_error(:malformed_signature), do: error(:malformed_signature)
  defp map_error(:malformed_signature_input), do: error(:malformed_signature_input)

  defp map_error({:missing_component, name}),
    do: error(:missing_component, %{detail: name})

  defp map_error({:unsupported_algorithm, name}),
    do: error(:unsupported_algorithm, %{detail: name})

  defp map_error({:missing_header, which}), do: error(:missing_header, %{detail: which})

  defp map_error({:ambiguous_label, which, labels}),
    do: error(:ambiguous_label, %{detail: which, labels: labels})

  defp map_error({:label_not_found, which, wanted}),
    do: error(:label_not_found, %{detail: which, label: wanted})

  defp map_error({:unsupported_transform, name, unsupported}),
    do: error(:unsupported_transform, %{detail: name, transforms: unsupported})

  defp map_error({:unsupported_component, name}),
    do: error(:unsupported_component, %{detail: name})

  defp map_error({:missing_query_param, name}),
    do: error(:missing_query_param, %{detail: name})

  defp map_error({:malformed_component, member}),
    do: error(:malformed_component, %{detail: member})

  defp map_error(%{__exception__: true} = exception),
    do: error(:signature_invalid, %{exception: exception})

  defp map_error(other), do: error(:signature_invalid, %{detail: other})

  defp error(reason, meta \\ %{}), do: Vouch.Error.new(reason, check: :signature, meta: meta)
end
