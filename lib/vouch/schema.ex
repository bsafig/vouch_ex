defmodule Vouch.Schema do
  @moduledoc """
  Standalone structural validation of a decoded payload (Layer 3).

  A payload that arrived over a trusted transport can still be the wrong
  *shape*. This is a small, dependency-free validator for the common case:
  confirming a decoded JSON value matches a declared structure.

  ## Schema language

    * scalar types — `:string`, `:integer`, `:number`, `:boolean`, `:null`, `:any`
    * `{:list, elem_schema}` — a list whose every element matches `elem_schema`
    * `{:enum, [value, ...]}` — the value is one of the literals
    * `{:one_of, [schema, ...]}` — the value matches at least one schema
    * a map `%{"key" => schema}` — each listed key is required and must match;
      wrap a value in `{:optional, schema}` to allow the key to be absent

  Unlisted map keys are ignored, so schemas describe the shape you depend on
  without rejecting forward-compatible additions.

      Vouch.Schema.validate(%{"id" => 1, "name" => "a"},
        %{"id" => :integer, "name" => :string, "email" => {:optional, :string}})
      #=> :ok
  """

  @type schema :: term()
  @type error :: {path :: String.t(), reason :: String.t()}

  @doc """
  Validate `data` against `schema`.

  Returns `:ok`, or `{:error, %Vouch.Error{reason: :schema_mismatch}}` whose
  `meta.errors` is a list of `{path, reason}` tuples pinpointing every mismatch.
  """
  @spec validate(term(), schema()) :: :ok | {:error, Vouch.Error.t()}
  def validate(data, schema) do
    case check(data, schema, "$") do
      [] ->
        :ok

      errors ->
        {:error, Vouch.Error.new(:schema_mismatch, check: :schema, meta: %{errors: errors})}
    end
  end

  @doc "Convenience boolean form of `validate/2`."
  @spec valid?(term(), schema()) :: boolean()
  def valid?(data, schema), do: validate(data, schema) == :ok

  defp check(_data, :any, _path), do: []

  defp check(data, :string, path), do: expect(is_binary(data), path, "string", data)
  defp check(data, :boolean, path), do: expect(is_boolean(data), path, "boolean", data)
  defp check(data, :null, path), do: expect(is_nil(data), path, "null", data)
  defp check(data, :number, path), do: expect(is_number(data), path, "number", data)

  defp check(data, :integer, path),
    do: expect(is_integer(data), path, "integer", data)

  defp check(data, {:enum, values}, path) do
    expect(data in values, path, "one of #{inspect(values)}", data)
  end

  defp check(data, {:list, elem_schema}, path) when is_list(data) do
    data
    |> Enum.with_index()
    |> Enum.flat_map(fn {elem, i} -> check(elem, elem_schema, "#{path}[#{i}]") end)
  end

  defp check(data, {:list, _}, path), do: type_error(path, "list", data)

  defp check(data, {:one_of, schemas}, path) do
    if Enum.any?(schemas, &(check(data, &1, path) == [])) do
      []
    else
      [{path, "matched none of #{length(schemas)} alternatives"}]
    end
  end

  defp check(data, schema, path) when is_map(schema) and is_map(data) do
    Enum.flat_map(schema, fn {key, key_schema} -> check_key(data, key, key_schema, path) end)
  end

  defp check(data, schema, path) when is_map(schema), do: type_error(path, "object", data)

  defp check_key(data, key, {:optional, key_schema}, path) do
    case Map.fetch(data, key) do
      {:ok, value} -> check(value, key_schema, "#{path}.#{key}")
      :error -> []
    end
  end

  defp check_key(data, key, key_schema, path) do
    case Map.fetch(data, key) do
      {:ok, value} -> check(value, key_schema, "#{path}.#{key}")
      :error -> [{"#{path}.#{key}", "missing required key"}]
    end
  end

  defp expect(true, _path, _type, _data), do: []
  defp expect(false, path, type, data), do: type_error(path, type, data)

  defp type_error(path, type, data),
    do: [{path, "expected #{type}, got #{describe(data)}"}]

  defp describe(nil), do: "null"
  defp describe(data) when is_binary(data), do: "string"
  defp describe(data) when is_boolean(data), do: "boolean"
  defp describe(data) when is_integer(data), do: "integer"
  defp describe(data) when is_float(data), do: "float"
  defp describe(data) when is_list(data), do: "list"
  defp describe(data) when is_map(data), do: "object"
  defp describe(_), do: "value"
end
