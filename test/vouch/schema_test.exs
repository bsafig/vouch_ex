defmodule Vouch.SchemaTest do
  use ExUnit.Case, async: true

  alias Vouch.Schema

  test "accepts a matching object, ignoring extra keys" do
    schema = %{"id" => :integer, "name" => :string}
    assert :ok == Schema.validate(%{"id" => 1, "name" => "a", "extra" => true}, schema)
  end

  test "reports missing required keys with a path" do
    assert {:error, %Vouch.Error{reason: :schema_mismatch, meta: %{errors: errors}}} =
             Schema.validate(%{"id" => 1}, %{"id" => :integer, "name" => :string})

    assert errors == [{"$.name", "missing required key"}]
  end

  test "optional keys may be absent but are checked when present" do
    schema = %{"id" => :integer, "email" => {:optional, :string}}
    assert :ok == Schema.validate(%{"id" => 1}, schema)

    assert {:error, %Vouch.Error{meta: %{errors: [{"$.email", _}]}}} =
             Schema.validate(%{"id" => 1, "email" => 5}, schema)
  end

  test "validates lists element-wise with indexed paths" do
    assert :ok == Schema.validate([1, 2, 3], {:list, :integer})

    assert {:error, %Vouch.Error{meta: %{errors: [{"$[1]", _}]}}} =
             Schema.validate([1, "x", 3], {:list, :integer})
  end

  test "nested maps and lists" do
    schema = %{"items" => {:list, %{"sku" => :string, "qty" => :integer}}}
    assert :ok == Schema.validate(%{"items" => [%{"sku" => "a", "qty" => 2}]}, schema)

    assert {:error, %Vouch.Error{meta: %{errors: [{"$.items[0].qty", _}]}}} =
             Schema.validate(%{"items" => [%{"sku" => "a", "qty" => "two"}]}, schema)
  end

  test "enum and one_of" do
    assert :ok == Schema.validate("green", {:enum, ["red", "green"]})
    assert {:error, _} = Schema.validate("blue", {:enum, ["red", "green"]})
    assert :ok == Schema.validate(5, {:one_of, [:string, :integer]})
    assert {:error, _} = Schema.validate(%{}, {:one_of, [:string, :integer]})
  end

  test "distinguishes integer from float and number" do
    assert {:error, _} = Schema.validate(1.5, :integer)
    assert :ok == Schema.validate(1.5, :number)
    assert :ok == Schema.validate(1, :number)
  end

  test "valid?/2 boolean form" do
    assert Schema.valid?(%{"a" => 1}, %{"a" => :integer})
    refute Schema.valid?(%{"a" => "x"}, %{"a" => :integer})
  end
end
