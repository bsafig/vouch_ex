defmodule Vouch.ChainValidation do
  @moduledoc """
  Standalone X.509 certificate chain validation (Layer 2). Validates a peer
  certificate chain up to a trusted anchor using `:public_key.pkix_path_validation/3`
  — verifying signatures, validity periods, and basic constraints along the path.

  Trust anchors default to the CAStore bundle; pass `:trust_anchors` (a list of
  DER-encoded CA certificates) to validate against a custom root, e.g. a private
  CA or a test fixture.

  The peer chain is ordered by following issuer→subject links before validation,
  rather than assuming the server sent it leaf-first. Real servers (including
  github.com and hex.pm) routinely send certificates out of order — TLS 1.3
  dropped the ordering requirement — so a naive reverse would fail to find the
  anchor. A self-signed root included in the chain is only trusted if it is also
  present among the anchors.

  Usable on its own, no pipeline required.
  """

  @doc """
  Validate `chain` (DER-encoded certificates, leaf first) up to a trust anchor.

  Options:

    * `:trust_anchors` — list of DER-encoded CA certs (default: CAStore bundle)

      Vouch.ChainValidation.validate([leaf_der, intermediate_der], trust_anchors: [ca_der])
      #=> :ok | {:error, %Vouch.Error{}}
  """
  @spec validate([binary()], keyword()) :: :ok | {:error, Vouch.Error.t()}
  def validate(chain, opts \\ [])
  def validate([], _opts), do: {:error, error(:empty_chain)}

  def validate(chain, opts) when is_list(chain) do
    anchors = trust_anchors(opts)
    # Order the chain leaf -> up by issuer links; the server may send it unsorted.
    ordered = order_chain(chain)
    top = List.last(ordered)

    # pkix_path_validation wants the path ordered anchor-issued -> leaf, and the
    # anchor supplied separately. If the chain bundled a self-signed root, only
    # trust it when it is also an anchor, and validate the path below it.
    {anchor, path} =
      if self_signed?(top) do
        {find_by_subject(anchors, subject_key(top)), ordered |> Enum.reverse() |> tl()}
      else
        {find_by_subject(anchors, issuer_key(top)), Enum.reverse(ordered)}
      end

    cond do
      is_nil(anchor) ->
        {:error, error(:no_trust_anchor)}

      path == [] ->
        {:error, error(:empty_chain)}

      true ->
        case :public_key.pkix_path_validation(anchor, path, []) do
          {:ok, _info} -> :ok
          {:error, {:bad_cert, reason}} -> {:error, error(:chain_invalid, %{detail: reason})}
          {:error, reason} -> {:error, error(:chain_invalid, %{detail: reason})}
        end
    end
  end

  defp error(reason, meta \\ %{}),
    do: Vouch.Error.new(reason, check: :chain_validation, meta: meta)

  # Walk from the leaf (first cert) following each cert's issuer to the next
  # cert's subject, producing a leaf-first path and stopping at a self-signed
  # root or the topmost cert whose issuer isn't present in the bundle.
  defp order_chain([leaf | _] = chain) do
    by_subject = Map.new(chain, fn der -> {subject_key(der), der} end)
    walk(leaf, by_subject, MapSet.new(), [])
  end

  defp walk(der, by_subject, seen, acc) do
    key = subject_key(der)
    issuer = issuer_key(der)

    cond do
      MapSet.member?(seen, key) ->
        Enum.reverse([der | acc])

      issuer == key ->
        Enum.reverse([der | acc])

      true ->
        case Map.get(by_subject, issuer) do
          nil -> Enum.reverse([der | acc])
          next -> walk(next, by_subject, MapSet.put(seen, key), [der | acc])
        end
    end
  end

  defp trust_anchors(opts) do
    case Keyword.get(opts, :trust_anchors) do
      nil -> castore_anchors()
      ders when is_list(ders) -> ders
    end
  end

  defp find_by_subject(anchors, key) do
    Enum.find(anchors, fn anchor -> subject_key(anchor) == key end)
  end

  defp self_signed?(der), do: subject_key(der) == issuer_key(der)

  defp subject_key(der),
    do: der |> X509.Certificate.from_der!() |> X509.Certificate.subject() |> normalize()

  defp issuer_key(der),
    do: der |> X509.Certificate.from_der!() |> X509.Certificate.issuer() |> normalize()

  defp normalize(rdn), do: :public_key.pkix_normalize_name(rdn)

  defp castore_anchors do
    if Code.ensure_loaded?(CAStore) do
      CAStore.file_path()
      |> File.read!()
      |> :public_key.pem_decode()
      |> Enum.map(fn {_type, der, _cipher} -> der end)
    else
      Enum.map(:public_key.cacerts_get(), &der_of/1)
    end
  end

  # OTP's cacerts_get/0 returns combined entries; extract the DER.
  defp der_of({:cert, der}), do: der
  defp der_of(der) when is_binary(der), do: der
end
