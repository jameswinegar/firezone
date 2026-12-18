defmodule PortalWeb.BulkAccess do
  @moduledoc """
  Shared grant and membership edits for the admin panels. Load related rows
  once, keeping the existing scoped writes and their individual audit events.
  """
  alias __MODULE__.Database

  def grant_groups(group_ids, resource, attrs, subject) do
    attrs = Map.put_new(attrs, "flow_log_uploads_enabled", resource.type != :internet)

    for id <- group_ids do
      Map.merge(attrs, %{"resource_id" => resource.id, "group_id" => id})
    end
    |> grant(subject)
  end

  def grant_resources(resource_ids, attrs, subject) do
    attrs = Map.delete(attrs, "description")

    internet_ids =
      if Map.has_key?(attrs, "flow_log_uploads_enabled") or Enum.empty?(resource_ids),
        do: [],
        else: Database.internet_ids(resource_ids, subject)

    with ids when is_list(ids) <- internet_ids do
      for id <- resource_ids do
        attrs
        |> Map.put("resource_id", id)
        |> Map.put_new("flow_log_uploads_enabled", id not in ids)
      end
      |> grant(subject)
    end
  end

  defp grant([], _subject), do: :ok

  defp grant(policies, subject) do
    group_ids = policies |> Enum.map(&Map.fetch!(&1, "group_id")) |> Enum.uniq()

    with rows when is_list(rows) <- Database.group_idp_ids(group_ids, subject) do
      insert_policies(policies, Map.new(rows), subject)
    end
  end

  defp insert_policies(policies, idp_ids, subject) do
    Enum.reduce_while(policies, :ok, fn attrs, :ok ->
      case Database.insert_policy(attrs, Map.get(idp_ids, attrs["group_id"]), subject) do
        {:ok, _policy} -> {:cont, :ok}
        {:error, _reason} = error -> {:halt, error}
      end
    end)
  end

  def remove_memberships([], _actor, _subject), do: []

  def remove_memberships(group_ids, actor, subject) do
    ids = Enum.uniq(group_ids)

    case Database.memberships(ids, actor, subject) do
      {:error, _reason} = error ->
        [error]

      memberships ->
        by_group = Map.new(memberships, &{&1.group_id, &1})

        for id <- ids,
            membership = by_group[id],
            do: Database.delete_membership(membership, subject)
    end
  end

  defmodule Database do
    import Ecto.Query
    import Ecto.Changeset
    alias Portal.Safe

    def group_idp_ids(ids, subject) do
      from(g in Portal.Group, where: g.id in ^ids, select: {g.id, g.idp_id})
      |> Safe.scoped(subject)
      |> Safe.all()
    end

    def internet_ids(ids, subject) do
      from(r in Portal.Resource, where: r.id in ^ids and r.type == :internet, select: r.id)
      |> Safe.scoped(subject)
      |> Safe.all()
    end

    def insert_policy(attrs, idp_id, subject) do
      %Portal.Policy{}
      |> cast(
        attrs,
        ~w[description group_id resource_id flow_log_uploads_enabled device_trust trust_anchor_ids postures]a
      )
      |> validate_required(~w[group_id resource_id]a)
      |> cast_embed(:conditions, with: &Portal.Policies.Condition.changeset/3)
      |> Portal.Policy.changeset()
      |> put_change(:account_id, subject.account.id)
      |> put_change(:group_idp_id, idp_id)
      |> Safe.scoped(subject)
      |> Safe.insert()
    end

    def memberships(ids, actor, subject) do
      from(m in Portal.Membership, where: m.group_id in ^ids and m.actor_id == ^actor.id)
      |> Safe.scoped(subject)
      |> Safe.all()
    end

    def delete_membership(membership, subject) do
      Safe.scoped(membership, subject) |> Safe.delete()
    end
  end
end
