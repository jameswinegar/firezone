defmodule Portal.Changes.Hooks.Memberships do
  @behaviour Portal.Changes.Hooks
  alias Portal.{Changes.Change, PubSub}
  alias __MODULE__.Database
  import Portal.SchemaHelpers

  @impl true
  def on_insert(lsn, data) do
    membership = struct_from_params(Portal.Membership, data)
    change = %Change{lsn: lsn, op: :insert, struct: membership}

    PubSub.Changes.broadcast(membership.account_id, :memberships, change)
  end

  @impl true
  def on_update(_lsn, _old_data, _data), do: :ok

  @impl true
  def on_delete(lsn, old_data) do
    membership = struct_from_params(Portal.Membership, old_data)
    change = %Change{lsn: lsn, op: :delete, old_struct: membership}

    Database.delete_policy_authorizations_through_group_pools(membership)

    PubSub.Changes.broadcast(membership.account_id, :memberships, change)
  end

  defmodule Database do
    import Ecto.Query
    alias Portal.Resource.DeviceMembershipCriteria
    alias Portal.Safe

    # Devices left with no user in the group leave its pools. When the actor
    # itself was deleted, its device_actors rows are already gone, so the
    # check is on what remains rather than on who left.
    def delete_policy_authorizations_through_group_pools(%Portal.Membership{} = membership) do
      %{group_id: group_id, account_id: account_id} = membership
      criteria = DeviceMembershipCriteria.actor_group(group_id)
      explicit = DeviceMembershipCriteria.group_device_ids(account_id, group_id)
      everyone = DeviceMembershipCriteria.everyone_group(account_id, group_id)
      implicit = DeviceMembershipCriteria.everyone_device_ids(account_id)

      from(f in Portal.PolicyAuthorization, as: :policy_authorizations)
      |> where([policy_authorizations: f], f.account_id == ^membership.account_id)
      |> join(:inner, [policy_authorizations: f], r in Portal.Resource,
        on: r.account_id == f.account_id and r.id == f.resource_id,
        as: :resource
      )
      |> where(
        [resource: r],
        r.type == :device_pool and r.device_membership_criteria == ^criteria
      )
      # The composite FK already identifies the device. Check the grant
      # directly and gate the broad implicit membership set once per group.
      |> where([policy_authorizations: f], not is_nil(f.receiving_device_id))
      |> where([policy_authorizations: f], f.receiving_device_id not in subquery(explicit))
      |> where(
        [policy_authorizations: f],
        not (exists(everyone) and f.receiving_device_id in subquery(implicit))
      )
      |> Safe.unscoped()
      |> Safe.delete_all()
    end
  end
end
