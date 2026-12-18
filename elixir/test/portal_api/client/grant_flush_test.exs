defmodule PortalAPI.Client.GrantFlushTest do
  use Portal.DataCase, async: true

  import Portal.AccountFixtures
  import Portal.ActorFixtures
  import Portal.DeviceFixtures
  import Portal.GroupFixtures
  import Portal.MembershipFixtures
  import Portal.PolicyFixtures
  import Portal.ResourceFixtures
  alias PortalAPI.Client.Protocol

  test "a mixed flush confirms only current receiver memberships in one read" do
    account = account_fixture()
    actor = actor_fixture(account: account)
    client = client_fixture(account: account, actor: actor)
    token = Portal.TokenFixtures.client_token_fixture(account: account, actor: actor)
    group = group_fixture(account: account)
    membership = membership_fixture(account: account, actor: actor, group: group)
    user = actor_fixture(account: account, type: :account_user)
    receiver = client_fixture(account: account, actor: user)
    service = client_fixture(account: account, actor: service_account_fixture(account: account))
    everyone = managed_group_fixture(account: account, name: "Everyone")
    allowed = group_fixture(account: account)
    departed = group_fixture(account: account)
    membership_fixture(account: account, actor: user, group: allowed)
    membership_fixture(account: account, actor: user, group: departed) |> Portal.Repo.delete!()

    grant = fn pool, device ->
      policy = policy_fixture(account: account, group: group, resource: pool)

      attrs =
        Portal.PolicyAuthorizationFixtures.valid_policy_authorization_attrs(%{
          id: Ecto.UUID.generate(),
          account_id: account.id,
          policy_id: policy.id,
          initiating_device_id: client.id,
          receiving_device_id: device.id,
          resource_id: pool.id,
          token_id: token.id,
          membership_id: membership.id,
          inserted_at: DateTime.utc_now()
        })

      {attrs,
       %{
         policy_updated_at: policy.updated_at,
         resource_updated_at: pool.updated_at,
         device_verified?: false
       }}
    end

    pool = fn g -> actor_group_pool_resource_fixture(account: account, group: g) end

    good = [
      grant.(pool.(allowed), receiver),
      grant.(pool.(everyone), receiver),
      grant.(device_pool_resource_fixture(account: account, devices: [receiver]), receiver),
      grant.(all_devices_pool_resource_fixture(account: account), receiver)
    ]

    bad = [
      grant.(pool.(departed), receiver),
      grant.(pool.(everyone), service),
      grant.(device_pool_resource_fixture(account: account, devices: [client]), receiver)
    ]

    flush = Keyword.fetch!(Protocol.policy_authorization_queue_opts(), :on_flush)

    queries =
      Portal.RepoQueryHelpers.capture_queries(fn ->
        assert flush.(good ++ bad) == length(good)
      end)

    assert Enum.count(queries, &String.contains?(&1, ~s(FROM "device_actors"))) == 1

    for {attrs, _} <- good,
        do:
          assert(
            Portal.Repo.get_by(Portal.PolicyAuthorization, account_id: account.id, id: attrs.id)
          )

    for {attrs, _} <- bad,
        do:
          refute(
            Portal.Repo.get_by(Portal.PolicyAuthorization, account_id: account.id, id: attrs.id)
          )
  end
end
