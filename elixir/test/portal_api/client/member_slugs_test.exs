defmodule PortalAPI.Client.MemberSlugsTest do
  use Portal.DataCase, async: true

  import Portal.AccountFixtures
  import Portal.ActorFixtures
  import Portal.DeviceFixtures
  import Portal.GroupFixtures
  import Portal.MembershipFixtures
  import Portal.RepoQueryHelpers
  import Portal.SubjectFixtures

  alias Portal.Resource.DeviceMembershipCriteria, as: Criteria
  alias PortalAPI.Client.Protocol.Database

  setup do
    account = account_fixture()
    actor = actor_fixture(account: account, type: :account_user)
    subject = subject_fixture(account: account, actor: actor, type: :client)
    %{account: account, actor: actor, subject: subject}
  end

  test "Everyone returns the newest names and exact total in one read", %{
    account: account,
    actor: actor,
    subject: subject
  } do
    everyone = managed_group_fixture(account: account, name: "Everyone")
    criteria = [Criteria.actor_group(everyone.id)]
    now = DateTime.utc_now()
    admin = admin_actor_fixture(account: account)
    shared = client_fixture(account: account, actor: actor, slug: "alpha")
    record_last_seen(shared, now)

    Repo.insert!(%Portal.DeviceActor{
      account_id: account.id,
      device_id: shared.id,
      actor_id: admin.id,
      first_seen_at: now,
      last_seen_at: now
    })

    client_fixture(account: account, actor: admin, slug: "beta") |> record_last_seen(now)

    client_fixture(account: account, actor: actor, slug: "older")
    |> record_last_seen(DateTime.add(now, -1, :minute))

    client_fixture(account: account, actor: service_account_fixture(account: account))
    client_fixture()

    queries =
      capture_queries(fn ->
        assert Database.member_slugs(criteria, 2, subject) == {["alpha", "beta"], 3}
      end)

    assert [_] = queries
    assert Database.member_slugs(criteria, 0, subject) == {[], 3}

    # Combining overlapping pools keeps one row per device, even across the cap.
    mixed = [Criteria.own_devices() | criteria]
    assert Database.member_slugs(mixed, 1, subject) == {["alpha"], 3}
  end

  test "ordinary groups keep explicit memberships and an empty result has a zero total", %{
    account: account,
    actor: actor,
    subject: subject
  } do
    group = group_fixture(account: account)
    criteria = [Criteria.actor_group(group.id)]
    client = client_fixture(account: account, actor: actor)
    client_fixture(account: account)

    assert Database.member_slugs(criteria, 2, subject) == {[], 0}
    membership_fixture(account: account, group: group, actor: actor)
    assert Database.member_slugs(criteria, 2, subject) == {[client.slug], 1}

    assert Database.member_slugs([Criteria.actor_group(group_fixture().id)], 2, subject) ==
             {[], 0}
  end
end
