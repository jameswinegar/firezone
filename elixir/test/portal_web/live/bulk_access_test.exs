defmodule PortalWeb.BulkAccessTest do
  use Portal.DataCase, async: true
  import Portal.AccountFixtures
  import Portal.ActorFixtures
  import Portal.GroupFixtures
  import Portal.ResourceFixtures
  import Portal.SubjectFixtures
  import Portal.MembershipFixtures
  alias __MODULE__.Database
  alias PortalWeb.BulkAccess
  alias Portal.RepoQueryHelpers

  setup do
    account = account_fixture()
    subject = subject_fixture(account: account, actor: admin_actor_fixture(account: account))
    %{account: account, subject: subject}
  end

  test "granting several resources reads the group once and respects Internet defaults", %{
    account: a,
    subject: s
  } do
    group = group_fixture(account: a)
    dns = dns_resource_fixture(account: a)
    internet = internet_resource_fixture(account: a)

    queries =
      RepoQueryHelpers.capture_queries(fn ->
        assert :ok =
                 BulkAccess.grant_resources([dns.id, internet.id], %{"group_id" => group.id}, s)
      end)

    assert Enum.count(queries, &(&1 =~ ~s(FROM "groups"))) == 1
    policies = Map.new(Database.rows(Portal.Policy, s), &{&1.resource_id, &1})
    assert policies[dns.id].flow_log_uploads_enabled
    refute policies[internet.id].flow_log_uploads_enabled
  end

  test "one group read preserves each identity provider ID", %{account: a, subject: s} do
    groups = for i <- 1..3, do: group_fixture(account: a, idp_id: "group-#{i}")
    resource = dns_resource_fixture(account: a)

    queries =
      RepoQueryHelpers.capture_queries(fn ->
        assert :ok =
                 BulkAccess.grant_groups(
                   Enum.map(groups, & &1.id),
                   resource,
                   %{"flow_log_uploads_enabled" => "false"},
                   s
                 )
      end)

    assert Enum.count(queries, &(&1 =~ ~s(FROM "groups"))) == 1

    policies = Map.new(Database.rows(Portal.Policy, s), &{&1.group_id, &1})

    for g <- groups do
      policy = policies[g.id]
      assert policy.group_idp_id == g.idp_id
      refute policy.flow_log_uploads_enabled
    end
  end

  test "removals load only the chosen actor's memberships once", %{account: a, subject: s} do
    actor = actor_fixture(account: a)
    other = actor_fixture(account: a)

    ids =
      for _ <- 1..3 do
        g = group_fixture(account: a)
        for member <- [actor, other], do: membership_fixture(account: a, group: g, actor: member)
        g.id
      end

    queries =
      RepoQueryHelpers.capture_queries(fn ->
        results = BulkAccess.remove_memberships(ids ++ [hd(ids), Ecto.UUID.generate()], actor, s)
        assert [{:ok, _}, {:ok, _}, {:ok, _}] = results
      end)

    assert Enum.count(
             queries,
             &(String.starts_with?(&1, "SELECT") and &1 =~ ~s(FROM "memberships"))
           ) == 1

    remaining = Database.rows(Portal.Membership, s)
    assert length(remaining) == 3
    assert Enum.all?(remaining, &(&1.actor_id == other.id))
  end

  defmodule Database do
    def rows(schema, subject) do
      schema |> Portal.Safe.scoped(subject) |> Portal.Safe.all()
    end
  end
end
