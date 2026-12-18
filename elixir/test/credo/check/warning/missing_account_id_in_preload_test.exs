defmodule Credo.Check.Warning.MissingAccountIdInPreloadTest do
  use ExUnit.Case, async: true

  alias Credo.Check.Warning.MissingAccountIdInPreload

  setup_all do
    Application.ensure_all_started(:credo)
    :ok
  end

  test "reports a piped association preload" do
    issues =
      """
      query
      |> preload(:site)
      """
      |> issues()

    assert [%{trigger: "site", line_no: 2}] = issues
  end

  test "reports each nested association of an unscoped preload" do
    issues =
      """
      query
      |> preload(group: [:directory], resource: [])
      """
      |> issues()

    assert Enum.map(issues, & &1.trigger) |> Enum.sort() == ["directory", "group", "resource"]
  end

  test "reports a preload option in from" do
    issues =
      """
      from(d in Device,
        where: d.key_hash == ^key_hash,
        preload: :site_device
      )
      """
      |> issues()

    assert [%{trigger: "site_device", line_no: 1}] = issues
  end

  test "reports a preload option passed to a list function" do
    issues =
      """
      Database.list_resources(subject, preload: [:site], limit: 25)
      """
      |> issues()

    assert [%{trigger: "site", line_no: 1}] = issues
  end

  test "reports Repo and Safe preloads, piped or not" do
    issues =
      """
      Safe.preload(identity, [:actor, :account])
      passcode |> Safe.preload(:actor)
      Repo.preload(tokens, :actor, force: true)
      """
      |> issues()

    assert [%{line_no: 1}, %{line_no: 2}, %{line_no: 3}] = issues
    assert Enum.all?(issues, &(&1.trigger == "actor"))
  end

  test "reports a preload option set with Keyword.put" do
    issues =
      """
      Safe.list(query, __MODULE__, Keyword.put(opts, :preload, :site))
      opts |> Keyword.put_new(:preload, [:actor])
      """
      |> issues()

    assert [%{trigger: "site", line_no: 1}, %{trigger: "actor", line_no: 2}] = issues
  end

  test "honors allowed_associations" do
    issues =
      """
      query |> preload([:posture_provider, :site])
      """
      |> Credo.SourceFile.parse("lib/portal/example.ex")
      |> MissingAccountIdInPreload.run(allowed_associations: [:account, :posture_provider])

    assert [%{trigger: "site"}] = issues
  end

  test "allows join-preloads" do
    issues =
      """
      from(r in Resource,
        left_join: s in assoc(r, :site),
        on: s.account_id == r.account_id,
        preload: [site: s]
      )
      |> preload([group: g, directory: d], group: {g, directory: d})
      """
      |> issues()

    assert issues == []
  end

  test "allows preloads through queries" do
    issues =
      """
      query
      |> preload(site: ^site_query)

      Safe.preload(identity, [
        :account,
        actor: from(a in Portal.Actor, where: a.account_id == ^account_id)
      ])

      Database.list_resources(subject, preload: [site: Database.account_sites(subject)])
      """
      |> issues()

    assert issues == []
  end

  test "allows the account association" do
    issues =
      """
      query |> preload(:account)
      from(t in Token, preload: [account: :features])
      """
      |> issues()

    assert issues == []
  end

  test "ignores preloads held in variables" do
    issues =
      """
      Repo.preload(results, ecto_preloads)
      %{preload: preload, opts: opts} = params
      Keyword.pop(opts, :preload, [])
      """
      |> issues()

    assert issues == []
  end

  defp issues(source) do
    source
    |> Credo.SourceFile.parse("lib/portal/example.ex")
    |> MissingAccountIdInPreload.run()
  end
end
