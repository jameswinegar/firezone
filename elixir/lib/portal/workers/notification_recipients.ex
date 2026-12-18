defmodule Portal.Workers.NotificationRecipients do
  @moduledoc """
  Looks up notification eligibility for a batch. Results live only for
  that batch and are keyed by account even when several records share it.
  """
  alias __MODULE__.Database

  def active_ids(accounts) do
    {paid, others} = Enum.split_with(accounts, &Portal.Billing.paid_plan?/1)
    active = Database.with_sessions(Enum.map(others, & &1.id))
    MapSet.new(Enum.map(paid, & &1.id) ++ active)
  end

  def for_errors(records) do
    accounts = records |> Enum.map(& &1.account) |> Enum.uniq_by(& &1.id)
    active = active_ids(accounts)
    admins = active |> MapSet.to_list() |> Database.admins() |> Enum.group_by(& &1.account_id)

    Map.new(accounts, fn account ->
      recipients =
        if MapSet.member?(active, account.id), do: Map.get(admins, account.id, []), else: :dormant

      {account.id, recipients}
    end)
  end

  defmodule Database do
    import Ecto.Query
    alias Portal.Safe

    def admins([]), do: []

    def admins(ids) do
      from(a in Portal.Actor,
        where: a.account_id in ^ids,
        where: a.type == :account_admin_user and not a.is_disabled
      )
      |> Safe.unscoped()
      |> Safe.all()
    end

    def with_sessions([]), do: []

    def with_sessions(ids) do
      from(a in Portal.Account,
        as: :accounts,
        where: a.id in ^ids,
        where:
          exists(from(sl in Portal.SessionLog, where: sl.account_id == parent_as(:accounts).id)),
        select: a.id
      )
      |> Safe.unscoped()
      |> Safe.all()
    end
  end
end
