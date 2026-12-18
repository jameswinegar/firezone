defmodule Portal.Workers.OutdatedGateways do
  @moduledoc """
  Oban worker that checks for outdated gateways and sends notifications.
  Scheduled via cron: every minute in dev, Sundays at 9am in prod.
  """

  use Oban.Worker,
    queue: :default,
    max_attempts: 3,
    unique: [period: :infinity, states: :incomplete]

  require Logger

  alias __MODULE__.Database
  alias Portal.{Device, Mailer}
  alias Portal.Workers.NotificationRecipients

  @impl Oban.Worker
  def perform(_job) do
    run_check()
    :ok
  end

  defp run_check do
    latest_version = Portal.ComponentReleases.gateway_version()

    Database.all_accounts_pending_notification!()
    |> Enum.chunk_every(250)
    |> Enum.each(&check_batch(&1, latest_version))
  end

  defp check_batch(accounts, latest_version) do
    online =
      for account <- accounts,
          ids = Portal.Presence.Devices.online_ids(account.id, :gateway),
          ids != [],
          into: %{},
          do: {account.id, MapSet.new(ids)}

    active =
      accounts |> Enum.filter(&Map.has_key?(online, &1.id)) |> NotificationRecipients.active_ids()

    gateway_ids = Enum.flat_map(active, fn id -> MapSet.to_list(Map.fetch!(online, id)) end)

    gateways =
      Database.gateways(MapSet.to_list(active), gateway_ids)
      |> Enum.filter(fn g ->
        MapSet.member?(Map.fetch!(online, g.account_id), g.id) and
          Device.gateway_outdated?(g, latest_version)
      end)
      |> Enum.group_by(& &1.account_id)

    ids = Map.keys(gateways)
    counts = Database.incompatible_counts(ids, latest_version)
    admins = Database.admins(ids) |> Enum.group_by(& &1.account_id)

    for account <- accounts, outdated = Map.get(gateways, account.id) do
      send_notifications(
        outdated,
        account,
        Map.get(counts, account.id, 0),
        Map.get(admins, account.id, [])
      )
    end
  end

  defp send_notifications(gateways, account, incompatible_client_count, admins) do
    Enum.each(admins, &send_email(account, gateways, incompatible_client_count, &1))

    account
    |> Ecto.Changeset.change(outdated_gateway_last_sent_at: DateTime.utc_now())
    |> Database.update_account()
  end

  defp send_email(account, gateways, incompatible_client_count, admin) do
    Mailer.Notifications.outdated_gateway_email(
      account,
      gateways,
      incompatible_client_count,
      admin
    )
    |> Mailer.enqueue()
    |> case do
      {:ok, _result} ->
        :ok

      {:error, reason} ->
        Logger.error("Failed to enqueue outdated gateway email",
          account_id: account.id,
          actor_id: admin.id,
          reason: inspect(reason)
        )
    end
  end

  defmodule Database do
    import Ecto.Query
    alias Portal.Safe
    alias Portal.Device

    def all_accounts_pending_notification! do
      from(a in Portal.Account,
        where:
          is_nil(a.outdated_gateway_last_sent_at) or
            a.outdated_gateway_last_sent_at < ago(24, "hour")
      )
      |> Safe.unscoped()
      |> Safe.all()
    end

    def admins([]), do: []

    def admins(ids) do
      from(a in Portal.Actor, as: :actors)
      |> where([actors: a], a.is_disabled == false)
      |> where([actors: a], a.account_id in ^ids)
      |> where([actors: a], a.type == :account_admin_user)
      |> where(
        [actors: a],
        fragment(
          "COALESCE(NULLIF(?->'notifications'->'outdated_gateways', 'null') @> '[\"email\"]', true)",
          a.preferences
        )
      )
      |> Safe.unscoped()
      |> Safe.all()
    end

    def update_account(changeset) do
      changeset
      |> Safe.unscoped()
      |> Safe.update()
    end

    def incompatible_counts([], _version), do: %{}

    def incompatible_counts(ids, gateway_version) do
      %{major: g_major, minor: g_minor} = Version.parse!(gateway_version)

      from(d in Device, as: :devices)
      |> where([devices: d], d.type == :client)
      |> where([devices: d], d.account_id in ^ids)
      |> where([devices: d], d.last_seen_at > ago(1, "week"))
      |> where(
        [devices: d],
        fragment("split_part(?, '.', 1)::int", d.last_seen_version) < ^g_major or
          (fragment("split_part(?, '.', 1)::int", d.last_seen_version) == ^g_major and
             fragment("split_part(?, '.', 2)::int", d.last_seen_version) <= ^(g_minor - 2))
      )
      |> where(
        [devices: d],
        exists(
          from(da in Portal.DeviceActor,
            join: a in Portal.Actor,
            on: a.account_id == da.account_id and a.id == da.actor_id,
            where:
              da.account_id == parent_as(:devices).account_id and
                da.device_id == parent_as(:devices).id and
                a.is_disabled == false
          )
        )
      )
      |> group_by([devices: d], d.account_id)
      |> select([devices: d], {d.account_id, count()})
      |> Safe.unscoped()
      |> Safe.all()
      |> Map.new()
    end

    def gateways([], _gateway_ids), do: []

    def gateways(ids, gateway_ids) do
      from(g in Device,
        where: g.type == :gateway,
        where: g.account_id in ^ids and g.id in ^gateway_ids
      )
      |> Safe.unscoped()
      |> Safe.all()
    end
  end
end
