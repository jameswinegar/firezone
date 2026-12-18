defmodule Portal.Workers.LogSinkErrorNotification do
  @moduledoc """
  Oban worker for sending log sink delivery error notifications.

  Runs once a day; how often a sink is emailed depends on how many error
  emails it has already received:
  - error_email_count < 3: daily
  - error_email_count 3-6: every 3 days
  - error_email_count 7-9: weekly

  After 10 emails, stop.

  Due-ness comes from last_error_email_at rather than one cron per
  frequency: with separate crons, a sink crossing a bucket boundary on a day
  two schedules coincide would be emailed by both. Thresholds sit a few
  hours under the nominal interval so cron jitter cannot skip a day.
  """

  use Oban.Worker,
    queue: :sync_error_notifications,
    max_attempts: 3,
    unique: [period: :infinity, states: :incomplete]

  alias Portal.Workers.NotificationRecipients
  alias Portal.Mailer
  alias __MODULE__.Database
  require Logger

  @sink_schemas [
    Portal.Splunk.LogSink,
    Portal.Datadog.LogSink,
    Portal.NewRelic.LogSink,
    Portal.Elastic.LogSink,
    Portal.Sentinel.LogSink,
    Portal.S3.LogSink,
    Portal.QRadar.LogSink,
    Portal.HTTP.LogSink
  ]

  @impl Oban.Worker
  def perform(%Oban.Job{}) do
    now = DateTime.utc_now()

    @sink_schemas
    |> Stream.flat_map(&Database.errored_disabled_sinks/1)
    |> Stream.filter(&due_for_email?(&1, now))
    |> Stream.chunk_every(250)
    |> Enum.each(&notify_batch/1)

    :ok
  end

  defp due_for_email?(%{last_error_email_at: nil}, _now), do: true

  defp due_for_email?(sink, now) do
    threshold_hours =
      cond do
        sink.error_email_count < 3 -> 20
        sink.error_email_count <= 6 -> 70
        true -> 166
      end

    cutoff = DateTime.add(now, -threshold_hours, :hour)
    DateTime.before?(sink.last_error_email_at, cutoff)
  end

  defp notify_batch(sinks) do
    recipients = NotificationRecipients.for_errors(sinks)

    eligible =
      Enum.filter(sinks, fn s -> match?([_ | _], Map.fetch!(recipients, s.account_id)) end)

    stats = Database.delivery_stats(eligible)

    Enum.each(sinks, fn sink ->
      send_notification(
        sink,
        Map.fetch!(recipients, sink.account_id),
        Map.get(stats, {sink.account_id, sink.id}, %{delivered: 0, last_delivered_at: nil})
      )
    end)
  end

  defp send_notification(sink, admins, stats) do
    Logger.info("Sending log sink error notification",
      log_sink_id: sink.id,
      account_id: sink.account_id,
      error_email_count: sink.error_email_count
    )

    cond do
      admins == [] ->
        Logger.error("No admin actors found for account",
          account_id: sink.account_id,
          log_sink_id: sink.id
        )

      # Leave the count alone so a returning account still gets the full series.
      admins == :dormant ->
        Logger.info("Skipping log sink error notification for dormant account",
          account_id: sink.account_id,
          log_sink_id: sink.id
        )

      true ->
        record_error_email(sink)
        send_email_notification(admins, sink, stats)
    end
  end

  defp send_email_notification(admins, sink, stats) do
    recipient_emails = Enum.map(admins, & &1.email)

    Logger.info("Sending log sink error email",
      recipient_count: length(recipient_emails),
      log_sink_id: sink.id,
      log_sink_name: sink.name
    )

    # Attempt to send the email but log errors if it fails. Important not to
    # raise here otherwise we won't increment the error email count and
    # potentially spam admins with emails.
    log_sink_email_module().log_sink_error_email(sink, stats, recipient_emails)
    |> mailer_module().enqueue()
    |> case do
      {:ok, _result} ->
        Logger.info("Log sink error email enqueued successfully",
          recipient_count: length(recipient_emails),
          log_sink_id: sink.id
        )

      {:error, reason} ->
        Logger.error("Failed to enqueue log sink error email",
          recipient_count: length(recipient_emails),
          reason: inspect(reason),
          log_sink_id: sink.id
        )
    end
  end

  defp mailer_module do
    Portal.Config.get_env(:portal, __MODULE__, [])
    |> Keyword.get(:mailer_module, Mailer)
  end

  defp log_sink_email_module do
    Portal.Config.get_env(:portal, __MODULE__, [])
    |> Keyword.get(:log_sink_email_module, Mailer.LogSinkEmail)
  end

  defp record_error_email(sink) do
    attrs = %{
      error_email_count: sink.error_email_count + 1,
      last_error_email_at: DateTime.utc_now()
    }

    {:ok, _sink} =
      sink
      |> Ecto.Changeset.cast(attrs, [:error_email_count, :last_error_email_at])
      |> Database.update_sink()
  end

  defmodule Database do
    import Ecto.Query
    alias Portal.Safe

    # Sinks that are currently disabled due to delivery errors. Client errors
    # disable a sink immediately; transient errors disable it after 24 hours
    # of continuous failure. Admins are only notified once a sink is disabled.
    def errored_disabled_sinks(schema) do
      from(s in schema,
        where: not is_nil(s.errored_at),
        where: s.is_disabled == true,
        where: s.disabled_reason == "Sync error",
        where: s.error_email_count < 10,
        preload: [:account]
      )
      |> Safe.unscoped()
      |> Safe.all()
    end

    def update_sink(changeset) do
      changeset
      |> Safe.unscoped()
      |> Safe.update()
    end

    def delivery_stats([]), do: %{}

    def delivery_stats(sinks) do
      accounts = Enum.map(sinks, & &1.account_id)
      ids = Enum.map(sinks, & &1.id)

      from(c in Portal.LogSinkCursor,
        where: c.account_id in ^accounts and c.log_sink_id in ^ids,
        group_by: [c.account_id, c.log_sink_id],
        select:
          {{c.account_id, c.log_sink_id},
           %{
             delivered: coalesce(type(sum(c.synced_count), :integer), 0),
             last_delivered_at: max(c.last_synced_at)
           }}
      )
      |> Safe.unscoped()
      |> Safe.all()
      |> Map.new()
    end
  end
end
