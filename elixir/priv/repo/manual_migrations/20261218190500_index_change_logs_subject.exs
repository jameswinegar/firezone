Code.require_file("../migrations/helpers/log_partition_index.exs", __DIR__)

defmodule Portal.Repo.Migrations.IndexChangeLogsSubject do
  use Ecto.Migration

  alias Portal.Repo.Migrations.LogPartitionIndex

  @disable_ddl_transaction true

  def up do
    execute(fn ->
      LogPartitionIndex.create(
        repo(),
        "change_logs",
        "change_logs_subject_idx",
        "(account_id, log_id, timestamp) WHERE subject IS NOT NULL"
      )
    end)
  end

  def down do
    execute("DROP INDEX IF EXISTS change_logs_subject_idx")
  end
end
