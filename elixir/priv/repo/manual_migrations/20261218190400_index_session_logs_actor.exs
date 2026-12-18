Code.require_file("../migrations/helpers/log_partition_index.exs", __DIR__)

defmodule Portal.Repo.Migrations.IndexSessionLogsActor do
  use Ecto.Migration

  alias Portal.Repo.Migrations.LogPartitionIndex

  @disable_ddl_transaction true

  def up do
    execute(fn ->
      LogPartitionIndex.create(
        repo(),
        "session_logs",
        "session_logs_actor_idx",
        "USING hash ((subject->>'actor_id'))"
      )
    end)

    # The page planner needs expression statistics to cost a selective lookup
    # against walking the existing timestamp index in reverse.
    execute("ANALYZE session_logs")
  end

  def down do
    execute("DROP INDEX IF EXISTS session_logs_actor_idx")
  end
end
