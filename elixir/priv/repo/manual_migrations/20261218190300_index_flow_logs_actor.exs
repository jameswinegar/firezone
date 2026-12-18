Code.require_file("../migrations/helpers/log_partition_index.exs", __DIR__)

defmodule Portal.Repo.Migrations.IndexFlowLogsActor do
  use Ecto.Migration

  alias Portal.Repo.Migrations.LogPartitionIndex

  @disable_ddl_transaction true

  def up do
    execute(fn ->
      LogPartitionIndex.create(repo(), "flow_logs", "flow_logs_actor_idx", "(initiator_actor_id)")
    end)
  end

  def down do
    execute("DROP INDEX IF EXISTS flow_logs_actor_idx")
  end
end
