defmodule Portal.Repo.Migrations.LimitFullReplicaIdentity do
  use Ecto.Migration

  # Confirm external old-row requirements and deploy the partition worker
  # everywhere first. A rollback restores full images only for future writes.
  @tables ~w(group_sync_states external_identity_sync_states membership_sync_states
             oauth_tokens log_sink_cursors outbound_email_deliveries device_actors flow_logs)

  def up do
    for consumer <- [Portal.ChangeLogs.Consumer, Portal.Changes.Consumer] do
      subscriptions =
        Application.fetch_env!(:portal, consumer) |> Keyword.fetch!(:table_subscriptions)

      if Enum.any?(@tables, &(&1 in subscriptions)),
        do: raise("Check #{inspect(consumer)} subscriptions")
    end

    set_identity("DEFAULT")
  end

  def down, do: set_identity("FULL")

  defp set_identity(mode) do
    execute("SET LOCAL lock_timeout = '1s'")

    execute("""
    DO $$
    DECLARE
      targets regclass[] := ARRAY[#{Enum.map_join(@tables, ", ", &"'#{&1}'::regclass")}];
      target regclass;
    BEGIN
      IF NOT pg_try_advisory_xact_lock(hashtextextended(current_schema() || '.flow_logs', 0)) THEN
        RAISE EXCEPTION 'Flow partition maintenance in progress';
      END IF;

      targets := targets || ARRAY(
        SELECT relid FROM pg_partition_tree('flow_logs') WHERE isleaf ORDER BY relid
      );

      IF '#{mode}' = 'DEFAULT' THEN
        IF EXISTS (SELECT 1 FROM pg_replication_slots
                   WHERE database = current_database() AND slot_type = 'logical'
                     AND plugin IS DISTINCT FROM 'pgoutput') THEN
          RAISE EXCEPTION 'Review non-pgoutput logical slots before changing replica identity';
        END IF;

        IF EXISTS (SELECT 1 FROM pg_publication_rel WHERE prrelid = ANY(targets))
           OR EXISTS (SELECT 1 FROM pg_publication_tables p
                      JOIN pg_namespace n ON n.nspname = p.schemaname
                      JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = p.tablename
                      WHERE c.oid = ANY(targets)) THEN
          RAISE EXCEPTION 'A replica identity target is published';
        END IF;

        FOREACH target IN ARRAY targets LOOP
          IF NOT EXISTS (SELECT 1 FROM pg_class c JOIN pg_index i ON i.indrelid = c.oid
                         WHERE c.oid = target AND c.relreplident = 'f'
                           AND i.indisprimary AND i.indisvalid) THEN
            RAISE EXCEPTION 'Expected FULL identity and a valid primary key on %', target;
          END IF;
        END LOOP;
      END IF;

      FOREACH target IN ARRAY targets LOOP
        EXECUTE format('ALTER TABLE ONLY %s REPLICA IDENTITY #{mode}', target);
      END LOOP;
    END $$;
    """)
  end
end
