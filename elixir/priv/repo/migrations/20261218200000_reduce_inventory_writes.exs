defmodule Portal.Repo.Migrations.ReduceInventoryWrites do
  use Ecto.Migration

  @disable_ddl_transaction true
  @tables [:intune_devices, :santa_devices]

  def up do
    # Santa's unique key already starts with account_id, posture_provider_id.
    create_checked(provider_index())

    for table <- @tables do
      drop_if_exists(freshness_index(table))
      execute("ALTER TABLE #{table} SET (fillfactor = 70)")
    end
  end

  def down do
    for table <- @tables do
      create_checked(freshness_index(table))
      execute("ALTER TABLE #{table} RESET (fillfactor)")
    end

    drop_if_exists(provider_index())
  end

  # A failed concurrent build can leave an invalid index that IF NOT EXISTS
  # skips on retry. Never remove the old access path in that case.
  defp create_checked(index) do
    create_if_not_exists(index)

    execute("""
    DO $$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_index
                     WHERE indexrelid = '#{index.name}'::regclass
                       AND indrelid = '#{index.table}'::regclass AND indisvalid AND indisready) THEN
        RAISE EXCEPTION 'Repair invalid index #{index.name} before retrying';
      END IF;
    END $$;
    """)
  end

  defp provider_index do
    index(:intune_devices, [:account_id, :posture_provider_id],
      name: :intune_devices_provider_index,
      concurrently: true
    )
  end

  defp freshness_index(table) do
    index(table, [:account_id, :posture_provider_id, :synced_at],
      name: :"#{table}_provider_synced_at_index",
      concurrently: true
    )
  end
end
