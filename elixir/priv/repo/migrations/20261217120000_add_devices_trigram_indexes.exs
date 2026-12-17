defmodule Portal.Repo.Migrations.AddDevicesTrigramIndexes do
  use Ecto.Migration

  @disable_ddl_transaction true

  # The devices search matches name and slug with immutable_unaccent ILIKE. The clients table
  # had a trigram index on name, but it was not recreated when clients moved into devices.
  def up do
    execute("""
    CREATE INDEX CONCURRENTLY IF NOT EXISTS devices_account_name_trigram_idx
    ON devices USING gin(account_id, immutable_unaccent(name) gin_trgm_ops)
    """)

    execute("""
    CREATE INDEX CONCURRENTLY IF NOT EXISTS devices_account_slug_trigram_idx
    ON devices USING gin(account_id, immutable_unaccent(slug) gin_trgm_ops)
    """)
  end

  def down do
    execute("DROP INDEX CONCURRENTLY IF EXISTS devices_account_slug_trigram_idx")
    execute("DROP INDEX CONCURRENTLY IF EXISTS devices_account_name_trigram_idx")
  end
end
