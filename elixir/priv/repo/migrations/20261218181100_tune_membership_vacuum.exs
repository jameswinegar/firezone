defmodule Portal.Repo.Migrations.TuneMembershipVacuum do
  use Ecto.Migration

  # Restore visibility map coverage sooner after large directory imports.
  def up do
    execute("ALTER TABLE memberships SET (autovacuum_vacuum_insert_scale_factor = 0.02)")
  end

  def down do
    execute("ALTER TABLE memberships RESET (autovacuum_vacuum_insert_scale_factor)")
  end
end
