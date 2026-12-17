defmodule Portal.Repo.Migrations.TuneDevicesAndMembershipsStorage do
  use Ecto.Migration

  # Clients and gateways rewrite their device row's last_seen columns on every connect. None of
  # those columns is indexed, so with room left on the page the rewrite is a heap-only (HOT)
  # update that writes no index entries. Existing pages pick up the free space as their rows
  # are next updated and vacuumed.
  #
  # Directory syncs insert memberships in bulk, and index-only scans over memberships read the
  # heap for every page a vacuum has not yet marked all-visible. By default an insert-triggered
  # autovacuum waits until a fifth of the table is new.
  def up do
    execute("ALTER TABLE devices SET (fillfactor = 80)")
    execute("ALTER TABLE memberships SET (autovacuum_vacuum_insert_scale_factor = 0.02)")
  end

  def down do
    execute("ALTER TABLE memberships RESET (autovacuum_vacuum_insert_scale_factor)")
    execute("ALTER TABLE devices RESET (fillfactor)")
  end
end
