defmodule Portal.Repo.Migrations.TuneDeviceFillfactor do
  use Ecto.Migration

  # Existing pages gain free space gradually as rows turn over.
  def up do
    execute("ALTER TABLE devices SET (fillfactor = 80)")
  end

  def down do
    execute("ALTER TABLE devices RESET (fillfactor)")
  end
end
