defmodule Portal.Repo.Migrations.AddActorsEmailIndex do
  use Ecto.Migration

  @disable_ddl_transaction true

  # The sign-in chooser looks up the accounts an email belongs to, across all accounts. The
  # (account_id, email) index needs one probe per account for that, or a scan of actors before
  # PostgreSQL 18.
  def up do
    execute("""
    CREATE INDEX CONCURRENTLY IF NOT EXISTS actors_email_index
    ON actors (email) WHERE email IS NOT NULL
    """)
  end

  def down do
    execute("DROP INDEX CONCURRENTLY IF EXISTS actors_email_index")
  end
end
