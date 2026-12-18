defmodule Portal.Repo.Migrations.ConsolidateScopedLookupIndexes do
  use Ecto.Migration

  @disable_ddl_transaction true

  # Deploy the account-scoped membership query first. Check unscoped queries
  # on the primary and read replicas over a representative workload cycle.
  def up do
    execute("""
    DO $$
    BEGIN
      IF (SELECT count(*) FROM pg_index
          WHERE indisvalid AND indisready AND indpred IS NULL AND
            (indrelid, indexrelid) IN (
              ('memberships'::regclass, 'memberships_account_id_group_id_actor_id_index'::regclass),
              ('external_identities'::regclass, 'external_identities_account_id_actor_id_issuer_index'::regclass)
            )) <> 2 THEN
        RAISE EXCEPTION 'Both account-scoped indexes must be valid';
      END IF;
    END $$;
    """)

    drop_if_exists(index(:memberships, [:group_id], concurrently: true))
    drop_if_exists(index(:external_identities, [:actor_id], concurrently: true))
  end

  def down do
    create_if_not_exists(index(:external_identities, [:actor_id], concurrently: true))
    create_if_not_exists(index(:memberships, [:group_id], concurrently: true))
  end
end
