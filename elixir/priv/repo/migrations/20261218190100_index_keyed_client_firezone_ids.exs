defmodule Portal.Repo.Migrations.IndexKeyedClientFirezoneIds do
  use Ecto.Migration

  @disable_ddl_transaction true

  def change do
    create_if_not_exists(
      index(:devices, [:account_id, :firezone_id],
        where: "type = 'client' AND key_hash IS NOT NULL AND firezone_id IS NOT NULL",
        name: :devices_keyed_client_firezone_id_idx,
        concurrently: true
      )
    )
  end
end
