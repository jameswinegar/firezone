defmodule Portal.Repo.Migrations.IndexClientPage do
  use Ecto.Migration

  @disable_ddl_transaction true

  def change do
    create_if_not_exists(
      index(:devices, [:account_id, :inserted_at, :id],
        where: "type = 'client'",
        name: :devices_client_page_idx,
        concurrently: true
      )
    )
  end
end
