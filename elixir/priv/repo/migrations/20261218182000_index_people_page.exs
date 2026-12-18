defmodule Portal.Repo.Migrations.IndexPeoplePage do
  use Ecto.Migration

  @disable_ddl_transaction true

  def change do
    create_if_not_exists(
      index(:actors, [:account_id, :inserted_at, :id],
        where: "type IN ('account_user', 'account_admin_user')",
        name: :actors_people_page_idx,
        concurrently: true
      )
    )
  end
end
