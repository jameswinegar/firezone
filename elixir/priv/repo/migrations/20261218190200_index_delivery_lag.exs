defmodule Portal.Repo.Migrations.IndexDeliveryLag do
  use Ecto.Migration

  @disable_ddl_transaction true

  def change do
    create_if_not_exists(
      index(:outbound_email_deliveries, [:inserted_at],
        using: :brin,
        options: "pages_per_range = 32",
        name: :outbound_email_deliveries_inserted_at_brin,
        concurrently: true
      )
    )
  end
end
