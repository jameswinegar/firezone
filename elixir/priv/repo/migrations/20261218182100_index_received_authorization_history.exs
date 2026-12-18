defmodule Portal.Repo.Migrations.IndexReceivedAuthorizationHistory do
  use Ecto.Migration

  @disable_ddl_transaction true

  def change do
    create_if_not_exists(
      index(:policy_authorizations, [:account_id, :receiving_device_id, :inserted_at, :id],
        name: :policy_authorizations_receiver_history_idx,
        concurrently: true
      )
    )
  end
end
