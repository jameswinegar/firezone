defmodule Portal.Repo.Migrations.LogPartitionIndex do
  @moduledoc false

  # PostgreSQL cannot build an index concurrently on a partitioned parent.
  # Publish the definition first so future partitions inherit it. A retry
  # resumes at the first unattached leaf, including interrupted builds.
  def create(repo, table, index, definition) do
    key = if table == "flow_logs", do: table, else: table <> "_partitioned"

    repo.checkout(
      fn ->
        lock = "hashtextextended(current_schema() || '.' || $1, 0)"

        unless repo.query!("SELECT pg_try_advisory_lock(#{lock})", [key]).rows == [[true]] do
          raise "#{table} partition maintenance is running; retry the migration"
        end

        try do
          {:ok, _} =
            repo.transaction(fn ->
              repo.query!("SET LOCAL lock_timeout = '1s'")
              repo.query!("CREATE INDEX IF NOT EXISTS #{index} ON ONLY #{table} #{definition}")
            end)

          for [oid, leaf] <- missing_leaves(repo, table, index) do
            child = "#{index}_#{oid}"

            # A failed concurrent build can leave an invalid standalone index.
            if repo.query!(
                 "SELECT NOT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)",
                 [child]
               ).rows == [[true]] do
              repo.query!("DROP INDEX CONCURRENTLY #{child}", [], timeout: :infinity)
            end

            repo.query!(
              "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{child} ON #{leaf} #{definition}",
              [],
              timeout: :infinity
            )

            repo.query!("ALTER INDEX #{index} ATTACH PARTITION #{child}")
          end

          unless repo.query!(
                   "SELECT indisvalid FROM pg_index WHERE indexrelid = $1::text::regclass",
                   [index]
                 ).rows == [[true]] do
            raise "#{index} is incomplete; retry the migration"
          end
        after
          repo.query!("SELECT pg_advisory_unlock(#{lock})", [key])
        end
      end,
      timeout: :infinity
    )
  end

  defp missing_leaves(repo, table, index) do
    repo.query!(
      """
      SELECT t.inhrelid, t.inhrelid::regclass::text
      FROM pg_inherits t
      WHERE t.inhparent = $1::text::regclass
        AND NOT EXISTS (
          SELECT 1 FROM pg_inherits i JOIN pg_index x ON x.indexrelid = i.inhrelid
          WHERE i.inhparent = $2::text::regclass AND x.indrelid = t.inhrelid
        )
      ORDER BY t.inhrelid
      """,
      [table, index]
    ).rows
  end
end
