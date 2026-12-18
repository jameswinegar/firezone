defmodule Portal.RepoQueryHelpers do
  @moduledoc """
  Captures the SQL the test process runs, so a test can pin which statements
  share a transaction.
  """

  import Ecto.Query, only: [from: 2]

  @boundaries ["begin", "commit", "rollback"]

  def capture_queries(fun) do
    fun |> capture_statements() |> Enum.map(&elem(&1, 0))
  end

  @doc """
  The SQL the test process ran while `fun` ran, each with its parameters.
  """
  def capture_statements(fun) do
    test_pid = self()
    handler_id = "queries-#{System.unique_integer([:positive])}"

    :telemetry.attach(
      handler_id,
      [:portal, :repo, :query],
      fn _event, _measurements, %{query: query, params: params}, _config ->
        if self() == test_pid do
          send(test_pid, {:query, query, params})
        end
      end,
      nil
    )

    try do
      fun.()
    after
      :telemetry.detach(handler_id)
    end

    collect_queries([])
  end

  @doc """
  The plan Postgres picks for a captured statement once sequential scans are
  ruled out, so a test can pin the index a predicate is meant to use.
  """
  def indexed_plan(sql, params) do
    Portal.Repo.query!("SET LOCAL enable_seqscan = off")
    %{rows: rows} = Portal.Repo.query!("EXPLAIN " <> sql, params)
    Enum.map_join(rows, "\n", &hd/1)
  end

  @doc "The partition that actually holds this log, quoted by PostgreSQL."
  def log_partition(log) do
    schema = log.__struct__
    time_field = if schema == Portal.FlowLog, do: :flow_start, else: :timestamp
    time = Map.fetch!(log, time_field)

    Portal.Repo.one!(
      from(l in schema,
        where: l.account_id == ^log.account_id and l.log_id == ^log.log_id,
        where: field(l, ^time_field) == ^time,
        select: fragment("tableoid::regclass::text")
      )
    )
  end

  @doc """
  Parent indexes used on the fixture's partition. PostgreSQL chooses the
  child names when attaching a new day. A neighboring day can use a different
  index for the same query.
  """
  def planned_log_indexes(sql, params, partition) do
    Portal.Repo.query!("SET LOCAL enable_seqscan = off")
    %{rows: [[[%{"Plan" => plan}]]]} = Portal.Repo.query!("EXPLAIN (FORMAT JSON) " <> sql, params)

    %{rows: rows} =
      Portal.Repo.query!(
        """
        SELECT parent.relname
        FROM pg_index i
        JOIN pg_class child ON child.oid = i.indexrelid
        JOIN pg_inherits link ON link.inhrelid = child.oid
        JOIN pg_class parent ON parent.oid = link.inhparent
        WHERE i.indrelid = $1::text::regclass
          AND i.indisvalid AND i.indisready
          AND child.relname = ANY($2::text[])
        """,
        [partition, index_names(plan)]
      )

    Enum.map(rows, &hd/1)
  end

  defp index_names(node) do
    List.wrap(node["Index Name"]) ++ Enum.flat_map(Map.get(node, "Plans", []), &index_names/1)
  end

  @doc """
  Whether the first statement containing `first` and the next one containing
  `last` ran inside one transaction.
  """
  def one_transaction?(queries, first, last) do
    {before, from_first} = Enum.split_while(queries, &(not String.contains?(&1, first)))

    {between, from_last} =
      from_first
      |> Enum.drop(1)
      |> Enum.split_while(&(not String.contains?(&1, last)))

    from_last != [] and
      before |> Enum.reverse() |> Enum.find(&(&1 in @boundaries)) == "begin" and
      not Enum.any?(between, &(&1 in @boundaries))
  end

  defp collect_queries(acc) do
    receive do
      {:query, query, params} -> collect_queries([{query, params} | acc])
    after
      0 -> Enum.reverse(acc)
    end
  end
end
