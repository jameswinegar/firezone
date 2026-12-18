defmodule Portal.Repo.List do
  @moduledoc false

  import Ecto.Query, only: [from: 2, offset: 2, subquery: 1]
  alias Portal.Repo.{Paginator, Preloader, Filter}

  def call(repo, queryable, query_module, opts) do
    {preload, opts} = Keyword.pop(opts, :preload, [])
    {filter, opts} = Keyword.pop(opts, :filter, [])
    {filter_before_paging, opts} = Keyword.pop(opts, :filter_before_paging)
    {order_by, opts} = Keyword.pop(opts, :order_by, [])
    {paginator_opts, opts} = Keyword.pop(opts, :page, [])
    {limit, opts} = Keyword.pop(opts, :limit)
    {order_by_nulls, opts} = Keyword.pop(opts, :order_by_nulls, :last)

    paginator_opts =
      if limit do
        Keyword.put_new(paginator_opts, :limit, limit)
      else
        paginator_opts
      end

    paginator_opts = Keyword.put(paginator_opts, :order_by_nulls, order_by_nulls)

    with {:ok, paginator_opts} <- Paginator.init(query_module, order_by, paginator_opts),
         {:ok, queryable} <- Filter.filter(queryable, query_module, filter) do
      count = repo.aggregate(queryable, :count)

      # Opt in only for single-binding pages. OFFSET 0 keeps PostgreSQL
      # from pulling the scoped filters above the sort. Cursor bounds,
      # direction and tie-breaking still belong to the outer paginator.
      queryable =
        case filter_before_paging do
          {binding, threshold} when filter != [] and count <= threshold ->
            from(row in subquery(offset(queryable, 0)), as: ^binding)

          _ ->
            queryable
        end

      {results, metadata} =
        queryable
        |> Paginator.query(paginator_opts)
        |> repo.all(opts)
        |> Paginator.metadata(paginator_opts)

      {results, ecto_preloads} = Preloader.preload(results, preload, query_module)
      results = repo.preload(results, ecto_preloads)

      {:ok, results, %{metadata | count: count}}
    end
  end
end
