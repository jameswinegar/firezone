defmodule Credo.Check.Warning.MissingAccountIdInPreload do
  use Credo.Check,
    base_priority: :high,
    category: :warning,
    param_defaults: [allowed_associations: [:account]],
    explanations: [
      check: """
      Ecto preloads of tenant-owned associations should be scoped to the account.

      A preload looks associated rows up by `id` or by the foreign key alone.
      Tenant-owned tables are keyed by `(account_id, ...)`, so no index leads
      with that column and the preload scans the whole table. Join-preload the
      association on a join that references `account_id`, or preload it through
      a query filtered on `account_id`:

          preload([resource: r], resource: r)
          Safe.preload(identity, actor: from(a in Portal.Actor, where: a.account_id == ^account_id))

      Associations to tables that are not tenant-owned, such as `:account`, are
      listed in `allowed_associations`. Intentional unscoped preloads should use
      a targeted Credo disable comment.
      """,
      params: [
        allowed_associations: "Associations that may be preloaded without an account scope."
      ]
    ]

  @doc false
  def run(source_file, params \\ []) do
    issue_meta = IssueMeta.for(source_file, params)
    allowed = Params.get(params, :allowed_associations, __MODULE__)

    source_file
    |> Credo.Code.prewalk(&traverse(&1, &2, issue_meta, allowed), [])
    |> Enum.reverse()
  end

  # Ecto.Query.preload/2,3, piped or not. The preload spec is always the last argument.
  defp traverse({:preload, meta, args} = ast, issues, issue_meta, allowed)
       when is_list(args) and args != [] do
    {ast, issues_for_spec(List.last(args), meta[:line], issues, issue_meta, allowed)}
  end

  # Repo.preload/2,3 and Safe.preload/2,3, piped or not.
  defp traverse({{:., _, [_module, :preload]}, meta, args} = ast, issues, issue_meta, allowed)
       when is_list(args) and args != [] do
    {ast, issues_for_spec(remote_spec(args), meta[:line], issues, issue_meta, allowed)}
  end

  # A `:preload` option set with Keyword.put/3 or Keyword.put_new/3, piped or not.
  defp traverse(
         {{:., _, [{:__aliases__, _, [:Keyword]}, function]}, meta, args} = ast,
         issues,
         issue_meta,
         allowed
       )
       when function in [:put, :put_new] and is_list(args) do
    issues =
      case args do
        [_opts, :preload, spec] -> issues_for_spec(spec, meta[:line], issues, issue_meta, allowed)
        [:preload, spec] -> issues_for_spec(spec, meta[:line], issues, issue_meta, allowed)
        _args -> issues
      end

    {ast, issues}
  end

  # A `preload:` option, in `from/2`, in list options, or in a map.
  defp traverse({_call, meta, args} = ast, issues, issue_meta, allowed)
       when is_list(meta) and is_list(args) do
    issues =
      args
      |> Enum.flat_map(fn
        {:preload, spec} -> [spec]
        list when is_list(list) -> for {:preload, spec} <- list, do: spec
        _arg -> []
      end)
      |> Enum.reduce(issues, &issues_for_spec(&1, meta[:line], &2, issue_meta, allowed))

    {ast, issues}
  end

  defp traverse(ast, issues, _issue_meta, _allowed), do: {ast, issues}

  # One argument is a piped call; two arguments are either `(struct, spec)` or a piped
  # `(spec, repo_or_opts)`; three are `(struct, spec, repo_or_opts)`.
  defp remote_spec([spec]), do: spec

  defp remote_spec([first, second]) do
    if repo_or_opts?(second), do: first, else: second
  end

  defp remote_spec([_struct, spec | _rest]), do: spec

  defp repo_or_opts?({:__aliases__, _meta, _parts}), do: true

  defp repo_or_opts?(list) when is_list(list) do
    list != [] and Keyword.keyword?(list) and
      Enum.all?(Keyword.keys(list), &(&1 in [:force, :in_parallel, :prefix, :on_preloader_spawn]))
  end

  defp repo_or_opts?(_ast), do: false

  defp issues_for_spec(spec, line_no, issues, issue_meta, allowed) do
    spec
    |> unscoped_associations(line_no, allowed, [])
    |> Enum.reduce(issues, fn {name, line_no}, issues ->
      [issue_for(name, line_no, issue_meta) | issues]
    end)
  end

  defp unscoped_associations(name, line_no, allowed, acc)
       when is_atom(name) and name not in [nil, true, false] do
    if name in allowed, do: acc, else: [{name, line_no} | acc]
  end

  defp unscoped_associations(list, line_no, allowed, acc) when is_list(list) do
    Enum.reduce(list, acc, &unscoped_associations(&1, line_no, allowed, &2))
  end

  defp unscoped_associations({name, value}, line_no, allowed, acc) when is_atom(name) do
    cond do
      # The children of an allowed association, such as the account's, are keyed by
      # account_id and so are scoped by it.
      name in allowed ->
        acc

      # A binding, an interpolated query or a query expression.
      match?({_name, meta, _args} when is_list(meta), value) ->
        acc

      # A join-preload with nested preloads.
      match?({{_name, meta, _args}, _nested} when is_list(meta), value) ->
        unscoped_associations(elem(value, 1), line_no, allowed, acc)

      true ->
        unscoped_associations(value, line_no, allowed, [{name, line_no} | acc])
    end
  end

  defp unscoped_associations(_ast, _line_no, _allowed, acc), do: acc

  defp issue_for(name, line_no, issue_meta) do
    format_issue(
      issue_meta,
      message:
        "Preload of :#{name} is not scoped to the account. " <>
          "Join-preload it on a join with an account_id condition, or preload it through a query filtered on account_id.",
      trigger: Atom.to_string(name),
      line_no: line_no
    )
  end
end
