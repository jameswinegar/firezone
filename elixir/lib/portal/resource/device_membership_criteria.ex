defmodule Portal.Resource.DeviceMembershipCriteria do
  @moduledoc """
  The criteria a device pool uses to decide which devices it holds, stored as JSON in
  `resources.device_membership_criteria`.

  It is one leaf that compares a device attribute against a literal or an
  attribute of the subject asking for access. Wire shapes:

      {"device": {"field": "id", "op": "in", "value": ["<device id>", ...]}}
      {"device": {"field": "actor_id", "op": "eq", "value": {"subject": "actor_id"}}}
      {"device": {"field": "account_id", "op": "eq", "value": {"subject": "account_id"}}}
      {"actor_group": {"field": "id", "op": "eq", "value": "<group id>"}}

  The top-level key names where the field lives: `device` is the device, where
  `actor_id` matches any actor that has connected from it, and `actor_group` the
  groups those actors are members of. Other sources, combinators and values can be
  added later without changing stored criteria.
  """
  use Ecto.Type
  import Ecto.Query

  alias __MODULE__.Database
  alias Portal.Authentication.Subject

  @type provider :: :device | :actor_group
  @type field :: :id | :actor_id | :account_id
  @type value :: {:literal, [Ecto.UUID.t()] | Ecto.UUID.t()} | {:subject, :actor_id | :account_id}

  @type t :: %__MODULE__{provider: provider(), field: field(), op: :in | :eq, value: value()}

  @typedoc "Which devices the criteria pick: the same for everyone, or one actor's."
  @type scope :: :all | {:actor, Ecto.UUID.t()}

  @typedoc "The kinds of criteria the portal knows how to build."
  @type kind :: :listed | :own_devices | :all_devices | :actor_group

  defstruct [:provider, :field, :op, :value]

  @subject_attrs %{"actor_id" => :actor_id, "account_id" => :account_id}

  @doc "The criteria that hold every client in the account and every gateway last seen on `/device/v6`."
  @spec all_devices() :: t()
  def all_devices do
    %__MODULE__{provider: :device, field: :account_id, op: :eq, value: {:subject, :account_id}}
  end

  @doc "The criteria that hold the devices of the actor asking."
  @spec own_devices() :: t()
  def own_devices do
    %__MODULE__{provider: :device, field: :actor_id, op: :eq, value: {:subject, :actor_id}}
  end

  @doc "The criteria that hold exactly the given devices."
  @spec devices([Ecto.UUID.t()]) :: t()
  def devices(device_ids) when is_list(device_ids) do
    %__MODULE__{
      provider: :device,
      field: :id,
      op: :in,
      value: {:literal, normalize_ids(device_ids)}
    }
  end

  @doc "The criteria that hold the devices of every actor in the group."
  @spec actor_group(Ecto.UUID.t()) :: t()
  def actor_group(group_id) when is_binary(group_id) do
    %__MODULE__{provider: :actor_group, field: :id, op: :eq, value: {:literal, group_id}}
  end

  @doc "The kind of criteria, for code that offers the kinds the portal can build."
  @spec kind(t()) :: kind()
  def kind(%__MODULE__{provider: :device, field: :id, op: :in}), do: :listed

  def kind(%__MODULE__{provider: :device, field: :actor_id, value: {:subject, :actor_id}}),
    do: :own_devices

  def kind(%__MODULE__{provider: :device, field: :account_id, value: {:subject, :account_id}}),
    do: :all_devices

  def kind(%__MODULE__{provider: :actor_group, field: :id, op: :eq}), do: :actor_group

  @doc "The device ids of criteria that list their devices, `:error` for any other criteria."
  @spec device_ids(t() | nil) :: {:ok, [Ecto.UUID.t()]} | :error
  def device_ids(%__MODULE__{field: :id, op: :in, value: {:literal, device_ids}}),
    do: {:ok, device_ids}

  def device_ids(_criteria), do: :error

  @doc "The group id of criteria that hold a group's devices, `:error` for any other criteria."
  @spec group_id(t() | nil) :: {:ok, Ecto.UUID.t()} | :error
  def group_id(%__MODULE__{
        provider: :actor_group,
        field: :id,
        op: :eq,
        value: {:literal, group_id}
      }),
      do: {:ok, group_id}

  def group_id(_criteria), do: :error

  @doc "Whose devices the criteria pick when `subject` asks."
  @spec scope(t(), Subject.t()) :: scope()
  def scope(%__MODULE__{value: {:subject, :actor_id}}, %Subject{actor: %{id: actor_id}}),
    do: {:actor, actor_id}

  def scope(%__MODULE__{}, _subject), do: :all

  @doc "Whether the criteria pick one actor's devices rather than the same set for everyone."
  @spec per_actor?(t()) :: boolean()
  def per_actor?(%__MODULE__{value: {:subject, :actor_id}}), do: true
  def per_actor?(%__MODULE__{}), do: false

  @doc """
  Whether `device` is in a pool with these criteria when `subject` asks.

  `device` is a row, or a map with the same `id`, `actor_id` and `account_id` plus the
  actor's `group_ids`, as a client's presence carries them, so the answer needs no query.
  For a row, the actors come from `device_actors`.
  """
  @spec member?(t(), Portal.Device.t() | map(), Subject.t()) :: boolean()
  def member?(
        %__MODULE__{provider: :device, field: field, op: :in, value: {:literal, values}},
        device,
        _subject
      ) do
    Map.fetch!(device, field) in values
  end

  def member?(
        %__MODULE__{provider: :device, field: :actor_id} = criteria,
        %Portal.Device{} = device,
        subject
      ) do
    Database.member?(criteria, device, subject)
  end

  def member?(
        %__MODULE__{provider: :device, field: field, op: :eq, value: value},
        device,
        subject
      ) do
    Map.fetch!(device, field) == resolve_value(value, subject)
  end

  def member?(
        %__MODULE__{provider: :actor_group, value: {:literal, group_id}},
        %{group_ids: group_ids},
        _subject
      )
      when is_list(group_ids) do
    group_id in group_ids
  end

  def member?(%__MODULE__{provider: :actor_group} = criteria, %Portal.Device{} = device, subject) do
    Database.member?(criteria, device, subject)
  end

  @doc """
  Builds a membership check for one resolution. Presence snapshots already
  contain membership data. A stored device can belong to several actors.
  """
  def checker([_criterion], device, subject), do: &member?(&1, device, subject)

  def checker(criteria, %Portal.Device{} = device, subject) do
    group_ids = for c <- criteria, {:ok, id} <- [group_id(c)], do: id
    check_owner? = Enum.any?(criteria, &per_actor?/1)

    if group_ids == [] and not check_owner? do
      &member?(&1, device, subject)
    else
      rows = Database.device_memberships(device.id, subject.account.id, Enum.uniq(group_ids))
      own? = Enum.any?(rows, fn {actor_id, _, _} -> actor_id == subject.actor.id end)

      groups =
        Enum.flat_map(rows, fn {_, group, everyone} -> [group, everyone] end) |> MapSet.new()

      &matches?(&1, device, subject, own?, groups)
    end
  end

  def checker(_criteria, snapshot, subject), do: &member?(&1, snapshot, subject)

  defp matches?(criterion, device, subject, own?, groups) do
    case kind(criterion) do
      :own_devices ->
        own?

      :actor_group ->
        {:ok, id} = group_id(criterion)
        MapSet.member?(groups, id)

      _ ->
        member?(criterion, device, subject)
    end
  end

  @doc """
  Limits a query over the devices table, bound as `:devices`, to the members.

  The query must already be limited to `account_id`; `scope` is the one `scope/2`
  returned for the subject asking.
  """
  @spec where_members(Ecto.Query.t(), t(), scope(), Ecto.UUID.t()) :: Ecto.Query.t()
  def where_members(query, criteria, scope, account_id),
    do: where(query, ^members(criteria, scope, account_id))

  @doc """
  The devices, bound as `:devices`, that any pool may hold: legacy client records, and devices
  enrolled by a 1.7 or later binary, which have no `type`.
  """
  @spec targets() :: Ecto.Query.dynamic_expr()
  def targets do
    dynamic([devices: d], d.type == :client or is_nil(d.type))
  end

  @doc """
  The condition `where_members/4` adds, to combine the members of several pools.

  Each condition is `id IN (uncorrelated subquery)` over the account's devices. On its own,
  Postgres turns that into a join that starts from the pool's members; combined with `OR`,
  it hashes each pool's members once. A correlated `EXISTS` under `OR` is instead checked
  against every device in the account.
  """
  @spec members(t(), scope(), Ecto.UUID.t()) :: Ecto.Query.dynamic_expr()
  def members(
        %__MODULE__{provider: :device, field: :id, op: :in, value: {:literal, ids}},
        _scope,
        _account_id
      ) do
    dynamic([devices: d], d.id in ^ids)
  end

  def members(
        %__MODULE__{provider: :device, field: :actor_id, value: {:subject, :actor_id}},
        {:actor, actor_id},
        account_id
      ) do
    actor_devices =
      from(da in Portal.DeviceActor,
        where: da.account_id == ^account_id and da.actor_id == ^actor_id,
        select: da.device_id
      )

    dynamic([devices: d], d.id in subquery(actor_devices))
  end

  def members(
        %__MODULE__{provider: :device, field: :account_id, value: {:subject, :account_id}},
        :all,
        _account_id
      ) do
    dynamic(true)
  end

  # The managed `Everyone` group has no membership rows: it holds every actor who signs in,
  # which is what `Cache.Client` synthesises for the client asking. The same rule has to hold
  # here, or a pool on that group would look empty.
  def members(
        %__MODULE__{provider: :actor_group, field: :id, op: :eq, value: {:literal, group_id}},
        :all,
        account_id
      ) do
    member_devices =
      from(da in Portal.DeviceActor,
        join: m in Portal.Membership,
        on: m.account_id == da.account_id and m.actor_id == da.actor_id,
        where: da.account_id == ^account_id and m.group_id == ^group_id,
        select: da.device_id
      )

    everyone_devices =
      from(da in Portal.DeviceActor,
        join: a in Portal.Actor,
        on: a.account_id == da.account_id and a.id == da.actor_id,
        join: g in Portal.Group,
        on: g.account_id == da.account_id,
        where:
          da.account_id == ^account_id and
            g.id == ^group_id and
            g.type == :managed and
            g.name == "Everyone" and
            a.type in [:account_user, :account_admin_user],
        select: da.device_id
      )

    dynamic([devices: d], d.id in subquery(union_all(member_devices, ^everyone_devices)))
  end

  # Counts and revocations start with one group's actors. Keep the lookup
  # parameterized by actor so a small group doesn't scan every device link.
  # Browsing and grant resolution use the independent members/3 plans above.
  @doc false
  def group_device_ids(account_id, group_id) do
    links =
      from(da in Portal.DeviceActor,
        where:
          da.account_id == parent_as(:member).account_id and
            da.actor_id == parent_as(:member).actor_id,
        select: %{account_id: da.account_id, device_id: da.device_id},
        offset: 0
      )

    from(m in Portal.Membership,
      as: :member,
      where: m.account_id == ^account_id and m.group_id == ^group_id,
      inner_lateral_join: link in subquery(links),
      on: link.account_id == m.account_id,
      select: %{device_id: link.device_id}
    )
  end

  @doc false
  def everyone_group(account_id, group_id) do
    from(g in Portal.Group,
      where:
        g.account_id == ^account_id and g.id == ^group_id and g.type == :managed and
          g.name == "Everyone",
      select: 1
    )
  end

  @doc false
  def everyone_device_ids(account_id) do
    from(da in Portal.DeviceActor,
      join: a in Portal.Actor,
      on: a.account_id == da.account_id and a.id == da.actor_id,
      where: da.account_id == ^account_id and a.type in [:account_user, :account_admin_user],
      select: %{device_id: da.device_id}
    )
  end

  @impl Ecto.Type
  def type, do: :map

  @impl Ecto.Type
  def cast(%__MODULE__{} = criteria), do: {:ok, criteria}
  def cast(%{} = map), do: parse(map)
  def cast(_other), do: :error

  @impl Ecto.Type
  def load(%{} = map), do: parse(map)

  @impl Ecto.Type
  def dump(%__MODULE__{} = criteria), do: {:ok, to_map(criteria)}
  def dump(_other), do: :error

  @impl Ecto.Type
  def embed_as(_format), do: :dump

  @doc "The wire shape of the criteria."
  @spec to_map(t()) :: map()
  def to_map(%__MODULE__{provider: provider, field: field, op: op, value: value}) do
    %{
      Atom.to_string(provider) => %{
        "field" => Atom.to_string(field),
        "op" => Atom.to_string(op),
        "value" => value_to_map(value)
      }
    }
  end

  defp value_to_map({:literal, values}), do: values
  defp value_to_map({:subject, attr}), do: %{"subject" => Atom.to_string(attr)}

  defp parse(%{"device" => %{"field" => "id", "op" => "in", "value" => values} = leaf} = map)
       when map_size(map) == 1 and map_size(leaf) == 3 and is_list(values) do
    values
    |> Enum.reduce_while({:ok, []}, fn value, {:ok, acc} ->
      case Ecto.UUID.cast(value) do
        {:ok, id} -> {:cont, {:ok, [id | acc]}}
        :error -> {:halt, :error}
      end
    end)
    |> case do
      {:ok, ids} -> {:ok, devices(ids)}
      :error -> :error
    end
  end

  defp parse(%{"device" => %{"field" => "actor_id", "op" => "eq", "value" => value} = leaf} = map)
       when map_size(map) == 1 and map_size(leaf) == 3 do
    case parse_subject_value(value) do
      {:ok, {:subject, :actor_id}} -> {:ok, own_devices()}
      _other -> :error
    end
  end

  defp parse(
         %{"device" => %{"field" => "account_id", "op" => "eq", "value" => value} = leaf} = map
       )
       when map_size(map) == 1 and map_size(leaf) == 3 do
    case parse_subject_value(value) do
      {:ok, {:subject, :account_id}} -> {:ok, all_devices()}
      _other -> :error
    end
  end

  defp parse(%{"actor_group" => %{"field" => "id", "op" => "eq", "value" => value} = leaf} = map)
       when map_size(map) == 1 and map_size(leaf) == 3 do
    with {:ok, group_id} <- Ecto.UUID.cast(value) do
      {:ok, actor_group(group_id)}
    end
  end

  defp parse(_map), do: :error

  defp parse_subject_value(%{"subject" => attr} = value) when map_size(value) == 1 do
    case Map.fetch(@subject_attrs, attr) do
      {:ok, attr} -> {:ok, {:subject, attr}}
      :error -> :error
    end
  end

  defp parse_subject_value(_value), do: :error

  defp resolve_value({:subject, :actor_id}, %Subject{actor: %{id: actor_id}}), do: actor_id

  defp resolve_value({:subject, :account_id}, %Subject{account: %{id: account_id}}),
    do: account_id

  defp normalize_ids(device_ids), do: device_ids |> Enum.uniq() |> Enum.sort()

  defmodule Database do
    @moduledoc false
    import Ecto.Query

    alias Portal.Resource.DeviceMembershipCriteria
    alias Portal.Safe

    # Start at the target's actors and restrict both joins to the requested
    # groups. Everyone is implicit even when there are no membership rows.
    def device_memberships(device_id, account_id, group_ids) do
      from(da in Portal.DeviceActor,
        join: a in Portal.Actor,
        on: a.account_id == da.account_id and a.id == da.actor_id,
        left_join: m in Portal.Membership,
        on:
          m.account_id == da.account_id and m.actor_id == da.actor_id and m.group_id in ^group_ids,
        left_join: g in Portal.Group,
        on:
          g.account_id == da.account_id and g.id in ^group_ids and g.type == :managed and
            g.name == "Everyone" and a.type in [:account_user, :account_admin_user],
        where: da.account_id == ^account_id and da.device_id == ^device_id,
        select: {da.actor_id, m.group_id, g.id}
      )
      |> Safe.unscoped()
      |> Safe.all()
    end

    def member?(criteria, %Portal.Device{} = device, subject) do
      from(d in Portal.Device, as: :devices)
      |> where([devices: d], d.account_id == ^subject.account.id and d.id == ^device.id)
      |> DeviceMembershipCriteria.where_members(
        criteria,
        DeviceMembershipCriteria.scope(criteria, subject),
        subject.account.id
      )
      |> Safe.unscoped()
      |> Safe.exists?()
    end
  end
end
