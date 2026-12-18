defmodule PortalWeb.AvatarController do
  use PortalWeb, :controller
  alias __MODULE__.Database

  # The URL carries the photo's version, so a browser can keep it for good.
  @cache_control "private, max-age=31536000, immutable"

  # A version is a cache key, never an authorization credential. The account
  # UUID lets us choose the signed session cookie without resolving a slug.
  def versioned(conn, %{"account_id" => account_id, "id" => id, "version" => version}) do
    with {:ok, account_id} <- Ecto.UUID.cast(account_id),
         {:ok, id} <- Ecto.UUID.cast(id),
         %{session_id: session_id} <- PortalWeb.Cookie.Session.fetch(conn, account_id),
         %Portal.ExternalIdentity{} = identity <-
           Database.get_admin_photo(account_id, session_id, id),
         ^version <- Portal.Avatars.version(identity.avatar_etag) do
      send_photo(conn, identity)
    else
      _ -> send_resp(conn, 404, "")
    end
  end

  def show(conn, %{"id" => id}) do
    with {:ok, id} <- Ecto.UUID.cast(id),
         %Portal.ExternalIdentity{} = identity <- Database.get_identity(id, conn.assigns.subject) do
      send_photo(conn, identity)
    else
      _ -> send_resp(conn, 404, "")
    end
  end

  # The body only goes out once its bytes match a JPEG or PNG signature.
  # sobelow_skip ["XSS.ContentType", "XSS.SendResp"]
  defp send_photo(conn, identity) do
    with {:ok, body, content_type} <- Portal.Avatars.fetch(identity) do
      conn
      |> put_resp_content_type(content_type, nil)
      |> put_resp_header("cache-control", @cache_control)
      |> put_resp_header("x-content-type-options", "nosniff")
      |> put_resp_header("content-security-policy", "default-src 'none'")
      |> send_resp(200, body)
    else
      _other -> send_resp(conn, 404, "")
    end
  end

  defmodule Database do
    import Ecto.Query
    alias Portal.ExternalIdentity
    alias Portal.Safe

    def get_admin_photo(account_id, session_id, id) do
      session = Portal.Authentication.active_portal_session_query(account_id, session_id)

      from([ps, actor] in session,
        join: account in Portal.Account,
        on: account.id == ps.account_id,
        join: identity in ExternalIdentity,
        on: identity.account_id == ps.account_id and identity.id == ^id,
        where: account.is_disabled == false and actor.type == :account_admin_user,
        where: not is_nil(identity.avatar_etag),
        select: struct(identity, [:account_id, :id, :avatar_etag])
      )
      |> Safe.unscoped()
      |> Safe.one()
    end

    def get_identity(id, subject) do
      from(i in ExternalIdentity, where: i.id == ^id and not is_nil(i.avatar_etag))
      |> Safe.scoped(subject)
      |> Safe.one()
    end
  end
end
