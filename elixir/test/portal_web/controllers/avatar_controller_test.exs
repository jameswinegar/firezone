defmodule PortalWeb.AvatarControllerTest do
  use PortalWeb.ConnCase, async: true

  import Portal.AccountFixtures
  import Portal.ActorFixtures
  import Portal.AvatarStorageHelpers
  import Portal.EntraDirectoryFixtures
  import Portal.IdentityFixtures

  setup do
    account = account_fixture()
    admin = admin_actor_fixture(account: account)
    directory = entra_directory_fixture(account: account)
    identity = directory_identity_fixture(directory: directory, avatar_etag: "etag-1")
    store = stub_avatar_storage()
    put_blob(store, blob_name(identity), png(), type: "text/html")

    %{account: account, admin: admin, identity: identity, store: store}
  end

  defp photo_path(account, identity) do
    ~p"/#{account.id}/avatars/#{identity.id}/#{Portal.Avatars.version(identity.avatar_etag)}"
  end

  test "a cold versioned photo checks permission and loads metadata in one read",
       %{conn: conn} = ctx do
    auth = authorize_conn(conn, ctx.admin)

    queries =
      Portal.RepoQueryHelpers.capture_queries(fn ->
        resp = get(auth, photo_path(ctx.account, ctx.identity))
        assert response(resp, 200) == png()
        assert get_resp_header(resp, "cache-control") == ["private, max-age=31536000, immutable"]
        assert get_resp_header(resp, "content-type") == ["image/png"]
        assert get_resp_header(resp, "x-content-type-options") == ["nosniff"]
      end)

    assert [query] = queries
    assert query =~ "portal_sessions"
    assert query =~ "external_identities"
  end

  test "a version is insufficient without a current admin session", %{conn: conn} = ctx do
    path = photo_path(ctx.account, ctx.identity)
    assert response(get(conn, path), 404) == ""
    auth = authorize_conn(conn, ctx.admin)
    Portal.Repo.update_all(Portal.Actor, set: [type: :account_user])
    assert response(get(auth, path), 404) == ""
  end

  test "a signed cookie stops working on session revocation", %{conn: conn} = ctx do
    auth = authorize_conn(conn, ctx.admin)
    Portal.Repo.delete_all(Portal.PortalSession)
    assert response(get(auth, photo_path(ctx.account, ctx.identity)), 404) == ""
  end

  test "rejects a disabled account", %{conn: conn} = ctx do
    auth = authorize_conn(conn, ctx.admin)
    Portal.Repo.update_all(Portal.Account, set: [is_disabled: true])
    assert response(get(auth, photo_path(ctx.account, ctx.identity)), 404) == ""
  end

  test "rejects a disabled provider", %{conn: conn} = ctx do
    auth = authorize_conn(conn, ctx.admin)
    Portal.Repo.update_all(Portal.EmailOTP.AuthProvider, set: [is_disabled: true])
    assert response(get(auth, photo_path(ctx.account, ctx.identity)), 404) == ""
  end

  test "rejects disabled actors and expired sessions", %{conn: conn} = ctx do
    auth = authorize_conn(conn, ctx.admin)
    path = photo_path(ctx.account, ctx.identity)
    Portal.Repo.update_all(Portal.Actor, set: [is_disabled: true])
    assert response(get(auth, path), 404) == ""
    Portal.Repo.update_all(Portal.Actor, set: [is_disabled: false])

    Portal.Repo.update_all(Portal.PortalSession,
      set: [expires_at: DateTime.add(DateTime.utc_now(), -60)]
    )

    assert response(get(auth, path), 404) == ""
  end

  test "rejects an identity in a different account even with a valid admin cookie",
       %{conn: conn} = ctx do
    other = account_fixture()
    auth = authorize_conn(conn, admin_actor_fixture(account: other))
    assert response(get(auth, photo_path(other, ctx.identity)), 404) == ""
    assert response(get(auth, photo_path(ctx.account, ctx.identity)), 404) == ""
  end

  test "rejects a stale version and removed photo", %{conn: conn} = ctx do
    auth = authorize_conn(conn, ctx.admin)
    path = photo_path(ctx.account, ctx.identity)
    assert response(get(auth, path <> "stale"), 404) == ""
    Portal.Repo.update_all(Portal.ExternalIdentity, set: [avatar_etag: nil])
    assert response(get(auth, path), 404) == ""
  end

  test "serves the photo with a content type taken from its bytes", %{conn: conn} = ctx do
    conn =
      conn |> authorize_conn(ctx.admin) |> get(~p"/#{ctx.account}/avatars/#{ctx.identity.id}")

    assert response(conn, 200) == png()
    assert get_resp_header(conn, "content-type") == ["image/png"]
    assert get_resp_header(conn, "x-content-type-options") == ["nosniff"]
    assert get_resp_header(conn, "cache-control") == ["private, max-age=31536000, immutable"]
  end

  test "returns 404 for a blob that is not an image", %{conn: conn} = ctx do
    put_blob(ctx.store, blob_name(ctx.identity), "<script>alert(1)</script>")

    conn =
      conn |> authorize_conn(ctx.admin) |> get(~p"/#{ctx.account}/avatars/#{ctx.identity.id}")

    assert response(conn, 404)
  end

  test "returns 404 for an identity without a photo", %{conn: conn} = ctx do
    Portal.Repo.update_all(Portal.ExternalIdentity, set: [avatar_etag: nil])

    conn =
      conn |> authorize_conn(ctx.admin) |> get(~p"/#{ctx.account}/avatars/#{ctx.identity.id}")

    assert response(conn, 404)
  end

  test "returns 404 for an identity of another account", %{conn: conn} = ctx do
    other_account = account_fixture()
    other_admin = admin_actor_fixture(account: other_account)

    conn =
      conn |> authorize_conn(other_admin) |> get(~p"/#{other_account}/avatars/#{ctx.identity.id}")

    assert response(conn, 404)
  end

  test "returns 404 for an invalid id", %{conn: conn} = ctx do
    conn = conn |> authorize_conn(ctx.admin) |> get(~p"/#{ctx.account}/avatars/not-a-uuid")

    assert response(conn, 404)
  end

  test "requires a signed-in admin", %{conn: conn} = ctx do
    conn = get(conn, ~p"/#{ctx.account}/avatars/#{ctx.identity.id}")

    assert redirected_to(conn) =~ ~p"/#{ctx.account}"
  end
end
