# SPDX-FileCopyrightText: 2015-2025 CERN.
# SPDX-FileCopyrightText: 2024-2025 Graz University of Technology.
# SPDX-License-Identifier: MIT

"""Test case for REST views."""

from urllib.parse import parse_qs, urlparse

from invenio_accounts.models import User, UserIdentity
from invenio_accounts.testutils import login_user_via_session
from invenio_base import invenio_url_for

from invenio_oauthclient.models import RemoteAccount, RemoteToken


def _get_api_app(app):
    """Get the API app from the combined app."""
    return app.wsgi_app.mounts["/api"]


def url_for_api(*args, **kwargs):
    """Get the URL for the API endpoint without the ``/api`` prefix.

    This helps with a situation that we have because we're generally using
    the combined app in the tests, but we're only testing the API app here
    (which doesn't know about its ``/api`` prefix) with some login hacks
    tied to the client.
    """
    if (url := invenio_url_for(*args, **kwargs)).startswith("/api"):
        url = url[4:]

    return url


def mock_response(mocker, app, remote_app="test", data=None):
    """Mock ``authorize_access_token`` on the registered Authlib client."""
    client = app.extensions["invenio-oauthclient"].clients[remote_app].client
    fallback = {
        "access_token": "test_access_token",
        "scope": "",
        "token_type": "bearer",
    }

    mocker.patch.object(
        client,
        "authorize_access_token",
        return_value=data or fallback,
    )


def test_redirect_uri(app, db):
    """Test redirect uri."""
    app = _get_api_app(app)
    with app.test_client() as client:
        resp = client.get(
            url_for_api(
                "invenio_oauthclient_rest.login",
                remote_app="test",
                next="http://inveniosoftware.org",
            )
        )
        assert resp.status_code == 302

        params = parse_qs(urlparse(resp.location).query)
        assert params["response_type"] == ["code"]
        assert params["client_id"] == ["test_key_changeme"]
        assert params["redirect_uri"]

        # Assert redirect uri does not have any parameters.
        params = parse_qs(urlparse(params["redirect_uri"][0]).query)
        assert params == {}


def test_login(app, db):
    """Test login."""
    app = _get_api_app(app)
    with app.test_client() as client:
        resp = client.get(
            url_for_api("invenio_oauthclient_rest.login", remote_app="test", next="/")
        )
        assert resp.status_code == 302

        params = parse_qs(urlparse(resp.location).query)
        assert params["response_type"] == ["code"]
        assert params["client_id"] == ["test_key_changeme"]
        assert params["redirect_uri"]
        assert params["state"]

        # Invalid remote -> 404
        resp = client.get(
            url_for_api("invenio_oauthclient_rest.login", remote_app="invalid")
        )
        assert resp.status_code == 404


def test_authorized(app, db, mocker):
    """Test the authorized callback creates a new user and redirects."""
    app = _get_api_app(app)
    mock_response(
        mocker,
        app,
        "test",
        {
            "access_token": "test_access_token",
            "scope": "",
            "token_type": "bearer",
            "userinfo": {
                "email": "rest@inveniosoftware.org",
                "sub": "github-user",
            },
        },
    )

    with app.test_client() as client:
        client.get(
            url_for_api(
                "invenio_oauthclient_rest.login", remote_app="test", next="/ok/"
            )
        )

        resp = client.get(
            url_for_api(
                "invenio_oauthclient_rest.oauth_authorize",
                remote_app="test",
                code="test",
                state="test-state",
            )
        )
        assert resp.status_code == 302

        params = parse_qs(urlparse(resp.location).query)
        assert params["message"] == ["Successfully authorized."]
        assert params["code"] == ["200"]
        assert params["next_url"] == ["/ok/"]

        # User should have been registered and linked.
        user = User.query.filter_by(email="rest@inveniosoftware.org").one()
        remote = RemoteAccount.query.filter_by(user_id=user.id).one()
        RemoteToken.query.filter_by(id_remote_account=remote.id).one()
        assert remote.client_id == "test_key_changeme"


def test_no_remote_app(app, db):
    """Test no remote app."""
    app = _get_api_app(app)
    with app.test_client() as client:
        resp = client.get(
            url_for_api(
                "invenio_oauthclient_rest.oauth_authorize", remote_app="invalid"
            )
        )
        assert resp.status_code == 404

        resp = client.get(
            url_for_api("invenio_oauthclient_rest.disconnect", remote_app="invalid")
        )
        assert resp.status_code == 404

        resp = client.get(
            url_for_api("invenio_oauthclient_rest.register", remote_app="invalid")
        )
        assert resp.status_code == 404


def test_disconnect(app, db, users):
    """Test disconnecting a linked account through the REST endpoint."""
    app = _get_api_app(app)
    datastore = app.extensions["invenio-accounts"].datastore

    with app.app_context(), app.test_client() as client:
        user = datastore.find_user(email="existing@inveniosoftware.org")
        assert user is not None

        RemoteAccount.create(user.get_id(), "test_key_changeme", None)
        login_user_via_session(client, user=user)

        resp = client.get(
            url_for_api("invenio_oauthclient_rest.disconnect", remote_app="test")
        )
        assert resp.status_code == 302

        params = parse_qs(urlparse(resp.location).query)
        assert params["message"] == ["Successfully disconnected"]
        assert params["code"] == ["200"]
        assert RemoteAccount.get(user.id, "test_key_changeme") is None


def test_authorized_links_existing_user_email(app, db, users, mocker):
    """An existing user with the same email is linked, not duplicated."""
    app = _get_api_app(app)
    mock_response(
        mocker,
        app,
        "test",
        {
            "access_token": "test_access_token",
            "scope": "",
            "token_type": "bearer",
            "userinfo": {
                "email": "existing@inveniosoftware.org",
                "sub": "rest-link-user",
            },
        },
    )

    with app.test_client() as client:
        client.get(
            url_for_api(
                "invenio_oauthclient_rest.login", remote_app="test", next="/ok/"
            )
        )
        resp = client.get(
            url_for_api(
                "invenio_oauthclient_rest.oauth_authorize",
                remote_app="test",
                code="test",
                state="test-state",
            )
        )
        assert resp.status_code == 302
        params = parse_qs(urlparse(resp.location).query)
        assert params["message"] == ["Successfully authorized."]
        assert params["code"] == ["200"]
        assert params["next_url"] == ["/ok/"]

        # No duplicate user is created; the existing one is linked.
        users = User.query.filter_by(email="existing@inveniosoftware.org").all()
        assert len(users) == 1
        user = users[0]
        assert RemoteAccount.get(user.id, "test_key_changeme") is not None
        assert RemoteToken.get(user.id, "test_key_changeme") is not None

        assert (
            UserIdentity.query.filter_by(
                method="test", id_user=user.id, id="rest-link-user"
            ).count()
            == 1
        )


def test_authorized_update_user_info(app, db, mocker):
    """The ``update_user_info`` hook runs on each successful login."""
    app = _get_api_app(app)
    remote = app.extensions["invenio-oauthclient"].clients["test"]
    mock_response(
        mocker,
        app,
        "test",
        {
            "access_token": "test_access_token",
            "scope": "",
            "token_type": "bearer",
            "userinfo": {
                "email": "refresh@inveniosoftware.org",
                "sub": "refresh-user",
            },
        },
    )

    with app.test_client() as client:
        client.get(
            url_for_api(
                "invenio_oauthclient_rest.login", remote_app="test", next="/ok/"
            )
        )

        update_user_info = mocker.patch.object(remote, "update_user_info")
        resp = client.get(
            url_for_api(
                "invenio_oauthclient_rest.oauth_authorize",
                remote_app="test",
                code="test",
                state="test-state",
            )
        )

        assert resp.status_code == 302
        update_user_info.assert_called_once()

        # The hook receives the logged-in user and the access token.
        args, _ = update_user_info.call_args
        assert isinstance(args[0], User)
        assert args[2] == "test_access_token"
        assert User.query.filter_by(email="refresh@inveniosoftware.org").count() == 1
