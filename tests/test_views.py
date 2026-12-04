# SPDX-FileCopyrightText: 2015-2025 CERN.
# SPDX-FileCopyrightText: 2024-2025 Graz University of Technology.
# SPDX-License-Identifier: MIT

"""Test case for views."""

from urllib.parse import parse_qs, urlparse

import pytest
from invenio_accounts.testutils import login_user_via_session
from invenio_base import invenio_url_for as url_for

from invenio_oauthclient.models import RemoteAccount, RemoteToken, UserIdentity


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
    with app.test_client() as client:
        # Test redirect
        resp = client.get(
            url_for(
                "invenio_oauthclient.login",
                remote_app="test",
                next="http://inveniosoftware.org",
            )
        )
        assert resp.status_code == 302

        # Verify parameters
        params = parse_qs(urlparse(resp.location).query)
        assert params["response_type"] == ["code"]
        assert params["client_id"] == ["test_key_changeme"]
        assert params["redirect_uri"]

        # Assert redirect uri does not have any parameters.
        params = parse_qs(urlparse(params["redirect_uri"][0]).query)
        assert params == {}

        # The ``next`` parameter is stored in the session.
        with client.session_transaction() as sess:
            # absolute, non-trusted host -> None
            assert sess["oauth_token_test_next_url"] is None

        # Local redirects are kept.
        local_urls = ["/", "/search", "/search?page=1&q=taxonomy"]
        for url in local_urls:
            resp = client.get(
                url_for("invenio_oauthclient.login", remote_app="test", next=url)
            )
            assert resp.status_code == 302
            with client.session_transaction() as sess:
                assert sess["oauth_token_test_next_url"] == url

        # Absolute redirects are allowed only if the host is trusted.
        app.config.update({"TRUSTED_HOSTS": ["localhost", "inveniosoftware.org"]})
        test_url = "http://inveniosoftware.org/test"
        resp = client.get(
            url_for("invenio_oauthclient.login", remote_app="test", next=test_url)
        )
        assert resp.status_code == 302
        with client.session_transaction() as sess:
            assert sess["oauth_token_test_next_url"] == test_url


def test_login(app, db):
    """Test login."""
    with app.test_client() as client:
        # Test redirect
        resp = client.get(
            url_for("invenio_oauthclient.login", remote_app="test", next="/")
        )
        assert resp.status_code == 302

        params = parse_qs(urlparse(resp.location).query)
        assert params["response_type"] == ["code"]
        assert params["client_id"] == ["test_key_changeme"]
        assert params["redirect_uri"]
        assert params["state"]

        # Invalid remote -> 404
        resp = client.get(url_for("invenio_oauthclient.login", remote_app="invalid"))
        assert resp.status_code == 404

        # Hidden remote is still registered -> 302 redirect to the provider.
        resp = client.get(
            url_for("invenio_oauthclient.login", remote_app="hidden", next="/")
        )
        assert resp.status_code == 302


def test_authorized(app, db, mocker):
    """Test the authorized callback creates a new user and logs them in."""
    with app.test_client() as client:
        # Start the login flow.
        resp = client.get(
            url_for("invenio_oauthclient.login", remote_app="test", next="/ok/")
        )
        assert resp.status_code == 302

        # Mock the token exchange.
        mock_response(
            mocker,
            app,
            "test",
            {
                "access_token": "test_access_token",
                "scope": "",
                "token_type": "bearer",
                "userinfo": {
                    "email": "info@inveniosoftware.org",
                    "sub": "github-user",
                },
            },
        )

        # Imitate that the user authorized the request.
        resp = client.get(
            url_for(
                "invenio_oauthclient.oauth_authorize",
                remote_app="test",
                code="test",
                state="test-state",
            )
        )
        assert resp.status_code == 302
        assert resp.location == "/ok/"

        # User should have been registered and linked.
        from invenio_accounts.models import User

        user = User.query.filter_by(email="info@inveniosoftware.org").one()
        remote = RemoteAccount.query.filter_by(user_id=user.id).one()
        RemoteToken.query.filter_by(id_remote_account=remote.id).one()
        assert remote.client_id == "test_key_changeme"
        assert (
            UserIdentity.query.filter_by(
                method="test", id_user=user.id, id="github-user"
            ).count()
            == 1
        )


def test_no_remote_app(app, db):
    """Test no remote app."""
    with app.test_client() as client:
        resp = client.get(
            url_for("invenio_oauthclient.oauth_authorize", remote_app="invalid")
        )
        assert resp.status_code == 404

        resp = client.get(
            url_for("invenio_oauthclient.disconnect", remote_app="invalid")
        )
        assert resp.status_code == 404

        resp = client.get(url_for("invenio_oauthclient.register", remote_app="invalid"))
        assert resp.status_code == 404


@pytest.mark.skip
def test_settings_view(app, db):
    """Test settings view."""
    datastore = app.extensions["invenio-accounts"].datastore

    with app.app_context(), app.test_client() as client:
        user = datastore.find_user(email="existing@inveniosoftware.org")
        RemoteAccount.create(user.get_id(), "test_key_changeme", None)
        login_user_via_session(client, user=user)

        # Unauthenticated users are redirected to the login page.
        resp = client.get(
            url_for("invenio_oauthclient_settings.index"), follow_redirects=False
        )
        assert resp.status_code in (302, 401)

        # Make a fake login.
        client.get("/foo_login", follow_redirects=True)

        resp = client.get(
            url_for("invenio_oauthclient_settings.index"), follow_redirects=True
        )
        assert resp.status_code == 200
        assert b"MyLinkedTestAccount" in resp.data
        assert url_for(
            "invenio_oauthclient.disconnect", remote_app="test"
        ) in resp.data.decode("utf-8")
        assert url_for(
            "invenio_oauthclient.login", remote_app="full"
        ) in resp.data.decode("utf-8")
        assert url_for(
            "invenio_oauthclient.login", remote_app="test_invalid"
        ) in resp.data.decode("utf-8")


@pytest.mark.skip
def test_disconnect(app, db):
    """Test disconnecting a linked account."""
    datastore = app.extensions["invenio-accounts"].datastore

    with app.app_context(), app.test_client() as client:
        user = datastore.find_user(email="existing@inveniosoftware.org")
        RemoteAccount.create(user.get_id(), "test_key_changeme", None)
        login_user_via_session(client, user=user)

        resp = client.get(
            url_for("invenio_oauthclient.disconnect", remote_app="test"),
            follow_redirects=False,
        )
        assert resp.status_code == 302
        assert resp.location == url_for("invenio_oauthclient_settings.index")
        assert RemoteAccount.get(user.id, "test_key_changeme") is None


def test_authorized_links_existing_user_email(app, db, mocker):
    """An existing user with the same email is linked, not duplicated."""
    with app.test_client() as client:
        client.get(url_for("invenio_oauthclient.login", remote_app="test", next="/ok/"))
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
                    "sub": "github-user",
                },
            },
        )

        resp = client.get(
            url_for(
                "invenio_oauthclient.oauth_authorize",
                remote_app="test",
                code="test",
                state="test-state",
            )
        )
        assert resp.status_code == 302
        assert resp.location == "/ok/"

        from invenio_accounts.models import User

        # No duplicate user is created; the existing one is linked.
        users = User.query.filter_by(email="existing@inveniosoftware.org").all()
        assert len(users) == 1
        user = users[0]
        assert RemoteAccount.get(user.id, "test_key_changeme") is not None
        assert RemoteToken.get(user.id, "test_key_changeme") is not None
        assert (
            UserIdentity.query.filter_by(
                method="test", id_user=user.id, id="github-user"
            ).count()
            == 1
        )


def test_link_only_requires_login(app, db):
    """Link-only remote apps require an already-authenticated user."""
    login_view = app.login_manager.login_view
    assert login_view

    with app.test_client() as client:
        resp = client.get(url_for("invenio_oauthclient.login", remote_app="link_only"))
        assert resp.status_code == 302
        assert resp.location == url_for(login_view)


def test_auto_redirect_login(app, db):
    """The ``/oauth/login`` endpoint auto-redirects when only one provider is set."""
    oauthclient = app.extensions["invenio-oauthclient"]

    # Leave exactly one visible, non-link-only remote app.
    for name, remote in list(oauthclient.clients.items()):
        remote._hidden = name != "test"

    app.config.update(
        ACCOUNTS_LOCAL_LOGIN_ENABLED=False,
        OAUTHCLIENT_AUTO_REDIRECT_TO_EXTERNAL_LOGIN=True,
    )

    with app.test_client() as client:
        resp = client.get(url_for("invenio_oauthclient.auto_redirect_login"))
        assert resp.status_code == 302
        assert resp.location == url_for("invenio_oauthclient.login", remote_app="test")
