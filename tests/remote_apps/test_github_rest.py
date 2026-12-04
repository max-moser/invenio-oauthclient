# SPDX-FileCopyrightText: 2016-2018 CERN.
# SPDX-License-Identifier: MIT

"""Test case for the GitHub OAuth remote app (REST flow)."""

from collections import namedtuple
from urllib.parse import parse_qs, urlparse

from invenio_accounts.models import User
from invenio_base import invenio_url_for as url_for

from invenio_oauthclient.models import RemoteAccount, RemoteToken, UserIdentity


class MockGh:
    """Mock the ``github3`` API client."""

    def __init__(self, email):
        """Init."""
        self._email = email

    def emails(self):
        """Get emails."""
        Email = namedtuple("Email", "verified primary email")
        yield Email(verified=True, primary=True, email=self._email)

    def me(self):
        """Mock ``me``."""
        Me = namedtuple("Me", "id name login")
        return Me(id="githubuser", name="John", login="mynick")


def _get_github_client(app):
    return app.extensions["invenio-oauthclient"].clients["github"].client


def test_login(app, db):
    """Test github login."""
    client = app.test_client()

    resp = client.get(
        url_for("invenio_oauthclient_rest.login", remote_app="github", next="/someurl/")
    )
    assert resp.status_code == 302

    params = parse_qs(urlparse(resp.location).query)
    assert params["response_type"] == ["code"]
    assert params["scope"] == ["user,user:email"]
    assert params["redirect_uri"]
    assert params["client_id"]
    assert params["state"]


def test_authorized_signup_valid_user(app, db, users, mocker):
    """Test authorized callback with sign-up of a new user."""
    example_email = "info@inveniosoftware.org"

    MockLogin = mocker.patch("invenio_oauthclient.remote_apps.contrib.github.login")
    MockLogin.return_value = MockGh(email=example_email)

    # Mock the access token
    mocker.patch.object(
        _get_github_client(app),
        "authorize_access_token",
        return_value={
            "access_token": "test_access_token",
            "scope": "user,user:email",
            "token_type": "bearer",
        },
    )

    with app.test_client() as c:
        resp = c.get(url_for("invenio_oauthclient_rest.login", remote_app="github"))
        assert resp.status_code == 302

        resp = c.get(
            url_for(
                "invenio_oauthclient_rest.oauth_authorize",
                remote_app="github",
                code="test",
                state="test-state",
            )
        )
        assert resp.status_code == 302
        params = parse_qs(urlparse(resp.location).query)
        assert params["message"] == ["Successfully authorized."]
        assert params["code"] == ["200"]

        # Assert database state (Sign-up complete)
        user = User.query.filter_by(email=example_email).one()
        remote = RemoteAccount.query.filter_by(user_id=user.id).one()
        RemoteToken.query.filter_by(id_remote_account=remote.id).one()
        assert user.active

        # The user should be linked to the GitHub identity.
        assert (
            1
            == UserIdentity.query.filter_by(
                method="github", id_user=user.id, id="githubuser"
            ).count()
        )

        # Disconnect (set a password so it is not the only means of login).
        user.password = "plain-password"
        db.session.commit()

        user = User.query.filter_by(email=example_email).one()
        resp = c.get(
            url_for("invenio_oauthclient_rest.disconnect", remote_app="github")
        )
        assert resp.status_code == 302
        assert RemoteAccount.query.filter_by(user_id=user.id).count() == 0
        assert RemoteToken.query.count() == 0

        # Disconnect again should fail because it's the only means of login.
        MockLogin = mocker.patch("invenio_oauthclient.remote_apps.contrib.github.login")
        MockLogin.return_value = MockGh(email=example_email)

        c.get(url_for("invenio_oauthclient_rest.login", remote_app="github"))

        # Mock the access token
        mocker.patch.object(
            _get_github_client(app),
            "authorize_access_token",
            return_value={
                "access_token": "test_access_token",
                "scope": "user,user:email",
                "token_type": "bearer",
            },
        )

        resp = c.get(
            url_for(
                "invenio_oauthclient_rest.oauth_authorize",
                remote_app="github",
                code="test",
                state="test-state",
            )
        )
        assert resp.status_code == 302


def test_authorized_signup_username_already_exists(app, db, users, mocker):
    """Test authorized callback where the username already exists."""
    example_email = "another@email.it"
    MockLogin = mocker.patch("invenio_oauthclient.remote_apps.contrib.github.login")
    MockLogin.return_value = MockGh(email=example_email)

    # Check if the username from the mock GitHub provider is already taken
    assert "mynick" in [u.username for u in User.query.all()]

    # Mock the access token
    mocker.patch.object(
        _get_github_client(app),
        "authorize_access_token",
        return_value={
            "access_token": "test_access_token",
            "scope": "user,user:email",
            "token_type": "bearer",
        },
    )

    with app.test_client() as c:
        c.get(url_for("invenio_oauthclient_rest.login", remote_app="github"))
        resp = c.get(
            url_for(
                "invenio_oauthclient_rest.oauth_authorize",
                remote_app="github",
                code="test",
                state="test-state",
            )
        )
        # The registered username "mynick" is taken, so the user must
        # complete the signup form.
        assert resp.status_code == 302
        assert urlparse(resp.location).path == "/api/oauth/signup/github"


def test_authorized_reject(app, db):
    """Test a rejected request."""
    with app.test_client() as c:
        c.get(url_for("invenio_oauthclient_rest.login", remote_app="github"))
        resp = c.get(
            url_for(
                "invenio_oauthclient_rest.oauth_authorize",
                remote_app="github",
                error="access_denied",
                error_description="User denied access",
                state="test-state",
            )
        )
        # Authlib raises on the error parameter, so we redirect to "/".
        assert resp.status_code == 302
        assert resp.location == "/"
