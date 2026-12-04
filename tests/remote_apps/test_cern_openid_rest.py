# SPDX-FileCopyrightText: 2016-2023 CERN.
# SPDX-License-Identifier: MIT

"""Test case for the CERN OpenID OAuth remote app (REST flow)."""

from urllib.parse import parse_qs, urlparse

from invenio_accounts.models import User
from invenio_base import invenio_url_for as url_for

from invenio_oauthclient.models import RemoteAccount, RemoteToken, UserIdentity


def _mock_cern(mocker, app, userinfo, userinfo_response):
    """Mock the CERN OIDC client token exchange and userinfo endpoint."""
    client = app.extensions["invenio-oauthclient"].clients["cern_openid"].client
    mocker.patch.object(
        client,
        "authorize_access_token",
        return_value={
            "access_token": "test_access_token",
            "scope": "openid profile email",
            "token_type": "bearer",
            "userinfo": userinfo,
        },
    )
    mocker.patch.object(client, "userinfo", return_value=userinfo_response)


def test_login(app, db):
    """Test CERN login."""
    client = app.test_client()

    resp = client.get(
        url_for(
            "invenio_oauthclient_rest.login", remote_app="cern_openid", next="/someurl/"
        )
    )
    assert resp.status_code == 302

    params = parse_qs(urlparse(resp.location).query)
    assert params["response_type"] == ["code"]
    assert params["scope"] == ["openid profile email"]
    assert params["redirect_uri"]
    assert params["client_id"]
    assert params["state"]


def test_authorized_signup(app, db, mocker):
    """Test authorized callback with sign-up of a new user."""
    example_email = "john.doe@cern.ch"

    with app.test_client() as c:
        c.get(
            url_for(
                "invenio_oauthclient_rest.login", remote_app="cern_openid", next="/ok/"
            )
        )

        _mock_cern(
            mocker,
            app,
            {
                "email": example_email,
                "cern_upn": "jdoe",
                "preferred_username": "jdoe",
                "name": "John Doe",
                "cern_roles": ["cern_user"],
            },
            {"cern_roles": ["cern_user"]},
        )

        resp = c.get(
            url_for(
                "invenio_oauthclient_rest.oauth_authorize",
                remote_app="cern_openid",
                code="test",
                state="test-state",
            )
        )
        assert resp.status_code == 302
        params = parse_qs(urlparse(resp.location).query)
        assert params["message"] == ["Successfully authorized."]
        assert params["code"] == ["200"]
        assert params["next_url"] == ["/ok/"]

        # The CERN email is lowercased before registration.
        user = User.query.filter_by(email=example_email).one()
        remote = RemoteAccount.query.filter_by(user_id=user.id).one()
        RemoteToken.query.filter_by(id_remote_account=remote.id).one()
        assert user.active
        # CERN uses ``auto_confirm``, so the user is confirmed.
        assert user.confirmed_at
        assert (
            1
            == UserIdentity.query.filter_by(
                method="cern_openid", id_user=user.id, id="jdoe"
            ).count()
        )


def test_authorized_reject(app, db):
    """Test a rejected request (the user denied access)."""
    with app.test_client() as c:
        c.get(url_for("invenio_oauthclient_rest.login", remote_app="cern_openid"))
        resp = c.get(
            url_for(
                "invenio_oauthclient_rest.oauth_authorize",
                remote_app="cern_openid",
                error="access_denied",
                error_description="User denied access",
                state="test-state",
            )
        )
        assert resp.status_code == 302
        assert resp.location == "/"


def test_authorized_not_allowed_account(app, db, mocker):
    """Test that a CERN account without allowed roles is rejected."""
    with app.test_client() as c:
        c.get(url_for("invenio_oauthclient_rest.login", remote_app="cern_openid"))

        _mock_cern(
            mocker,
            app,
            {
                "email": "jane.doe@cern.ch",
                "cern_upn": "jdoe",
                "preferred_username": "jdoe",
                "name": "Jane Doe",
                "cern_roles": ["some_other_role"],
            },
            {"cern_roles": ["some_other_role"]},
        )

        resp = c.get(
            url_for(
                "invenio_oauthclient_rest.oauth_authorize",
                remote_app="cern_openid",
                code="test",
                state="test-state",
            )
        )
        assert resp.status_code == 302
        assert resp.location == "/"
