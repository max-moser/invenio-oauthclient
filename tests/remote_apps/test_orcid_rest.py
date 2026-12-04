# SPDX-FileCopyrightText: 2015-2018 CERN.
# SPDX-License-Identifier: MIT

"""Test case for the ORCID OAuth remote app (REST flow)."""

from urllib.parse import parse_qs, urlparse

from invenio_base import invenio_url_for as url_for


def _mock_token(mocker, app, remote="orcid", data=None):
    """Mock ``authorize_access_token`` on the registered Authlib client."""
    client = app.extensions["invenio-oauthclient"].clients[remote].client

    mocker.patch.object(
        client,
        "authorize_access_token",
        return_value=data
        or {
            "access_token": "test_access_token",
            "scope": "openid",
            "token_type": "bearer",
            "userinfo": {
                "sub": "0000-0002-1825-0097",
                "name": "Josiah Carberry",
                "email": "orcidtest@inveniosoftware.org",
            },
        },
    )


def test_login(app):
    """Test ORCID login."""
    client = app.test_client()

    resp = client.get(
        url_for("invenio_oauthclient_rest.login", remote_app="orcid", next="/someurl/")
    )
    assert resp.status_code == 302

    params = parse_qs(urlparse(resp.location).query)
    assert params["response_type"] == ["code"]
    assert params["scope"] == ["openid"]
    assert params["redirect_uri"]
    assert params["client_id"]
    assert params["state"]


def test_authorized_signup(app, mocker):
    """Test authorized callback with sign-up of a new user."""
    with app.test_client() as c:
        c.get(
            url_for("invenio_oauthclient_rest.login", remote_app="orcid", next="/ok/")
        )
        _mock_token(mocker, app)

        resp = c.get(
            url_for(
                "invenio_oauthclient_rest.oauth_authorize",
                remote_app="orcid",
                code="test",
                state="test-state",
            )
        )

        # The ORCID remote app doesn't provide a username, so the user is expected
        # to be redirected to the registration
        assert resp.status_code == 302
        params = parse_qs(urlparse(resp.location).query)
        assert urlparse(resp.location).path == "/api/oauth/signup/orcid"
        assert not params


def test_authorized_reject(app):
    """Test a rejected request."""
    with app.test_client() as c:
        c.get(url_for("invenio_oauthclient_rest.login", remote_app="orcid"))
        resp = c.get(
            url_for(
                "invenio_oauthclient_rest.oauth_authorize",
                remote_app="orcid",
                error="access_denied",
                error_description="User denied access",
                state="test-state",
            )
        )
        assert resp.status_code == 302
        assert resp.location == "/"


def test_not_authenticated(app):
    """Test disconnect when user is not authenticated."""
    with app.test_client() as client:
        resp = client.get(
            url_for("invenio_oauthclient_rest.disconnect", remote_app="orcid")
        )
        assert resp.status_code == 302
