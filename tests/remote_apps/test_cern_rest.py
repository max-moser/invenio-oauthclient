# SPDX-FileCopyrightText: 2016-2018 CERN.
# SPDX-License-Identifier: MIT

"""Test case for the legacy CERN remote app (REST flow)."""

import json
import os
from urllib.parse import parse_qs, urlparse

from invenio_accounts.models import User
from invenio_base import invenio_url_for as url_for

from invenio_oauthclient.models import RemoteAccount, RemoteToken, UserIdentity


def _resource_response():
    """Load the sample CERN resource API response."""
    file_path = os.path.join(
        os.path.dirname(__file__), "../data/oauth_response_content.json"
    )
    with open(file_path) as response_file:
        return json.load(response_file)


def _mock_cern(mocker, app, resource_data):
    """Mock the CERN client token exchange and the resource API endpoint."""
    client = app.extensions["invenio-oauthclient"].clients["cern"].client
    mocker.patch.object(
        client,
        "authorize_access_token",
        return_value={
            "access_token": "test_access_token",
            "scope": "Name Email Bio Groups",
            "token_type": "bearer",
        },
    )
    client.get = mocker.MagicMock()
    client.get.return_value.json.return_value = resource_data


def test_login(app, db):
    """Test CERN login."""
    client = app.test_client()

    resp = client.get(
        url_for("invenio_oauthclient_rest.login", remote_app="cern", next="/someurl/")
    )
    assert resp.status_code == 302

    params = parse_qs(urlparse(resp.location).query)
    assert params["response_type"] == ["code"]
    assert params["scope"] == ["Name Email Bio Groups"]
    assert params["redirect_uri"]
    assert params["client_id"]
    assert params["state"]


def test_authorized_signup(app, db, mocker):
    """Test authorized callback with sign-up of a new user."""
    example_email = "test.account@cern.ch"

    with app.test_client() as c:
        c.get(url_for("invenio_oauthclient_rest.login", remote_app="cern", next="/ok/"))
        _mock_cern(mocker, app, _resource_response())

        resp = c.get(
            url_for(
                "invenio_oauthclient_rest.oauth_authorize",
                remote_app="cern",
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
        # CERN uses ``auto_confirm`` by default, so the user is confirmed.
        assert user.confirmed_at
        assert (
            1
            == UserIdentity.query.filter_by(
                method="cern", id_user=user.id, id="123456"
            ).count()
        )


def test_authorized_reject(app, db):
    """Test a rejected request (the user denied access)."""
    with app.test_client() as c:
        c.get(url_for("invenio_oauthclient_rest.login", remote_app="cern"))
        resp = c.get(
            url_for(
                "invenio_oauthclient_rest.oauth_authorize",
                remote_app="cern",
                error="access_denied",
                error_description="User denied access",
                state="test-state",
            )
        )
        assert resp.status_code == 302
        assert resp.location == "/"


def test_authorized_not_allowed_account(app, db, mocker):
    """Test that a CERN account with a disallowed identity class is rejected."""
    with app.test_client() as c:
        c.get(url_for("invenio_oauthclient_rest.login", remote_app="cern"))

        resource_data = _resource_response()
        # Replace the allowed identity class with a disallowed one.
        resource_data = [
            item
            for item in resource_data
            if item["Type"] != "http://schemas.xmlsoap.org/claims/IdentityClass"
        ] + [
            {
                "Type": "http://schemas.xmlsoap.org/claims/IdentityClass",
                "Value": "CERN External",
            },
        ]
        _mock_cern(mocker, app, resource_data)

        resp = c.get(
            url_for(
                "invenio_oauthclient_rest.oauth_authorize",
                remote_app="cern",
                code="test",
                state="test-state",
            )
        )
        assert resp.status_code == 302
        assert resp.location == "/"
