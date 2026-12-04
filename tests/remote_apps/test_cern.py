# SPDX-FileCopyrightText: 2016-2018 CERN.
# SPDX-License-Identifier: MIT

"""Test case for the legacy CERN remote app (OAuth2)."""

import json
import os

import pytest

from invenio_oauthclient.data import UserInfo
from invenio_oauthclient.errors import OAuthCERNRejectedAccountError
from invenio_oauthclient.remote_apps.contrib import CernRemoteApp, CernSandboxRemoteApp


def _resource_response():
    """Load the sample CERN resource API response."""
    file_path = os.path.join(
        os.path.dirname(__file__), "../data/oauth_response_content.json"
    )
    with open(file_path) as response_file:
        return json.load(response_file)


def _normalize(response):
    """Normalize the raw CERN resource API response into a dictionary."""
    result = {}
    for item in response:
        key = item["Type"].replace("http://schemas.xmlsoap.org/claims/", "")
        result.setdefault(key, [])
        result[key].append(item["Value"])
    return result


def _remote_app(**kwargs):
    """Build a legacy CERN remote app for testing."""
    return CernRemoteApp(client_id="cern_key", client_secret="cern_secret", **kwargs)


def test_defaults():
    """Test the default provider configuration."""
    app = _remote_app()
    assert app.name == "cern"
    assert app.client_id == "cern_key"
    assert app.scope == "Name Email Bio Groups"
    assert app.title == "CERN"
    assert app.allowed_identity_classes == ["CERN Registered", "CERN Shared"]
    assert app.resource_api_url == "https://oauthresource.web.cern.ch/api/Me"
    assert app.logout_url == "https://login.cern.ch/adfs/ls/?wa=wsignout1.0"


def test_sandbox_defaults():
    """Test the CERN sandbox provider configuration."""
    app = CernSandboxRemoteApp(client_id="cern_key", client_secret="cern_secret")
    assert app.name == "cern-sandbox"
    assert app.server_metadata["authorize_url"] == (
        "https://test-oauth.web.cern.ch/OAuth/Authorize"
    )
    assert app.server_metadata["access_token_url"] == (
        "https://test-oauth.web.cern.ch/OAuth/Token"
    )


def test_parse_user_info(app, db):
    """Test ``parse_user_info`` builds the user info from the resource API."""
    app = _remote_app()
    user_info = app.parse_user_info({}, _normalize(_resource_response()))

    assert isinstance(user_info, UserInfo)
    assert user_info.external_id == "123456"  # from ``uidNumber``
    assert user_info.external_method == "cern"
    assert user_info.user["email"] == "test.account@cern.ch"
    assert user_info.user["profile"]["username"] == "taccount"
    assert user_info.user["profile"]["full_name"] == "Test Account"
    assert user_info.extra_data == {
        "external_id": "123456",
        "person_id": "234567",
        "identity_class": "CERN Registered",
        "department": "IT/CDA",
    }


def test_parse_user_info_not_allowed(app, db):
    """Test ``parse_user_info`` rejects a disallowed identity class."""
    app = _remote_app()
    data = _normalize(_resource_response())
    data["IdentityClass"] = ["CERN External"]

    with pytest.raises(OAuthCERNRejectedAccountError):
        app.parse_user_info({}, data)


def test_parse_user_info_missing_identity_class(app, db):
    """Test ``parse_user_info`` rejects a response without an identity class."""
    app = _remote_app()
    data = _normalize(_resource_response())
    del data["IdentityClass"]

    with pytest.raises(OAuthCERNRejectedAccountError):
        app.parse_user_info({}, data)


def test_get_resource_api_dict(app, db, mocker):
    """Test ``_get_resource_api_dict`` normalizes the resource API response."""
    app = _remote_app()
    app.client = mocker.MagicMock()
    app.client.get.return_value.json.return_value = _resource_response()

    data = app._get_resource_api_dict()

    assert data["EmailAddress"] == ["test.account@cern.ch"]
    assert data["IdentityClass"] == ["CERN Registered"]
    assert data["Group"] == ["Group1", "Group2", "Group3", "Group4", "Group5"]


def test_get_more_user_info(app, db, mocker):
    """Test ``get_more_user_info`` fetches and caches the resource dictionary."""
    app = _remote_app()
    app.client = mocker.MagicMock()
    app.client.token = {"access_token": "AT"}
    app.client.get.return_value.json.return_value = _resource_response()

    info = app.get_more_user_info("AT")

    assert info["EmailAddress"] == ["test.account@cern.ch"]
    assert info["IdentityClass"] == ["CERN Registered"]
    # The resource data should be cached on the client token.
    assert app.client.token[app.token_resource_key]["EmailAddress"] == [
        "test.account@cern.ch"
    ]


def test_get_groups(app, db, mocker):
    """Test ``get_groups`` maps the CERN groups to unmanaged groups."""
    app = _remote_app()
    app.client = mocker.MagicMock()
    app.client.token = {"access_token": "AT"}
    app.client.get.return_value.json.return_value = _resource_response()

    groups = app.get_groups(UserInfo({}, "123456", "cern"), "AT")

    assert [group.name for group in groups] == [
        "Group1",
        "Group2",
        "Group3",
        "Group4",
        "Group5",
    ]
    assert all(group.id.startswith("cern:") for group in groups)


def test_fetch_groups_hides_configured_groups(app, db):
    """Test ``_fetch_groups`` filters hidden groups and hidden regexes."""
    app = _remote_app()
    groups = app._fetch_groups(
        ["Group1", "CERN Users", "Users by Letter A", "building-1", "Group5"]
    )

    # ``CERN Users`` is in the hidden list; ``Users by Letter A`` and
    # ``building-1`` match the hidden regexes.
    assert groups == ["Group1", "Group5"]
