# SPDX-FileCopyrightText: 2016-2025 CERN.
# SPDX-License-Identifier: MIT

"""Test case for the CERN OpenID Connect remote app."""

import pytest

from invenio_oauthclient.data import UserInfo
from invenio_oauthclient.errors import OAuthCERNRejectedAccountError
from invenio_oauthclient.remote_apps.contrib import CernOpenIDRemoteApp


def _cern_remote_app(**kwargs):
    """Build a CERN OpenID remote app for testing."""
    return CernOpenIDRemoteApp(
        client_id="cern_key", client_secret="cern_secret", **kwargs
    )


def test_defaults():
    """Test the default provider configuration."""
    remote_app = _cern_remote_app()
    assert remote_app.name == "cern_openid"
    assert remote_app.client_id == "cern_key"
    assert remote_app.scope == "openid profile email"
    assert remote_app.title == "CERN"
    assert remote_app.allowed_roles == ["cern_user"]
    assert remote_app.signup_options == {
        "auto_confirm": True,
        "send_register_msg": False,
    }
    assert remote_app.server_metadata_url == (
        "https://auth.cern.ch/auth/realms/cern/.well-known/openid-configuration"
    )


def test_parse_user_info(app, db):
    """Test ``parse_user_info`` builds the user info from the claims."""
    remote_app = _cern_remote_app()
    user_info = remote_app.parse_user_info(
        {
            "email": "jdoe@cern.ch",
            "cern_upn": "jdoe",
            "preferred_username": "jdoe",
            "name": "Jane Doe",
            "cern_roles": ["cern_user"],
        },
        {},
    )

    assert isinstance(user_info, UserInfo)
    assert user_info.external_id == "jdoe"
    assert user_info.external_method == "cern_openid"
    assert user_info.user["email"] == "jdoe@cern.ch"
    assert user_info.user["profile"]["username"] == "jdoe"
    assert user_info.extra_data == {"external_id": "jdoe", "person_id": None}


def test_parse_user_info_rejects_missing_roles(app, db):
    """Test ``parse_user_info`` rejects a request without ``cern_roles``."""
    remote_app = _cern_remote_app()
    with pytest.raises(OAuthCERNRejectedAccountError):
        remote_app.parse_user_info(
            {"email": "jdoe@cern.ch", "preferred_username": "jdoe", "name": "Jane Doe"},
            {},
        )


def test_parse_user_info_rejects_disallowed_roles(app, db):
    """Test ``parse_user_info`` rejects a request with non-allowed roles."""
    remote_app = _cern_remote_app()
    with pytest.raises(OAuthCERNRejectedAccountError):
        remote_app.parse_user_info(
            {
                "email": "jdoe@cern.ch",
                "cern_upn": "jdoe",
                "preferred_username": "jdoe",
                "name": "Jane Doe",
                "cern_roles": ["some_other_role"],
            },
            {},
        )


def test_get_more_user_info(app, db, mocker):
    """Test ``get_more_user_info`` merges the userinfo claims."""
    remote_app = _cern_remote_app()
    remote_app.client = mocker.MagicMock()
    remote_app.client.token = {"access_token": "AT"}
    remote_app.client.userinfo.return_value = {
        "email": "jdoe@cern.ch",
        "cern_roles": ["cern_user"],
    }

    info = remote_app.get_more_user_info("AT")

    assert info["email"] == "jdoe@cern.ch"
    assert info["cern_roles"] == ["cern_user"]
    # the merged data should be cached on the token
    assert (
        remote_app.client.token[remote_app.token_cache_key]["email"] == "jdoe@cern.ch"
    )


def test_get_groups(app, db, mocker):
    """Test ``get_groups`` maps the CERN roles to unmanaged groups."""
    remote_app = _cern_remote_app()
    remote_app.client = mocker.MagicMock()
    remote_app.client.token = {"access_token": "AT"}
    remote_app.client.userinfo.return_value = {"cern_roles": ["cern_user", "cern_auth"]}

    groups = remote_app.get_groups(UserInfo({}, "jdoe", "cern_openid"), "AT")

    assert [group.name for group in groups] == ["cern_user", "cern_auth"]
    assert all(group.id.startswith("cern_openid:") for group in groups)


def test_get_groups_no_roles(app, db, mocker):
    """Test ``get_groups`` with no ``cern_roles`` claim."""
    remote_app = _cern_remote_app()
    remote_app.client = mocker.MagicMock()
    remote_app.client.token = {"access_token": "AT"}
    remote_app.client.userinfo.return_value = {"email": "jdoe@cern.ch"}

    groups = remote_app.get_groups(UserInfo({}, "jdoe", "cern_openid"), "AT")

    assert groups == []
