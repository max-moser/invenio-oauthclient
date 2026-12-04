# SPDX-FileCopyrightText: 2020-2021 TU Wien.
# SPDX-License-Identifier: MIT

"""Tests for the Keycloak OAuth remote app."""

from invenio_oauthclient.data import UserInfo
from invenio_oauthclient.remote_apps.contrib import KeycloakRemoteApp


def _keycloak_remote_app(**kwargs):
    """Build a Keycloak remote app for testing."""
    return KeycloakRemoteApp(
        realm_url="http://localhost:8080/auth/realms/test",
        client_id="keycloak_key",
        client_secret="keycloak_secret",
        **kwargs,
    )


def test_defaults():
    """Test the default provider configuration."""
    remote_app = _keycloak_remote_app()
    assert remote_app.name == "keycloak"
    assert remote_app.client_id == "keycloak_key"
    assert remote_app.scope == "openid profile email"
    assert remote_app.server_metadata_url == (
        "http://localhost:8080/auth/realms/test/.well-known/openid-configuration"
    )


def test_parse_user_info(app):
    """Test ``parse_user_info``."""
    remote_app = _keycloak_remote_app()
    user_info = remote_app.parse_user_info(
        {
            "sub": "a1b2c3d4",
            "email": "jane@example.org",
            "name": "Jane Doe",
            "preferred_username": "jdoe",
        },
        {},
    )

    assert isinstance(user_info, UserInfo)
    assert user_info.external_id == "a1b2c3d4"
    assert user_info.external_method == "keycloak"
    assert user_info.user["email"] == "jane@example.org"
    assert user_info.user["profile"]["full_name"] == "Jane Doe"
    assert user_info.user["profile"]["username"] == "jdoe"
    assert user_info.extra_data == {"keycloak_id": "a1b2c3d4"}


def test_parse_user_info_falls_back_to_extra(app):
    """Test ``parse_user_info`` falls back to the userinfo endpoint data."""
    remote_app = _keycloak_remote_app()
    user_info = remote_app.parse_user_info(
        {},
        {"sub": "a1b2c3d4", "email": "jane@example.org", "name": "Jane Doe"},
    )

    assert user_info.external_id == "a1b2c3d4"
    assert user_info.user["email"] == "jane@example.org"


def test_get_groups(app, mocker):
    """Test ``get_groups`` maps realm roles."""
    remote_app = _keycloak_remote_app()
    remote_app.client = mocker.MagicMock()
    remote_app.client.token = {
        "userinfo": {"realm_access": {"roles": ["admin", "user"]}}
    }

    groups = remote_app.get_groups(UserInfo({}, "sub", "keycloak"), "AT")

    assert [group.name for group in groups] == ["admin", "user"]
    assert all(group.id.startswith("keycloak:") for group in groups)


def test_get_groups_from_groups_claim(app, mocker):
    """Test ``get_groups`` falls back to the ``groups`` claim."""
    remote_app = _keycloak_remote_app()
    remote_app.client = mocker.MagicMock()
    remote_app.client.token = {"userinfo": {"groups": ["group-a", "group-b"]}}

    groups = remote_app.get_groups(UserInfo({}, "sub", "keycloak"), "AT")

    assert [group.name for group in groups] == ["group-a", "group-b"]
