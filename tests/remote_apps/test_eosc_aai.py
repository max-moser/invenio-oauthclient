# SPDX-FileCopyrightText: 2024-2025 Graz University of Technology.
# SPDX-License-Identifier: MIT

"""Test case for the EOSC AAI remote app."""

from invenio_oauthclient.data import UserInfo
from invenio_oauthclient.remote_apps.contrib import EoscAAIRemoteApp


def _eosc_remote_app(**kwargs):
    """Build an EOSC AAI remote app for testing."""
    return EoscAAIRemoteApp(client_id="eosc_key", client_secret="eosc_secret", **kwargs)


def test_defaults():
    """Test the default provider configuration."""
    remote_app = _eosc_remote_app()
    assert remote_app.name == "eosc_aai"
    assert remote_app.client_id == "eosc_key"
    assert remote_app.scope == "openid profile email entitlements"
    assert remote_app.title == "EOSC AAI"
    assert remote_app.precedence_mask == {"email": False}
    assert remote_app.signup_options == {
        "auto_confirm": False,
        "send_register_msg": True,
    }
    # PKCE is enabled by default
    assert remote_app.client_kwargs == {"code_challenge_method": "S256"}
    assert remote_app.server_metadata_url == (
        "https://proxy.aai.open-science-cloud.ec.europa.eu/.well-known/openid-configuration"
    )


def test_parse_user_info(app):
    """Test ``parse_user_info``."""
    remote_app = _eosc_remote_app()
    user_info = remote_app.parse_user_info(
        {
            "sub": "28c5353b8bb34984a8bd4169ba94c606@eosc-federation.eu",
            "email": "jane.doe@example.org",
            "name": "Jane Doe",
            "given_name": "Jane",
            "family_name": "Doe",
        },
        {},
    )

    assert isinstance(user_info, UserInfo)
    assert (
        user_info.external_id == "28c5353b8bb34984a8bd4169ba94c606@eosc-federation.eu"
    )
    assert user_info.external_method == "eosc_aai"
    assert user_info.user["email"] == "jane.doe@example.org"
    assert user_info.user["profile"]["full_name"] == "Jane Doe"
    assert user_info.extra_data["email"] == "jane.doe@example.org"
    assert user_info.extra_data["entitlements"] is None


def test_get_groups(app, mocker):
    """Test ``get_groups`` maps entitlements stored in the token."""
    remote_app = _eosc_remote_app()
    remote_app.client = mocker.MagicMock()
    remote_app.client.token = {
        "userinfo": {
            "entitlements": [
                "urn:geant:eosc-federation.eu:group:gp-0190356b-25a5-4f61-f926-38f9e0cd541a:role=member",
            ]
        }
    }

    groups = remote_app.get_groups(UserInfo({}, "sub", "eosc_aai"), "AT")

    assert len(groups) == 1
    assert groups[0].name == (
        "urn:geant:eosc-federation.eu:group:gp-0190356b-25a5-4f61-f926-38f9e0cd541a:role=member"
    )
    assert groups[0].id.startswith("eosc_aai:")


def test_get_groups_falls_back_to_userinfo(app, mocker):
    """Test ``get_groups`` falls back to the userinfo endpoint."""
    remote_app = _eosc_remote_app()
    remote_app.client = mocker.MagicMock()
    remote_app.client.token = {"access_token": "AT"}
    remote_app.get_more_user_info = mocker.MagicMock(
        return_value={"entitlements": ["urn:geant:role=member"]}
    )

    groups = remote_app.get_groups(UserInfo({}, "sub", "eosc_aai"), "AT")

    assert [group.name for group in groups] == ["urn:geant:role=member"]
