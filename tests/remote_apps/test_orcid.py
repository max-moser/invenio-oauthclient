# SPDX-FileCopyrightText: 2015-2018 CERN.
# SPDX-License-Identifier: MIT

"""Test case for the ORCID OAuth remote app."""

from invenio_oauthclient.data import UserInfo
from invenio_oauthclient.remote_apps.contrib import (
    ORCIDRemoteApp,
    ORCIDSandboxRemoteApp,
)


def _orcid_remote_app(**kwargs):
    """Build an ORCID remote app for testing."""
    return ORCIDRemoteApp(client_id="orcid_key", client_secret="orcid_secret", **kwargs)


def test_defaults():
    """Test the default provider configuration."""
    remote_app = _orcid_remote_app()
    assert remote_app.name == "orcid"
    assert remote_app.client_id == "orcid_key"
    assert remote_app.scope == "openid"
    assert remote_app.title == "ORCID"
    assert remote_app.precedence_mask == {"email": False}
    assert remote_app.signup_options == {
        "auto_confirm": False,
        "send_register_msg": True,
    }
    assert remote_app.server_metadata_url == (
        "https://orcid.org/.well-known/openid-configuration"
    )


def test_sandbox_defaults():
    """Test the ORCID sandbox provider defaults."""
    remote_app = ORCIDSandboxRemoteApp(
        client_id="orcid_key", client_secret="orcid_secret"
    )
    assert remote_app.name == "orcid-sandbox"
    assert remote_app.title == "ORCID Sandbox"
    assert remote_app.server_metadata_url == (
        "https://sandbox.orcid.org/.well-known/openid-configuration"
    )


def test_parse_user_info(app):
    """Test ``parse_user_info``."""
    remote_app = _orcid_remote_app()
    user_info = remote_app.parse_user_info(
        {
            "sub": "0000-0002-1825-0097",
            "name": "Josiah Carberry",
            "email": "josiah@example.org",
        },
        {},
    )

    assert isinstance(user_info, UserInfo)
    assert user_info.external_id == "0000-0002-1825-0097"
    assert user_info.external_method == "orcid"
    assert user_info.user["profile"]["full_name"] == "Josiah Carberry"
    assert user_info.extra_data == {
        "orcid": "0000-0002-1825-0097",
        "full_name": "Josiah Carberry",
    }


def test_parse_user_info_falls_back_to_extra(app):
    """Test ``parse_user_info`` falls back to the userinfo endpoint data."""
    remote_app = _orcid_remote_app()
    user_info = remote_app.parse_user_info(
        {},
        {
            "sub": "0000-0002-1825-0097",
            "name": "Josiah Carberry",
            "email": "josiah@example.org",
        },
    )

    assert user_info.external_id == "0000-0002-1825-0097"
