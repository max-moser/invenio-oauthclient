# SPDX-FileCopyrightText: 2018 University of Chicago.
# SPDX-License-Identifier: MIT

"""Test case for the Globus OAuth remote app."""

from invenio_oauthclient.data import UserInfo
from invenio_oauthclient.remote_apps.contrib import GlobusRemoteApp


def _globus_remote_app(**kwargs):
    """Build a Globus remote app for testing."""
    return GlobusRemoteApp(
        client_id="globus_key", client_secret="globus_secret", **kwargs
    )


def test_defaults():
    """Test the default provider configuration."""
    remote_app = _globus_remote_app()
    assert remote_app.name == "globus"
    assert remote_app.client_id == "globus_key"
    assert remote_app.scope == "openid email profile"
    assert remote_app.title == "Globus"
    assert remote_app.user_info_url == "https://auth.globus.org/v2/oauth2/userinfo"
    assert remote_app.identities_url == "https://auth.globus.org/v2/api/identities"


def test_parse_user_info(app):
    """Test ``parse_user_info``."""
    remote_app = _globus_remote_app()
    user_info = remote_app.parse_user_info(
        {},
        {
            "user": {
                "email": "carberry@example.org",
                "profile": {"username": "carberry", "full_name": "Josiah Carberry"},
            },
            "external_id": "1142af3a-fea4-4df9-afe2-865ccd68bfdb",
            "login": "carberry",
            "id": "1142af3a-fea4-4df9-afe2-865ccd68bfdb",
        },
    )

    assert isinstance(user_info, UserInfo)
    assert user_info.external_id == "1142af3a-fea4-4df9-afe2-865ccd68bfdb"
    assert user_info.external_method == "globus"
    assert user_info.user["email"] == "carberry@example.org"
    assert user_info.user["profile"]["username"] == "carberry"
    assert user_info.extra_data == {
        "login": "carberry",
        "id": "1142af3a-fea4-4df9-afe2-865ccd68bfdb",
    }


def test_get_more_user_info(app, mocker):
    """Test ``get_more_user_info`` resolves the identity UUID."""
    remote_app = _globus_remote_app()
    remote_app.client = mocker.MagicMock()
    remote_app.client.get.side_effect = [
        mocker.MagicMock(
            json=lambda: {
                "preferred_username": "carberry@example.org",
                "email": "carberry@example.org",
                "name": "Josiah Carberry",
            }
        ),
        mocker.MagicMock(
            json=lambda: {
                "identities": [{"id": "1142af3a-fea4-4df9-afe2-865ccd68bfdb"}]
            }
        ),
    ]

    info = remote_app.get_more_user_info("access_token")

    assert info == {
        "user": {
            "email": "carberry@example.org",
            "profile": {"username": "carberry", "full_name": "Josiah Carberry"},
        },
        "external_id": "1142af3a-fea4-4df9-afe2-865ccd68bfdb",
        "login": "carberry",
        "id": "1142af3a-fea4-4df9-afe2-865ccd68bfdb",
    }
