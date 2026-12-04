# SPDX-FileCopyrightText: 2016-2018 CERN.
# SPDX-License-Identifier: MIT

"""Test case for the GitHub OAuth remote app."""

from collections import namedtuple

from invenio_oauthclient.data import UserInfo
from invenio_oauthclient.remote_apps.contrib import GitHubRemoteApp


def _github_remote_app(**kwargs):
    """Build a GitHub remote app for testing."""
    return GitHubRemoteApp(
        client_id="github_key", client_secret="github_secret", **kwargs
    )


class MockGitHub:
    """Mock the ``github3`` API client."""

    def __init__(self, email):
        """Init."""
        self._email = email

    def emails(self):
        """Get emails."""
        Email = namedtuple("Email", "verified primary email")
        yield Email(verified=True, primary=True, email=self._email)

    def me(self):
        """Mock ``me()``."""
        Me = namedtuple("Me", "id name login")
        return Me(id="githubuser", name="John", login="mynick")


def test_defaults():
    """Test the default provider configuration."""
    app = _github_remote_app()
    assert app.name == "github"
    assert app.client_id == "github_key"
    assert app.scope == "user,user:email"
    assert app.title == "GitHub"


def test_parse_user_info(app):
    """Test ``parse_user_info()``."""
    remote_app = _github_remote_app()
    user_info = remote_app.parse_user_info(
        {},
        {
            "email": "info@example.org",
            "login": "mynick",
            "name": "John",
            "id": "githubuser",
        },
    )

    assert isinstance(user_info, UserInfo)
    assert user_info.external_id == "githubuser"
    assert user_info.external_method == "github"
    assert user_info.user["email"] == "info@example.org"
    assert user_info.user["profile"]["username"] == "mynick"
    assert user_info.user["profile"]["full_name"] == "John"
    assert user_info.extra_data == {"login": "mynick", "id": "githubuser"}


def test_get_more_user_info(app, mocker):
    """Test ``get_more_user_info()`` fetching the profile from GitHub."""
    remote_app = _github_remote_app()
    mocker.patch(
        "invenio_oauthclient.remote_apps.contrib.github.login",
        return_value=MockGitHub(email="info@example.org"),
    )
    extra = remote_app.get_more_user_info("access_token")

    assert extra == {
        "login": "mynick",
        "name": "John",
        "id": "githubuser",
        "email": "info@example.org",
    }


def test_get_more_user_info_error(app, mocker):
    """Test ``get_more_user_info()`` when GitHub errors out."""
    remote_app = _github_remote_app()
    mocker.patch(
        "invenio_oauthclient.remote_apps.contrib.github.login",
        side_effect=Exception("boom"),
    )
    extra = remote_app.get_more_user_info("access_token")
    assert extra == {}
