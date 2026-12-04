# SPDX-FileCopyrightText: 2026 TU Wien.
# SPDX-License-Identifier: MIT

"""Tests for the RemoteApp configuration helpers (credentials, translation)."""

import pytest
from flask import Flask

from invenio_oauthclient.back_compat import (
    ConfigTranslationError,
    is_legacy_config,
    translate_legacy_remote_app,
    translate_legacy_remote_apps,
)
from invenio_oauthclient.remote_apps.contrib import GitHubRemoteApp, ORCIDRemoteApp
from invenio_oauthclient.utils import resolve_remote_app_credentials


@pytest.fixture
def bare_app():
    """A minimal Flask app for configuration lookups."""
    app = Flask(__name__)
    app.config["GITHUB_APP_CREDENTIALS"] = {
        "client_id": "gh_client_id",
        "client_secret": "gh_client_secret",
    }
    return app


def test_resolve_credentials_from_config_key(bare_app):
    """``credentials`` naming a config key resolves the client id/secret."""
    remote = GitHubRemoteApp()
    assert remote.client_id is None
    assert remote.client_secret is None

    resolve_remote_app_credentials(bare_app, remote)
    assert remote.client_id == "gh_client_id"
    assert remote.client_secret == "gh_client_secret"


def test_is_legacy_config():
    """Only a mapping is treated as the legacy config format."""
    assert is_legacy_config({"github": {"title": "GitHub", "params": {}}}) is True
    assert is_legacy_config([]) is False
    assert is_legacy_config([GitHubRemoteApp()]) is False


def test_translate_github(bare_app):
    """A legacy GitHub entry maps onto ``GitHubRemoteApp`` and resolves creds."""
    remote = translate_legacy_remote_app(
        bare_app,
        "github",
        {
            "title": "GitHub",
            "params": {
                "base_url": "https://api.github.com/",
                "access_token_url": "https://github.com/login/oauth/access_token",
                "authorize_url": "https://github.com/login/oauth/authorize",
                "request_token_params": {"scope": "user:email"},
                "app_key": "GITHUB_APP_CREDENTIALS",
            },
        },
    )
    assert isinstance(remote, GitHubRemoteApp)
    assert remote.name == "github"
    assert remote.scope == "user:email"

    resolve_remote_app_credentials(bare_app, remote)
    assert remote.client_id == "gh_client_id"
    assert remote.client_secret == "gh_client_secret"


def test_translate_orcid(bare_app):
    """A legacy ORCID entry maps onto ``ORCIDRemoteApp``."""
    remote = translate_legacy_remote_app(
        bare_app,
        "orcid",
        {"title": "ORCID", "params": {"base_url": "https://api.orcid.org/"}},
    )
    assert isinstance(remote, ORCIDRemoteApp)
    assert remote.name == "orcid"
    assert remote.scope == "openid"


def test_translate_handlers_fail_fast(bare_app):
    """Legacy entries declaring custom handlers are rejected."""
    with pytest.raises(ConfigTranslationError):
        translate_legacy_remote_app(
            bare_app,
            "github",
            {
                "title": "GitHub",
                "params": {"base_url": "https://api.github.com/"},
                "authorized_handler": "some.import.path",
            },
        )


def test_translate_legacy_remote_apps_list(bare_app):
    """A legacy dict is translated into a list of ``RemoteApp`` instances."""
    legacy = {
        "github": {
            "title": "GitHub",
            "params": {
                "base_url": "https://api.github.com/",
                "access_token_url": "https://github.com/login/oauth/access_token",
                "authorize_url": "https://github.com/login/oauth/authorize",
                "request_token_params": {"scope": "user:email"},
            },
        },
    }
    apps = translate_legacy_remote_apps(bare_app, legacy)
    assert isinstance(apps, list)
    assert isinstance(apps[0], GitHubRemoteApp)
