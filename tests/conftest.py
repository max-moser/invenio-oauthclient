# SPDX-FileCopyrightText: 2015-2025 CERN.
# SPDX-FileCopyrightText: 2018 University of Chicago.
# SPDX-FileCopyrightText: 2023-2025 Graz University of Technology.
# SPDX-FileCopyrightText: 2026 KTH Royal Institute of Technology.
# SPDX-License-Identifier: MIT

"""Pytest configuration."""

import pytest
from flask_webpackext.manifest import (
    JinjaManifest,
    JinjaManifestEntry,
    JinjaManifestLoader,
)
from invenio_app.factory import create_app as create_invenio
from invenio_db import db

from invenio_oauthclient.data import ServerMetadata, UserInfo
from invenio_oauthclient.remote_apps.base import RemoteApp
from invenio_oauthclient.remote_apps.contrib import (
    CernOpenIDRemoteApp,
    CernRemoteApp,
    EoscAAIRemoteApp,
    GitHubRemoteApp,
    GlobusRemoteApp,
    KeycloakRemoteApp,
    ORCIDSandboxRemoteApp,
)


class MockJinjaManifest(JinjaManifest):
    """Mock webpack manifest to avoid compiling the full assets."""

    def __getitem__(self, key):
        """Get a manifest entry."""
        return JinjaManifestEntry(key, [key])

    def __getattr__(self, name):
        """Get a manifest entry."""
        return JinjaManifestEntry(name, [name])


class MockManifestLoader(JinjaManifestLoader):
    """Manifest loader creating a mocked manifest."""

    def load(self, filepath):
        """Load the manifest."""
        return MockJinjaManifest()


class TestRemoteApp(RemoteApp):
    """A configurable ``RemoteApp`` used to exercise the generic views."""

    def get_more_user_info(self, access_token):
        """Provide a minimal user info dict (avoids calling the provider)."""
        return {
            "email": self._info_email or "test@example.org",
            "sub": "test-external-id",
        }

    def parse_user_info(self, id_token, extra_user_info):
        """Build a minimal Invenio user info."""
        email = id_token.get("email") or extra_user_info.get("email")
        sub = id_token.get("sub") or extra_user_info.get("sub") or "test-external-id"
        return UserInfo(
            user={
                "email": email or "test@example.org",
                "profile": {"full_name": "Test User", "username": "testuser"},
            },
            external_id=sub,
            external_method=self.name,
            extra_data={},
        )


def _test_remote_app(
    name,
    client_id,
    title="MyLinkedTestAccount",
    hidden=False,
    link_only=False,
    info_email="test@example.org",
    api_base_url="https://foo.bar/",
    authorize_url="https://foo.bar/oauth/authorize",
    access_token_url="https://foo.bar/oauth/access_token",
):
    """Build a test remote app for the view tests."""
    remote = TestRemoteApp(
        name=name,
        client_id=client_id,
        client_secret="testsecret",
        scope="",
        title=title,
        hidden=hidden,
        link_only=link_only,
        server_metadata=ServerMetadata(
            access_token_url=access_token_url,
            authorize_url=authorize_url,
            api_base_url=api_base_url,
        ),
    )
    remote._info_email = info_email
    return remote


@pytest.fixture(scope="module")
def app_config(app_config):
    """Build the app configuration for the test apps."""
    app_config.update(
        {
            "SECRET_KEY": "TEST",
            "TESTING": True,
            "DEBUG": False,
            "TRUSTED_HOSTS": ["localhost"],
            "SERVER_NAME": "localhost",
            "SITE_UI_URL": "",
            "SITE_API_URL": "/api",
            "WEBPACKEXT_MANIFEST_LOADER": MockManifestLoader,
            # Add profile + more validation to the registration form
            "USERPROFILES_EXTEND_SECURITY_FORMS": True,
        }
    )

    # General OAuthClient configuration
    app_config.update(
        {
            "OAUTHCLIENT_SETTINGS_TEMPLATE": "invenio_oauthclient/settings/base.html",
            "OAUTHCLIENT_REST_DEFAULT_AUTHORIZED_REDIRECT_URL": "/",
            "OAUTHCLIENT_REST_DEFAULT_SIGNUP_REDIRECT_URL": "/",
            "OAUTHCLIENT_REST_DEFAULT_DISCONNECT_REDIRECT_URL": "/",
            "OAUTHCLIENT_REST_DEFAULT_ERROR_REDIRECT_URL": "/",
        }
    )

    # Test remote apps
    app_config.update(
        {
            "OAUTHCLIENT_REMOTE_APPS": [
                GitHubRemoteApp(client_id="github_key", client_secret="github_secret"),
                ORCIDSandboxRemoteApp(
                    name="orcid", client_id="orcid_key", client_secret="orcid_secret"
                ),
                GlobusRemoteApp(client_id="globus_key", client_secret="globus_secret"),
                CernRemoteApp(client_id="cern_key", client_secret="cern_secret"),
                CernOpenIDRemoteApp(client_id="cern_key", client_secret="cern_secret"),
                EoscAAIRemoteApp(client_id="eosc_key", client_secret="eosc_secret"),
                KeycloakRemoteApp(
                    realm_url="http://localhost:8080/auth/realms/test",
                    name="keycloak",
                    client_id="keycloak_key",
                    client_secret="keycloak_secret",
                ),
                _test_remote_app("test", "testid"),
                _test_remote_app(
                    "test_invalid", "test_invalidid", title="Test Invalid"
                ),
                _test_remote_app("full", "fullid", title="Full"),
                _test_remote_app("hidden", "hiddenid", title="Hidden", hidden=True),
                _test_remote_app(
                    "link_only", "linkonlyid", title="Link only", link_only=True
                ),
            ],
            "GITHUB_APP_CREDENTIALS": {
                "client_id": "github_key_changeme",
                "client_secret": "github_secret_changeme",
            },
            "ORCID_APP_CREDENTIALS": {
                "client_id": "orcid_key_changeme",
                "client_secret": "orcid_secret_changeme",
            },
            "CERN_APP_OPENID_CREDENTIALS": {
                "client_id": "cern_key_changeme",
                "client_secret": "cern_secret_changeme",
            },
            "GLOBUS_APP_CREDENTIALS": {
                "client_id": "globus_key_changeme",
                "client_secret": "globus_secret_changeme",
            },
            "EOSC_AAI_APP_CREDENTIALS": {
                "client_id": "eosc_aai_key_changeme",
                "client_secret": "eosc_aai_secret_changeme",
            },
            "TEST_APP_CREDENTIALS": {
                "client_id": "test_key_changeme",
                "client_secret": "test_secret_changeme",
            },
        }
    )

    return app_config


@pytest.fixture(scope="module")
def search():
    """Search fixture override to avoid the search requirement."""
    return


@pytest.fixture(scope="module")
def create_app(instance_path):
    """Flask application fixture."""
    return create_invenio


@pytest.fixture
def app_with_csrf(app):
    """Flask application fixture with CSRF enabled."""
    app.config["WTF_CSRF_ENABLED"] = True
    return app


@pytest.fixture()
def users(app):
    """Create users."""
    with db.session.begin_nested():
        datastore = app.extensions["security"].datastore
        user1 = datastore.create_user(
            email="info@inveniosoftware.org",
            password="tester",
            active=True,
            username="mynick",
        )
        user2 = datastore.create_user(
            email="existing@inveniosoftware.org",
            password="tester",
            active=True,
            username="deus-existing",
        )
        user3 = datastore.create_user(
            email="test2@inveniosoftware.org",
            password="tester",
            active=True,
            username="test2",
        )
        user4 = datastore.create_user(
            email="test3@inveniosoftware.org",
            password="tester",
            active=True,
            username="test3",
        )
    db.session.commit()
    return [user1, user2, user3, user4]


@pytest.fixture()
def form_test_data():
    """Test data to fill a registration form."""
    return {
        "email": "test@tester.com",
        "profile": {
            "full_name": "Test Tester",
            "username": "test123",
        },
    }
