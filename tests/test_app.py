# SPDX-FileCopyrightText: 2015-2018 CERN.
# SPDX-FileCopyrightText: 2024 Graz University of Technology.
# SPDX-License-Identifier: MIT

"""Test helpers."""

import pytest
from flask import Flask
from invenio_db import db

from invenio_oauthclient import InvenioOAuthClient
from invenio_oauthclient.data import ServerMetadata
from invenio_oauthclient.remote_apps.base import RemoteApp


class _CustomRemoteApp(RemoteApp):
    """Custom ``RemoteApp`` used for testing."""

    def parse_user_info(self, id_token, extra_user_info):
        """Build a minimal user info."""
        from invenio_oauthclient.data import UserInfo

        return UserInfo(
            user={
                "active": True,
                "email": "custom@example.org",
                "profile": {"full_name": "Custom User"},
            },
            external_id="custom-id",
            external_method=self.name,
            extra_data={},
        )


def _custom_remote_app(name="custom_app", **kwargs):
    """Build a custom remote app for the factory tests."""
    return _CustomRemoteApp(
        name=name,
        client_id="custom_id",
        client_secret="custom_secret",
        scope="",
        server_metadata=ServerMetadata(
            access_token_url="https://foo.bar/oauth/access_token",
            authorize_url="https://foo.bar/oauth/authorize",
            api_base_url="https://foo.bar/",
        ),
        **kwargs,
    )


def _make_app(name="testapp"):
    """Build a Flask app with a minimal test configuration."""
    app = Flask(name)
    app.config.update(
        TESTING=True,
        SECRET_KEY="TEST",
        SQLALCHEMY_DATABASE_URI="sqlite://",
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SERVER_NAME="localhost",
    )
    app.url_map.converters["remote_app"] = __import__(
        "invenio_oauthclient.views.converter", fromlist=["RemoteAppConverter"]
    ).RemoteAppConverter
    return app


def test_version():
    """Test version import."""
    from invenio_oauthclient import __version__

    assert __version__


def test_init():
    """Test extension initialization."""
    app = Flask("testapp")
    ext = InvenioOAuthClient(app)
    assert "invenio-oauthclient" in app.extensions
    assert isinstance(ext, InvenioOAuthClient)

    app = Flask("testapp")
    ext = InvenioOAuthClient()
    assert "invenio-oauthclient" not in app.extensions
    ext.init_app(app)
    assert "invenio-oauthclient" in app.extensions


def test_remote_app_registration():
    """Test that ``RemoteApp`` instances get registered with Authlib."""
    app = _make_app()
    app.config["OAUTHCLIENT_REMOTE_APPS"] = [_custom_remote_app()]
    InvenioOAuthClient(app)
    state = app.extensions["invenio-oauthclient"]

    assert "custom_app" in state.clients
    registered = state.clients["custom_app"]
    assert isinstance(registered, RemoteApp)
    assert registered.client_id == "custom_id"

    # The Authlib client should have been created by ``register``.
    assert registered.client is not None


def test_remote_app_hidden_is_callable():
    """Test the ``is_hidden`` property, including its callable form."""
    app = _make_app()
    app.config["OAUTHCLIENT_REMOTE_APPS"] = [
        _custom_remote_app(name="hidden_true", hidden=True),
        _custom_remote_app(name="hidden_false", hidden=False),
        _custom_remote_app(name="hidden_lambda", hidden=lambda: True),
    ]
    InvenioOAuthClient(app)
    state = app.extensions["invenio-oauthclient"]

    assert state.clients["hidden_true"].is_hidden is True
    assert state.clients["hidden_false"].is_hidden is False
    assert state.clients["hidden_lambda"].is_hidden is True


def test_remote_app_import_string():
    """Test that ``OAUTHCLIENT_REMOTE_APPS`` accepts import strings."""
    import sys
    import types

    # Create a module with a module-level RemoteApp *instance* that can be
    # referenced by an import string.
    app = _make_app()
    module = types.ModuleType("_test_oauthclient_remote_app")
    module.remote_app = _custom_remote_app(name="imported")

    # Make the remote app importable
    sys.modules[module.__name__] = module
    app.config["OAUTHCLIENT_REMOTE_APPS"] = [f"{module.__name__}.remote_app"]

    try:
        InvenioOAuthClient(app)
        state = app.extensions["invenio-oauthclient"]
        assert "imported" in state.clients
        assert isinstance(state.clients["imported"], RemoteApp)
    finally:
        sys.modules.pop(module.__name__, None)


@pytest.mark.skip(
    reason="Incorrect execution order of recipes from invenio-access and invenio-accounts."
)  # TODO fix this at a later date
def test_alembic(app):
    """Test alembic recipes."""
    ext = app.extensions["invenio-db"]

    with app.app_context():
        if db.engine.name == "sqlite":
            raise pytest.skip("Upgrades are not supported on SQLite.")

        assert not ext.alembic.compare_metadata()

        db.drop_all()
        ext.alembic.upgrade()
        assert not ext.alembic.compare_metadata()

        ext.alembic.downgrade(target="96e796392533")
        ext.alembic.upgrade()
        assert not ext.alembic.compare_metadata()
