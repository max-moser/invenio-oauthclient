# SPDX-FileCopyrightText: 2015-2018 CERN.
# SPDX-FileCopyrightText: 2024 Graz University of Technology.
# SPDX-License-Identifier: MIT

"""Invenio-OAuthClient provides OAuth web authorization support."""

from authlib.integrations.flask_client import OAuth
from authlib.integrations.flask_client.integration import (
    FlaskIntegration as AuthlibFlaskIntegration,
)
from flask import request
from flask.sansio.app import App
from flask_login import user_logged_out
from flask_menu import current_menu
from flask_principal import identity_loaded
from invenio_i18n import LazyString
from invenio_i18n import lazy_gettext as _
from invenio_theme.proxies import current_theme_icons

from . import config
from .back_compat import is_legacy_config, translate_legacy_remote_apps
from .remote_apps.base import RemoteApp
from .utils import (
    fetch_token,
    load_user_role_needs,
    oauth_logout_handler,
    obj_or_import_string,
    refresh_token,
    resolve_remote_app_credentials,
)


class AuthlibInvenioIntegration(AuthlibFlaskIntegration):
    """Authlib integration that resolves remote app config from the app."""

    @staticmethod
    def load_config(oauth: OAuth, name: str, params: list[str]):
        """Look through the app config to find values for the given remote app."""
        # TODO enable configuration via "OAUTHCLIENT_" prefix?
        return {}


class _OAuthClientState:
    """OAuth client state storing registered actions."""

    def __init__(self, app: App | None = None):
        """Initialize state."""
        self.app = app

        # Connect signal to add User/Role needs on identity loaded
        @identity_loaded.connect_via(app)
        def on_identity_loaded(_, identity):
            load_user_role_needs(identity)

        # Connect signal to remove access tokens on logout
        user_logged_out.connect(oauth_logout_handler)

        self.oauth = OAuth(fetch_token=fetch_token, update_token=refresh_token)
        self.oauth.framework_integration_cls = AuthlibInvenioIntegration

        # Init config
        self.init_config(app)

        # Add remote applications
        self.oauth.init_app(app)

        # Attempt to translate legacy ``OAUTHCLIENT_REMOTE_APPS`` configuration
        remote_apps = app.config.get("OAUTHCLIENT_REMOTE_APPS", [])
        if is_legacy_config(remote_apps):
            remote_apps = translate_legacy_remote_apps(app, remote_apps)
            app.config["OAUTHCLIENT_REMOTE_APPS"] = remote_apps

        self.clients = {}
        for remote_app_config in remote_apps:
            remote_app = obj_or_import_string(remote_app_config)
            assert isinstance(remote_app, RemoteApp)

            if remote_app.name in self.clients:
                app.logger.warning(
                    f"Multiple OAuthClient remote apps use the same name ('{remote_app.name}'), only one will be registered!"
                )

            resolve_remote_app_credentials(app, remote_app)
            self.clients[remote_app.name] = remote_app
            remote_app.register(self.oauth)

        if len({c.client_id for c in self.clients.values()}) != len(self.clients):
            app.logger.warning(
                "Multiple OAuthClient remote apps are using the same Client ID, this will behave unexpectedly!"
            )

    def init_config(self, app: App):
        """Initialize configuration."""
        for k in dir(config):
            if k.startswith("OAUTHCLIENT_"):
                app.config.setdefault(k, getattr(config, k))


class InvenioOAuthClient:
    """Invenio Oauthclient extension."""

    def __init__(self, app: App | None = None):
        """Extension initialization."""
        if app:
            self._state = self.init_app(app)

    def init_app(self, app: App):
        """Flask application initialization."""
        state = _OAuthClientState(app)
        app.extensions["invenio-oauthclient"] = state
        return state


class InvenioOAuthClientREST:
    """Invenio Oauthclient extension."""

    def __init__(self, app: App | None = None):
        """Extension initialization."""
        if app:
            self._state = self.init_app(app)

    def init_app(self, app: App):
        """Flask application initialization."""
        state = _OAuthClientState(app)

        app.extensions["invenio-oauthclient"] = state
        return state


def finalize_app(app: App):
    """Finalize app."""
    override_template_configuration(app)
    init_index_menu(app)
    post_ext_init(app)


def override_template_configuration(app: App):
    """Override template configuration."""
    template_key = app.config.get(
        "OAUTHCLIENT_TEMPLATE_KEY",
        "SECURITY_LOGIN_USER_TEMPLATE",  # default template key
    )
    if template_key is not None:
        template = app.config[template_key]  # keep the old value
        app.config["OAUTHCLIENT_LOGIN_USER_TEMPLATE_PARENT"] = template
        app.config[template_key] = app.config.get(
            "OAUTHCLIENT_LOGIN_USER_TEMPLATE",
            "invenio_oauthclient/login_user.html",
        )


def init_index_menu(app: App):
    """Init index menu."""

    def active_when():
        return request.endpoint.startswith("invenio_oauthclient_settings.")

    def visible_when():
        return bool(app.config.get("OAUTHCLIENT_REMOTE_APPS")) is not False

    current_menu.submenu("settings.oauthclient").register(
        "invenio_oauthclient_settings.index",
        _(
            "%(icon)s Linked accounts",
            icon=LazyString(lambda: f'<i class="{current_theme_icons.link}"></i>'),
        ),
        order=9,  # VCS are allocated 10-19
        active_when=active_when,
        visible_when=visible_when,
    )

    current_menu.submenu("breadcrumbs.settings.oauthclient").register(
        "invenio_oauthclient_settings.index",
        _("Linked accounts"),
    )


def post_ext_init(app: App):
    """Setup blueprint."""
    app.config.setdefault(
        "OAUTHCLIENT_SITENAME",
        app.config.get("THEME_SITENAME", "Invenio"),
    )
    app.config.setdefault(
        "OAUTHCLIENT_BASE_TEMPLATE",
        app.config.get("BASE_TEMPLATE", "invenio_oauthclient/base.html"),
    )
    app.config.setdefault(
        "OAUTHCLIENT_COVER_TEMPLATE",
        app.config.get("COVER_TEMPLATE", "invenio_oauthclient/base_cover.html"),
    )
    app.config.setdefault(
        "OAUTHCLIENT_SETTINGS_TEMPLATE",
        app.config.get("SETTINGS_TEMPLATE", "invenio_oauthclient/settings/base.html"),
    )
