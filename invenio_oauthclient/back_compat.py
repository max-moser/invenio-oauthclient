# SPDX-FileCopyrightText: 2026 TU Wien.
# SPDX-License-Identifier: MIT

"""Translation of the legacy ``OAUTHCLIENT_REMOTE_APPS`` dict config format.

Before the Authlib rework, the legacy configuration format described each remote app
as a dictionary containing configuration in the form of primitive data types, and import
strings for custom handlers, e.g.::

    OAUTHCLIENT_REMOTE_APPS = {
        "keycloak": {
            "title": "mykeycloak",
            "signup_options": {"send_register_msg": True, "auto_confirm": True},
            "hide": False,
            "link_only": False,
            "params": {
                "base_url": "https://keycloak.tuwien.ac.at/",
                "request_token_params": {"scope": "openid"},
                "request_token_url": None,
                "access_token_url": "https://keycloak.tuwien.ac.at/auth/realms/inveniordm/protocol/openid-connect/token",
                "access_token_method": "POST",
                "authorize_url": "https://keycloak.tuwien.ac.at/auth/realms/inveniordm/protocol/openid-connect/auth",
                "app_key": "KEYCLOAK_APP_CREDENTIALS",
            },
            "authorized_handler": "invenio_config_tuw.auth:authorized_signup_handler",
            "disconnect_handler": "invenio_oauthclient.contrib.keycloak.handlers:disconnect_handler",
            "signup_handler": {
                "info": "invenio_config_tuw.auth:info_handler",
                "setup": "invenio_oauthclient.contrib.keycloak.handlers:setup_handler",
                "view": "invenio_oauthclient.handlers.ui:signup_handler",
            },
        }
    }

This module provides a degree of backwards-compatibility via some simple heuristics
for translating legacy configuration to the new style on the fly (on app startup).
These heuristics include:

* Trying to select new-style contrib ``RemoteApp`` providers based on the configuration
* Mapping legacy ``params`` to ``ServerMetadata``
* Resolving client credentials via ``params["app_key"]``

Note that translating customized handlers from the legacy config format to the
new style is not feasible because that would require code changes; it is thus
considered out of scope and will fail with a ``ConfigTranslationError``.
This module translates such entries into ``RemoteApp`` instances so that
existing configuration keeps working ("a degree of backwards-compatibility").
The translation is intentionally heuristic:
"""

from flask.sansio.app import App

from .data import ServerMetadata
from .remote_apps.base import RemoteApp
from .remote_apps.contrib import (
    CernRemoteApp,
    GitHubRemoteApp,
    GlobusRemoteApp,
    ORCIDRemoteApp,
)
from .remote_apps.oidc import OIDCRemoteApp


class ConfigTranslationError(ValueError):
    """Raised when a legacy remote-app config cannot be translated."""


def is_legacy_config(remote_apps: dict | list) -> bool:
    """Check if ``remote_apps`` looks like the legacy config format."""
    if not isinstance(remote_apps, dict):
        # The old format was always a dictionary
        return False

    for remote_app_value in remote_apps.values():
        # If any of the remote apps is anything else than a dictionary with
        # relevant keys, it can't be the legacy format
        if (
            not isinstance(remote_app_value, dict)
            or "title" not in remote_app_value
            or "params" not in remote_app_value
        ):
            return False

    return True


def translate_legacy_remote_apps(app: App, remote_apps: dict) -> list[RemoteApp]:
    """Translate the legacy ``OAUTHCLIENT_REMOTE_APPS`` config to the new style.

    If any of the configured legacy apps cannot be translated, a
    ``ConfigTranslationError`` will be raised.
    """
    app.logger.warning(
        "OAUTHCLIENT_REMOTE_APPS uses the legacy dict format. "
        "It will be removed in a future release; please migrate to RemoteApp instances."
    )
    translated_remote_apps = []
    for name, entry in remote_apps.items():
        remote_app = translate_legacy_remote_app(app, name, entry)
        if remote_app is None:
            raise ConfigTranslationError(
                f"Legacy remote app '{name}' could not be translated; "
                "no good match from the new RemoteApp classes was found."
            )
        else:
            translated_remote_apps.append(remote_app)

    return translated_remote_apps


def translate_legacy_remote_app(app: App, name: str, entry: dict) -> RemoteApp | None:
    """Translate a single legacy remote-app entry into a ``RemoteApp`` instance."""
    if not isinstance(entry, dict):
        raise ConfigTranslationError(
            f"Legacy remote app '{name}' must be a dictionary."
        )

    # Check if the remote app has any customized handlers;
    # translating them on the fly is not feasible as they would require code
    unsupported_keys = [
        "authorized_handler",
        "disconnect_handler",
        "signup_handler",
        "handlers",
    ]
    unsupported_keys_in_use = [key for key in unsupported_keys if key in entry]
    if unsupported_keys_in_use:
        fmt_unsupported = ", ".join(unsupported_keys_in_use)
        raise ConfigTranslationError(
            f"Legacy remote app '{name}' declares custom handlers ({fmt_unsupported}),"
            f"which the OAuthClient rewrite does not support. "
            "Please migrate it to an explicit RemoteApp subclass."
        )

    params = entry.get("params") or {}
    common = {
        "name": name,
        "title": entry.get("title", ""),
        "description": entry.get("description", ""),
        "icon": entry.get("icon", ""),
        "precedence_mask": entry.get("precedence_mask"),
        "signup_options": entry.get("signup_options"),
    }

    # Only forward an explicitly configured scope; otherwise the contrib
    # subclasses keep their own meaningful defaults (e.g. ORCID "openid").
    if scope := _get_scope_from_params(params):
        common["scope"] = scope

    if credentials := _resolve_credentials(app, name, params):
        common["client_id"], common["client_secret"] = credentials

    remote = None
    if _value_is_in_endpoints("github.com", params):
        remote = GitHubRemoteApp(
            access_token_url=params.get(
                "access_token_url", "https://github.com/login/oauth/access_token"
            ),
            authorize_url=params.get(
                "authorize_url", "https://github.com/login/oauth/authorize"
            ),
            api_base_url=params.get("base_url", "https://api.github.com/"),
            **common,
        )
    elif _value_is_in_endpoints("orcid.org", params):
        remote = ORCIDRemoteApp(
            server_metadata="https://orcid.org/.well-known/openid-configuration",
            **common,
        )
    elif _value_is_in_endpoints("globus.org", params):
        remote = GlobusRemoteApp(
            access_token_url=params.get(
                "access_token_url", "https://auth.globus.org/v2/oauth2/token"
            ),
            authorize_url=params.get(
                "authorize_url", "https://auth.globus.org/v2/oauth2/authorize"
            ),
            api_base_url=params.get("base_url", "https://auth.globus.org/v2/"),
            **common,
        )
    elif _value_is_in_endpoints("cern.ch", params):
        remote = CernRemoteApp(
            base_url=params.get("base_url", "https://oauth.web.cern.ch"),
            **common,
        )
    else:
        remote = OIDCRemoteApp(
            server_metadata=_create_server_metadata_from_params(params),
            **common,
        )
        # TODO map to Keycloak, as that's quite popular

    return remote


def _resolve_credentials(app: App, name: str, params: dict) -> tuple[str, str] | None:
    """Resolve the credentials reference for a legacy entry."""
    # First: consumer_key & consumer_secret directly in params
    if "consumer_key" in params and "consumer_secret" in params:
        return params["consumer_key"], params["consumer_secret"]

    if app_key := params.get("app_key"):
        # Second: `${APP_KEY}: {consumer_key: ..., consumer_secret: ...}` in app.config
        creds = app.config[app_key]
        if "consumer_key" in creds and "consumer_secret" in creds:
            return creds["consumer_key"], creds["consumer_secret"]

        # Third: `${APP_KEY}_CONSUMER_KEY` & `${APP_KEY}_CONSUMER_SECRET` in app.config
        id_key, secret_key = f"{app_key}_CONSUMER_KEY", f"{app_key}_CONSUMER_SECRET"
        if id_key in app.config and secret_key in app.config:
            return app.config[id_key], app.config[secret_key]

    return None


def _value_is_in_endpoints(value: str, params: dict) -> bool:
    """Check if the given value is contained in any of the relevant endpoint URLs."""
    for key in ("base_url", "authorize_url", "access_token_url"):
        if key in params and value in str(params[key]):
            return True

    return False


def _get_scope_from_params(params: dict) -> str | list | None:
    """Fetch the scope from the ``params``."""
    scope = (params.get("request_token_params") or {}).get("scope")
    if scope is None:
        scope = params.get("scope")
    return scope


def _create_server_metadata_from_params(params: dict) -> ServerMetadata:
    """Create a ``ServerMetadata`` instance from the legacy ``params``."""
    return ServerMetadata(
        request_token_url=params.get("request_token_url") or "",
        request_token_params=params.get("request_token_params", {}) or {},
        access_token_url=params.get("access_token_url") or "",
        access_token_params=params.get("access_token_params") or {},
        refresh_token_url=params.get("refresh_token_url") or "",
        refresh_token_params=params.get("refresh_token_params") or {},
        authorize_url=params.get("authorize_url") or "",
        authorize_params=params.get("authorize_params") or {},
        api_base_url=params.get("base_url") or "",
        client_kwargs=params.get("client_kwargs") or {},
    )
