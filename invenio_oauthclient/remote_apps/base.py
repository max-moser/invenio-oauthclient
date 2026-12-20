# SPDX-FileCopyrightText: 2026 TU Wien.
# SPDX-License-Identifier: MIT

"""Base classes for ``RemoteApp``-based providers."""

from abc import ABC
from collections.abc import Callable
from dataclasses import asdict
from datetime import datetime

from authlib.integrations.flask_client import FlaskOAuth2App, OAuth
from authlib.oauth2.client import OAuth2Client
from flask import session
from invenio_accounts.models import User
from invenio_db import db
from sqlalchemy import exists

from ..data import GroupInfo, LazyDict, ServerMetadata, UserInfo
from ..models import RemoteAccount, RemoteToken, UserIdentity


class RemoteApp(ABC):
    """Base class that wraps an Authlib ``FlaskOAuth2App`` with app-specific logic."""

    def __init__(
        self,
        name: str,
        server_metadata: str | ServerMetadata,
        client_id: str | None = None,
        client_secret: str | None = None,
        scope: list[str] | str = "",
        hidden: bool | Callable[[], bool] = False,
        link_only: bool = False,
        precedence_mask: dict | None = None,
        signup_options: dict | None = None,
        title: str = "",
        description: str = "",
        icon: str = "",
        client_kwargs: dict | None = None,
        logout_url: str | None = None,
    ):
        """Initialize the remote app configuration."""
        self.name = name
        self.client_id = client_id
        self.client_secret = client_secret
        self.scope = scope if isinstance(scope, str) else " ".join(scope)
        self._hidden = hidden
        self.link_only = link_only
        self.precedence_mask = precedence_mask or {}
        self.signup_options = (
            signup_options
            if signup_options is not None
            else {"auto_confirm": True, "send_register_msg": True}
        )

        self.title = title or self.name.title()
        self.description = description
        self.icon = icon

        self.server_metadata_url = None
        self.server_metadata = {}
        self.client = None
        self.registration_form = None
        self.client_kwargs = client_kwargs or {}
        self.logout_url = logout_url

        if isinstance(server_metadata, str):
            self.server_metadata_url = self.ensure_discovery_url(server_metadata)
        else:
            self.server_metadata = asdict(server_metadata)
            self.client_kwargs.update(self.server_metadata.pop("client_kwargs", {}))

    @property
    def is_hidden(self):
        """Check if the remote app is (currently) hidden."""
        if callable(self._hidden):
            return self._hidden()
        else:
            return self._hidden

    def ensure_discovery_url(self, url: str) -> str:
        """Return a full OIDC discovery URL for the given issuer/discovery URL."""
        suffix = ".well-known/openid-configuration"

        if not url or url.endswith(suffix):
            return url

        return f"{url.rstrip('/')}/{suffix}"

    def register(self, oauth: OAuth) -> FlaskOAuth2App:
        """Register this remote app with an Authlib ``OAuth`` instance."""
        # Drop unset metadata values so that, e.g., an empty ``userinfo_endpoint``
        # default does not get spread into ``oauth.register`` (which would break
        # ``client.userinfo()`` on providers using fixed ``server_metadata``).
        metadata = {key: value for key, value in self.server_metadata.items() if value}
        self.client = oauth.register(
            self.name,
            overwrite=False,
            server_metadata_url=self.server_metadata_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
            client_kwargs={
                "scope": self.scope,
                **self.client_kwargs,
            },
            compliance_fix=self.register_compliance_fixes,
            **metadata,
        )
        return self.client

    def register_compliance_fixes(self, session: OAuth2Client) -> None:
        """Register compliance fixes for the ``authlib`` client."""

    def refresh_token(self, refresh_token: str, **kwargs) -> dict:
        """Refresh an access token via the underlying Authlib client."""
        with self.client._get_oauth_client() as client_session:
            return client_session.refresh_token(refresh_token, **kwargs)

    def get_groups(self, user_info: UserInfo, access_token: str) -> list[GroupInfo]:
        """Get the unmanaged groups/roles for the user.

        Note that for any login, there can only be one "active" provider (namely
        the one that was used to log in), whose unmanaged groups will be kept in the
        session.
        If a user has several providers linked in their account, only the active
        provider will take effect regarding unmanaged roles.
        """
        return []

    def get_more_user_info(self, access_token: str) -> dict:
        """Fetch more user info if the ID token was not enough.

        This method will be used lazily if the initially provided user information
        (e.g. via the ID token) is not enough.
        In the case of OIDC, this will typically query the ``userinfo`` endpoint.
        For OAuth2 applications, this may require specific handling.
        """

    def parse_user_info(self, id_token: dict, extra_user_info: LazyDict) -> UserInfo:
        """Translate the received user information to what Invenio expects.

        The provided ``user_info`` lazy dictionary will only call its backing source
        if it gets accessed.
        So if the information from the ``id_token`` is sufficient, simply not accessing
        the ``extra_user_info`` values may save a network round trip.
        """

    def update_user_info(
        self, user: User, user_info: UserInfo, access_token: str
    ) -> None:
        """Refresh stored user information on every login.

        This hook runs on each (successful) login, after registration.
        Subclasses may override it to e.g. re-fetch the user's profile from the
        provider and update the user's account data  or``RemoteAccount`` extra data.
        """

    def resolve_matching_user(
        self, user_info: UserInfo, access_token: str | None = None
    ) -> User | None:
        """Find the local user that matches the given remote user info.

        This method is called as a fallback to find a a local user matching the
        given information, if the dedicated database models for linking local users
        with external accounts fails.
        By default, matching via email addresses is attempted (but only considering
        users that don't have a ``UserIdentity`` for this remote app yet).
        """
        is_unlinked = ~exists().where(
            UserIdentity.id_user == User.id,
            UserIdentity.method == self.name,
        )

        if email := user_info.user.get("email"):
            return db.session.scalars(
                db.select(User).where(is_unlinked, User.email == email)
            ).one_or_none()

    def finalize_login(
        self,
        user: User,
        user_info: UserInfo,
        access_token: str,
        refresh_token: str | None = None,
        expires_at: datetime | None = None,
    ) -> None:
        """Persist the ``UserIdentity`` and ``RemoteToken`` for the given user."""
        user_identity = (
            db.session.query(UserIdentity)
            .filter(UserIdentity.user == user, UserIdentity.method == self.name)
            .one_or_none()
        )
        if user_identity:
            user_identity.id = user_info.external_id
        else:
            UserIdentity.create(user, self.name, user_info.external_id)

        # Explicitly set the external ID in the extra data, to make it easier later
        # to query for the UserIdentity via the RemoteAccount
        user_info.extra_data.setdefault("external_id", user_info.external_id)
        if remote_token := RemoteToken.get(user.id, self.client_id):
            remote_token.update_token(
                token=access_token,
                secret="",
                refresh_token=refresh_token,
                expires=expires_at,
            )
            remote_token.remote_account.extra_data = user_info.extra_data
        else:
            RemoteToken.create(
                user.id,
                self.client_id,
                token=access_token,
                extra_data=user_info.extra_data,
                refresh_token=refresh_token,
                expires=expires_at,
                secret="",
            )

    def handle_disconnect(self, remote_account: RemoteAccount | None) -> None:
        """Handle the unlinking of the given remote account.

        By default, this simply removes the user's unmanaged roles from the session.
        """
        session_key = "unmanaged_roles_ids"
        unmanaged_roles_ids = session.get(session_key) or set()
        prefix = f"{self.name}:"

        other_unmanaged_roles_ids = {
            rid for rid in unmanaged_roles_ids if not rid.startswith(prefix)
        }

        if other_unmanaged_roles_ids:
            session[session_key] = other_unmanaged_roles_ids
        else:
            session.pop(session_key, None)
