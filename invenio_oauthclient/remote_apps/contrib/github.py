# SPDX-FileCopyrightText: 2026 TU Wien.
# SPDX-License-Identifier: MIT

"""Pre-configured remote application for GitHub (OAuth2)."""

from collections.abc import Iterable

from flask import current_app
from github3 import login
from github3.users import Email

from ...data import LazyDict, ServerMetadata, UserInfo
from ..base import RemoteApp


class GitHubRemoteApp(RemoteApp):
    """Remote application for GitHub OAuth2 login."""

    def __init__(
        self,
        access_token_url: str = "https://github.com/login/oauth/access_token",
        authorize_url: str = "https://github.com/login/oauth/authorize",
        api_base_url: str = "https://api.github.com/",
        scope: str = "user,user:email",
        title: str = "GitHub",
        description: str = "Software collaboration platform.",
        icon: str = "fa fa-github",
        **kwargs,
    ):
        """Constructor."""
        super().__init__(
            name="github",
            server_metadata=ServerMetadata(
                access_token_url=access_token_url,
                authorize_url=authorize_url,
                api_base_url=api_base_url,
                request_token_params={"scope": scope},
            ),
            scope=scope,
            title=title,
            description=description,
            icon=icon,
            **kwargs,
        )

    def _get_best_email(self, emails: Iterable[Email]) -> Email:
        """Get the "best" (i.e. verified/primary) email address from the account."""
        verified_emails = sorted(
            [e for e in emails if e.verified], key=lambda e: e.email
        )
        first_verified_email, *_ = verified_emails + [None]
        primary_verified_email, *_ = [e for e in verified_emails if e.primary] + [None]

        if primary_verified_email is not None:
            return primary_verified_email
        else:
            return first_verified_email

    def get_more_user_info(self, access_token: str) -> dict:
        """Fetch more user info if the ID token was not enough."""
        try:
            session = login(token=access_token)
            user_info = session.me()

            return {
                "login": user_info.login,
                "name": user_info.name,
                "id": str(user_info.id),
                "email": self._get_best_email(session.emails()).email,
            }
        except Exception:
            current_app.logger.exception("Could not get user info from GitHub")
            return {}

    def parse_user_info(self, id_token: dict, extra_user_info: LazyDict) -> UserInfo:
        """Build the Invenio user info from the GitHub profile."""
        return UserInfo(
            user={
                "active": True,
                "email": extra_user_info["email"],
                "username": extra_user_info["login"],
                "user_profile": {
                    "full_name": extra_user_info["name"],
                },
            },
            external_id=extra_user_info["id"],
            external_method=self.name,
            extra_data={
                # same as the old github contrib
                "login": extra_user_info["login"],
                "id": extra_user_info["id"],
            },
        )
