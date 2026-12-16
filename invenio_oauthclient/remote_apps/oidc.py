# SPDX-FileCopyrightText: 2026 TU Wien.
# SPDX-License-Identifier: MIT

"""Base remote app implementation for OpenID Connect providers."""

from flask import current_app
from requests import HTTPError

from ..data import UserInfo
from .base import RemoteApp


class OIDCRemoteApp(RemoteApp):
    """A remote app that speaks the OpenID Connect protocol."""

    def get_more_user_info(self, access_token: str) -> dict:
        """Fetch additional user info from the provider's ``userinfo`` endpoint."""
        try:
            remote_user_info = self.client.userinfo()
            return dict(remote_user_info)
        except HTTPError:
            current_app.logger.exception("Could not fetch more user information")
            return {}

    def parse_user_info(self, id_token: dict, extra_user_info: dict) -> UserInfo:
        """Translate the OpenID Connect claims into an Invenio ``UserInfo``."""
        email = id_token.get("email") or extra_user_info["email"]
        full_name = id_token.get("name") or extra_user_info.get("name")
        username = id_token.get("preferred_username") or extra_user_info.get(
            "preferred_username"
        )
        affiliations = (
            id_token.get("affiliation") or extra_user_info.get("affiliation") or ""
        )

        user = {
            "email": email,
            "profile": {
                "username": (username or email.split("@")[0]).replace(".", "_"),
                "full_name": full_name,
                "affiliations": affiliations,
            },
        }
        external_id = id_token.get("sub") or extra_user_info["sub"]
        external_method = self.name
        extra_data = {}

        return UserInfo(user, external_id, external_method, extra_data)
