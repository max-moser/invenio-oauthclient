# SPDX-FileCopyrightText: 2026 TU Wien.
# SPDX-License-Identifier: MIT

"""Pre-configured remote application Globus (OAuth2)."""

from ...data import LazyDict, ServerMetadata, UserInfo
from ..base import RemoteApp


class GlobusRemoteApp(RemoteApp):
    """Remote application for Globus login."""

    def __init__(
        self,
        access_token_url: str = "https://auth.globus.org/v2/oauth2/token",
        authorize_url: str = "https://auth.globus.org/v2/oauth2/authorize",
        api_base_url: str = "https://auth.globus.org/v2/",
        user_info_url: str = "https://auth.globus.org/v2/oauth2/userinfo",
        identities_url: str = "https://auth.globus.org/v2/api/identities",
        scope: str = "openid email profile",
        name: str = "globus",
        title: str = "Globus",
        description: str = "Research data management simplified.",
        **kwargs,
    ):
        """Constructor."""
        super().__init__(
            name=name,
            server_metadata=ServerMetadata(
                access_token_url=access_token_url,
                authorize_url=authorize_url,
                api_base_url=api_base_url,
            ),
            scope=scope,
            title=title,
            description=description,
            **kwargs,
        )
        self.user_info_url = user_info_url
        self.identities_url = identities_url

    def get_more_user_info(self, access_token: str) -> dict:
        """Return the Globus user info and resolved identity UUID."""
        info = self.client.get(self.user_info_url).json()
        username, *_ = info["preferred_username"].split("@")

        # Resolve the Globus UUID via the user's email address
        response = self.client.get(
            f"{self.identities_url}?usernames={info['preferred_username']}"
        )
        data = response.json()
        user_id = data["identities"][0]["id"]

        return {
            "user": {
                "email": info["email"],
                "profile": {"username": username, "full_name": info["name"]},
            },
            "external_id": user_id,
            "login": username,
            "id": user_id,
        }

    def parse_user_info(self, id_token: dict, extra_user_info: LazyDict) -> UserInfo:
        """Build the Invenio user info from the Globus profile."""
        data = dict(extra_user_info)
        return UserInfo(
            user=data["user"],
            external_id=data["external_id"],
            external_method=self.name,
            extra_data={"login": data["login"], "id": data["id"]},
        )
