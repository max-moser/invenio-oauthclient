# SPDX-FileCopyrightText: 2026 TU Wien.
# SPDX-License-Identifier: MIT

"""Pre-configured remote application for Keycloak (OIDC)."""

from ...data import GroupInfo, UserInfo
from ..oidc import OIDCRemoteApp


class KeycloakRemoteApp(OIDCRemoteApp):
    """Remote application for Keycloak login."""

    def __init__(
        self,
        realm_url: str,
        name: str = "keycloak",
        scope: str = "openid profile email",
        **kwargs,
    ):
        """Constructor."""
        server_metadata = realm_url.rstrip("/")
        if not server_metadata.endswith("/.well-known/openid-configuration"):
            server_metadata = f"{server_metadata}/.well-known/openid-configuration"

        server_metadata = kwargs.pop("server_metadata", server_metadata)

        super().__init__(
            name=name,
            server_metadata=server_metadata,
            scope=scope,
            **kwargs,
        )

    def _extract_roles(self, claims: dict) -> list[str]:
        """Extract the roles/group from the claims."""
        realm_access = claims.get("realm_access", {})
        roles = realm_access.get("roles") if isinstance(realm_access, dict) else []
        return roles or claims.get("groups") or []

    def _create_group_info(self, role: str):
        """Create a ``GroupInfo`` object for the given role."""
        return GroupInfo(
            id=f"{self.name}:{role}",
            name=role,
            description=f"Keycloak role ({self.name})",
        )

    def parse_user_info(self, id_token: dict, extra_user_info) -> UserInfo:
        """Build the Invenio user info from the Keycloak claims."""
        sub = id_token.get("sub") or extra_user_info.get("sub")
        email = id_token.get("email") or extra_user_info.get("email")
        full_name = id_token.get("name") or extra_user_info.get("name")
        username = id_token.get("preferred_username") or extra_user_info.get(
            "preferred_username"
        )

        return UserInfo(
            user={
                "email": email,
                "profile": {
                    "full_name": full_name,
                    "username": username,
                },
            },
            external_id=sub,
            external_method=self.name,
            extra_data={"keycloak_id": sub},
        )

    def get_groups(self, user_info: UserInfo, access_token: str) -> list[GroupInfo]:
        """Map Keycloak roles to unmanaged roles."""
        claims = self.client.token.get("userinfo", {}) if self.client.token else {}
        return [self._create_group_info(role) for role in self._extract_roles(claims)]
