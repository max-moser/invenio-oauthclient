# SPDX-FileCopyrightText: 2026 TU Wien.
# SPDX-License-Identifier: MIT

"""Pre-configured remote application for OpenAIRE AAI (OIDC)."""

from ...data import GroupInfo, UserInfo
from ..oidc import OIDCRemoteApp


class OpenAIRERemoteApp(OIDCRemoteApp):
    """Remote application for OpenAIRE AAI login."""

    def __init__(
        self,
        base_url: str = "https://aai.openaire.eu",
        name: str = "openaire_aai",
        scope: str = "openid profile email orcid",
        title: str = "OpenAIRE",
        description: str = "Open Science Services.",
        precedence_mask: dict | None = None,
        signup_options: dict | None = None,
        icon: str = "images/oauthclient/openaire.svg",
        **kwargs,
    ):
        """Constructor."""
        server_metadata = base_url.rstrip("/")
        if not server_metadata.endswith("/.well-known/openid-configuration"):
            server_metadata = f"{server_metadata}/.well-known/openid-configuration"

        server_metadata = kwargs.pop("server_metadata", server_metadata)

        if precedence_mask is None:
            precedence_mask = {"email": True}

        if signup_options is None:
            signup_options = {"auto_confirm": False, "send_register_msg": True}

        super().__init__(
            name=name,
            server_metadata=server_metadata,
            scope=scope,
            title=title,
            description=description,
            icon=icon,
            precedence_mask=precedence_mask,
            signup_options=signup_options,
            **kwargs,
        )

    def _get_entitlements(self, claims: dict) -> list[str]:
        """Extract the entitlements from claims."""
        return claims.get("entitlements") or claims.get("eduperson_entitlement") or []

    def _create_group_info(self, role: str):
        """Create a ``GroupInfo`` object for the given role."""
        return GroupInfo(
            id=f"{self.name}:{role}",
            name=role,
            description="OpenAIRE entitlement",
        )

    def parse_user_info(self, id_token: dict, extra_user_info) -> UserInfo:
        """Build the Invenio user info from the OpenAIRE claims."""
        sub = id_token.get("sub") or extra_user_info.get("sub")
        email = id_token.get("email") or extra_user_info.get("email")
        full_name = id_token.get("name") or extra_user_info.get("name")

        return UserInfo(
            user={
                "email": email,
                "profile": {
                    "full_name": full_name,
                },
            },
            external_id=sub,
            external_method=self.name,
            extra_data={"id": sub},
        )

    def get_groups(self, user_info: UserInfo, access_token: str) -> list[GroupInfo]:
        """Map OpenAIRE entitlements to unmanaged roles."""
        claims = self.client.token.get("userinfo", {}) if self.client.token else {}
        entitlements = self._get_entitlements(claims)
        return [self._create_group_info(entitlement) for entitlement in entitlements]


def OpenAIRESandboxRemoteApp(**kwargs):
    """Build an OpenAIRE AAI remote app pointed at the sandbox."""
    return OpenAIRERemoteApp(
        base_url="https://beta.aai.openaire.eu",
        **kwargs,
    )
