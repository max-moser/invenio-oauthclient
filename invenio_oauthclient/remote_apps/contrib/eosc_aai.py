# SPDX-FileCopyrightText: 2026 TU Wien.
# SPDX-License-Identifier: MIT

"""Pre-configured remote application for EOSC AAI (OIDC + PKCE)."""

from ...data import GroupInfo, LazyDict, UserInfo
from ..oidc import OIDCRemoteApp


class EoscAAIRemoteApp(OIDCRemoteApp):
    """Remote application for EOSC AAI login."""

    def __init__(
        self,
        base_url: str = "https://proxy.aai.open-science-cloud.ec.europa.eu",
        name: str = "eosc_aai",
        scope: str = "openid profile email entitlements",
        title: str = "EOSC AAI",
        description: str = "European Open Science Cloud Authentication and Authorization Infrastructure.",
        icon: str = "images/oauthclient/eosc.svg",
        precedence_mask: dict | None = None,
        signup_options: dict | None = None,
        client_kwargs: dict | None = None,
        **kwargs,
    ):
        """Constructor."""
        server_metadata = base_url.rstrip("/")
        if not server_metadata.endswith("/.well-known/openid-configuration"):
            server_metadata = f"{server_metadata}/.well-known/openid-configuration"

        server_metadata = kwargs.pop("server_metadata", server_metadata)

        if precedence_mask is None:
            precedence_mask = {"email": False}

        if signup_options is None:
            signup_options = {"auto_confirm": False, "send_register_msg": True}

        if client_kwargs is None:
            # Add PKCE parameters to the authorization request;
            # Authlib handles the implementation for us
            client_kwargs = {"code_challenge_method": "S256"}

        super().__init__(
            name=name,
            server_metadata=server_metadata,
            scope=scope,
            title=title,
            description=description,
            icon=icon,
            precedence_mask=precedence_mask,
            signup_options=signup_options,
            client_kwargs=client_kwargs,
            **kwargs,
        )

    def _create_group_info(self, role: str):
        """Create a ``GroupInfo`` object for the given role."""
        return GroupInfo(
            id=f"{self.name}:{role}",
            name=role,
            description=f"EOSC entitlement ({self.name})",
        )

    def parse_user_info(self, id_token: dict, extra_user_info: LazyDict) -> UserInfo:
        """Build the Invenio user info from the EOSC claims."""
        # Note: The old implementation first tried fetching info from the userinfo
        #       endpoint, and parsed the ID token as a fallback;
        #       with Authlib, the ID token parsing is done immediately *before* the
        #       userinfo endpoint gets queried
        sub = id_token.get("sub") or extra_user_info.get("sub")
        email = id_token.get("email") or extra_user_info.get("email")
        full_name = id_token.get("name") or extra_user_info.get("name")
        given_name = id_token.get("given_name") or extra_user_info.get("given_name")
        family_name = id_token.get("family_name") or extra_user_info.get("family_name")
        eunode_projects = id_token.get("eunode_projects") or extra_user_info.get(
            "eunode_projects"
        )
        entitlements = id_token.get("entitlements") or extra_user_info.get(
            "entitlements"
        )

        return UserInfo(
            user={
                "email": email,
                "profile": {
                    "full_name": full_name,
                    "given_name": given_name,
                    "family_name": family_name,
                },
            },
            external_id=sub,
            external_method=self.name,
            extra_data={
                "sub": sub,
                "full_name": full_name,
                "given_name": given_name,
                "family_name": family_name,
                "email": email,
                "eunode_projects": eunode_projects,
                "entitlements": entitlements,
            },
        )

    def get_groups(self, user_info: UserInfo, access_token: str) -> list[GroupInfo]:
        """Map EOSC AAI entitlements to unmanaged roles."""
        claims = self.client.token.get("userinfo", {}) if self.client.token else {}
        entitlements = claims.get("entitlements") or []

        if not entitlements:
            # If the entitlements are only available through the userinfo endpoint
            # but not the ID token, try to fetch that
            claims = self.get_more_user_info(access_token)
            entitlements = claims.get("entitlements") or []

        return [self._create_group_info(entitlement) for entitlement in entitlements]


def EoscAAITestingRemoteApp(**kwargs):
    """Build an EOSC AAI remote app pointed at the testing environment."""
    return EoscAAIRemoteApp(
        base_url="https://proxy.testing.eosc-federation.eu", **kwargs
    )


def EoscAAIStagingRemoteApp(**kwargs):
    """Build an EOSC AAI remote app pointed at the staging environment."""
    return EoscAAIRemoteApp(
        base_url="https://proxy.staging.eosc-federation.eu", **kwargs
    )
