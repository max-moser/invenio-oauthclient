# SPDX-FileCopyrightText: 2026 TU Wien.
# SPDX-License-Identifier: MIT

"""Pre-configured remote application for ORCID (OIDC)."""

from ...data import LazyDict, UserInfo
from ..oidc import OIDCRemoteApp


class ORCIDRemoteApp(OIDCRemoteApp):
    """Remote application for ORCID login."""

    def __init__(
        self,
        server_metadata: str = "https://orcid.org/.well-known/openid-configuration",
        name: str = "orcid",
        title: str = "ORCID",
        description: str = "Connecting Research and Researchers.",
        scope: str = "openid",
        icon: str = "images/oauthclient/orcid.svg",
        precedence_mask: dict | None = None,
        signup_options: dict | None = None,
        **kwargs,
    ):
        """Constructor."""
        if precedence_mask is None:
            precedence_mask = {"email": False}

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

    def parse_user_info(self, id_token: dict, extra_user_info: LazyDict) -> UserInfo:
        """Build the Invenio user info from the ORCID claims."""
        external_id = id_token.get("sub") or extra_user_info.get("sub")
        full_name = id_token.get("name") or extra_user_info.get("name")
        email = id_token.get("email") or extra_user_info.get("email")

        return UserInfo(
            user={
                "email": email,
                "profile": {"full_name": full_name},
            },
            external_id=external_id,
            external_method=self.name,
            extra_data={"orcid": external_id, "full_name": full_name},
        )


def ORCIDSandboxRemoteApp(**kwargs):
    """Build an ORCID remote app pointed at the ORCID sandbox."""
    return ORCIDRemoteApp(
        server_metadata="https://sandbox.orcid.org/.well-known/openid-configuration",
        name=kwargs.pop("name", "orcid-sandbox"),
        title=kwargs.pop("title", "ORCID Sandbox"),
        **kwargs,
    )
