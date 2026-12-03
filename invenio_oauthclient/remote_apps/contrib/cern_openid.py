# SPDX-FileCopyrightText: 2026 TU Wien.
# SPDX-License-Identifier: MIT

"""Pre-configured remote application for CERN (OpenID Connect / Keycloak)."""

import jwt
from requests import HTTPError

from ...data import GroupInfo, LazyDict, UserInfo
from ...errors import OAuthCERNRejectedAccountError
from .keycloak import KeycloakRemoteApp


class CernOpenIDRemoteApp(KeycloakRemoteApp):
    """Remote application for CERN OIDC login."""

    def __init__(
        self,
        realm_url: str = "https://auth.cern.ch/auth/realms/cern",
        name: str = "cern_openid",
        scope: str = "openid profile email",
        title: str = "CERN",
        description: str = "Connecting to CERN Organization.",
        logout_url: str = (
            "https://auth.cern.ch/auth/realms/cern/protocol/openid-connect/logout"
        ),
        allowed_roles: list[str] | None = None,
        token_cache_key: str = "_cern_openid_userinfo",
        openid_jwt_decode_params: dict | None = None,
        signup_options: dict | None = None,
        **kwargs,
    ):
        """Constructor."""
        if allowed_roles is None:
            allowed_roles = ["cern_user"]

        if openid_jwt_decode_params is None:
            openid_jwt_decode_params = {
                "options": {"verify_signature": False, "verify_aud": False},
                "algorithms": ["HS256", "RS256"],
            }

        if signup_options is None:
            signup_options = {"auto_confirm": True, "send_register_msg": False}

        super().__init__(
            realm_url=realm_url,
            name=name,
            scope=scope,
            title=title,
            description=description,
            logout_url=logout_url,
            signup_options=signup_options,
            **kwargs,
        )

        self.allowed_roles = allowed_roles
        self.token_cache_key = token_cache_key
        self.openid_jwt_decode_params = openid_jwt_decode_params

    def _extract_roles(self, claims: dict) -> list[str]:
        """Read the CERN roles from the user claims."""
        return claims.get("cern_roles") or []

    def _get_userinfo(self, access_token: str) -> dict:
        """Fetch the CERN claims and cache them for the request.

        The claims come from two sources that get merged together:
        A query to the userinfo endpoint, and the decoded access token JWT.
        """
        token = self.client.token
        if token and self.token_cache_key in token:
            return token[self.token_cache_key]

        try:
            data = self.client.userinfo() or {}
        except HTTPError:
            data = {}

        if access_token := (token or {}).get("access_token"):
            try:
                data.update(jwt.decode(access_token, **self.openid_jwt_decode_params))
            except jwt.PyJWTError:
                pass

        if token is not None:
            token[self.token_cache_key] = data

        return data

    def get_more_user_info(self, access_token: str) -> dict:
        """Merge the ``userinfo`` output with the decoded access token."""
        return self._get_userinfo(access_token)

    def parse_user_info(self, id_token: dict, extra_user_info: LazyDict) -> UserInfo:
        """Build the Invenio user info from the CERN OIDC claims."""
        cern_roles = id_token.get("cern_roles") or extra_user_info.get("cern_roles")
        if cern_roles is None or not set(cern_roles).issubset(self.allowed_roles):
            raise OAuthCERNRejectedAccountError(
                f"User roles {cern_roles} are not one of {self.allowed_roles}",
                self,
                None,
            )

        email = id_token.get("email") or extra_user_info.get("email")
        external_id = id_token.get("cern_upn") or extra_user_info.get("cern_upn")
        username = id_token.get("preferred_username") or extra_user_info.get(
            "preferred_username"
        )
        full_name = id_token.get("name") or extra_user_info.get("name")
        person_id = id_token.get("cern_person_id") or extra_user_info.get(
            "cern_person_id"
        )

        return UserInfo(
            user={
                "email": email.lower(),
                "profile": {"username": username, "full_name": full_name},
            },
            external_id=external_id,
            external_method=self.name,
            extra_data={
                "external_id": external_id,
                "person_id": person_id,
            },
        )

    def get_groups(self, user_info: UserInfo, access_token: str) -> list[GroupInfo]:
        """Get the user's unmanaged groups from the CERN OIDC provider."""
        claims = self._get_userinfo(access_token)
        return [
            GroupInfo(
                id=f"{self.name}:{role}",
                name=role,
                description=f"CERN role ({self.name})",
            )
            for role in self._extract_roles(claims)
        ]
