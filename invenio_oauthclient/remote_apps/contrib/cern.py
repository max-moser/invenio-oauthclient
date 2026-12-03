# SPDX-FileCopyrightText: 2026 TU Wien.
# SPDX-License-Identifier: MIT

"""Pre-configured remote application for the legacy CERN provider (OAuth2)."""

import re

from flask import current_app

from ...data import GroupInfo, LazyDict, ServerMetadata, UserInfo
from ...errors import OAuthCERNRejectedAccountError
from ..base import RemoteApp


class CernRemoteApp(RemoteApp):
    """Remote application for CERN OAuth2 login."""

    def __init__(
        self,
        base_url: str = "https://oauth.web.cern.ch",
        resource_api_url: str = "https://oauthresource.web.cern.ch/api/Me",
        name: str = "cern",
        scope: str = "Name Email Bio Groups",
        title: str = "CERN",
        description: str = "Connecting to CERN Organization.",
        logout_url: str = "https://login.cern.ch/adfs/ls/?wa=wsignout1.0",
        resource_schema: str = "http://schemas.xmlsoap.org/claims/",
        token_resource_key: str = "_cern_resource",
        hidden_groups: list[str] | None = None,
        hidden_group_regexes: list[re.Pattern] | None = None,
        allowed_identity_classes: list[str] | None = None,
        **kwargs,
    ):
        """Constructor."""
        base_url = base_url.rstrip("/")
        super().__init__(
            name=name,
            server_metadata=ServerMetadata(
                access_token_url=f"{base_url}/OAuth/Token",
                authorize_url=f"{base_url}/OAuth/Authorize",
                api_base_url=base_url,
                request_token_params={"scope": scope},
                authorize_params={"show_login": "true"},
            ),
            scope=scope,
            title=title,
            description=description,
            logout_url=logout_url,
            **kwargs,
        )

        if allowed_identity_classes is None:
            allowed_identity_classes = ["CERN Registered", "CERN Shared"]

        if hidden_group_regexes is None:
            hidden_group_regexes = [
                re.compile(r"Users by Letter [A-Z]"),
                re.compile(r"building-[\d]+"),
                re.compile(r"Users by Home CERNHOME[A-Z]"),
            ]

        if hidden_groups is None:
            hidden_groups = [
                "All Exchange People",
                "CERN Users",
                "cern-computing-postmasters",
                "cern-nice2000-postmasters",
                "CMF FrontEnd Users",
                "CMF_NSC_259_NSU",
                "Domain Users",
                "GP Apply Favorites Redirection",
                "GP Apply NoAdmin",
                "info-terminalservices",
                "info-terminalservices-members",
                "IT Web IT",
                "NICE Deny Enforce Password-protected Screensaver",
                "NICE Enforce Password-protected Screensaver",
                "NICE LightWeight Authentication WS Users",
                "NICE MyDocuments Redirection (New)",
                "NICE Profile Redirection",
                "NICE Terminal Services Users",
                "NICE Users",
                "NICE VPN Users",
            ]

        self.hidden_groups = hidden_groups
        self.hidden_group_regexes = hidden_group_regexes
        self.allowed_identity_classes = allowed_identity_classes
        self.resource_api_url = resource_api_url
        self.resource_schema = resource_schema
        self.token_resource_key = token_resource_key

    def _get_resource_api_dict(self) -> dict:
        """Query the CERN resource API and normalize the ``Type``/``Value`` list."""
        # TODO align more with the old implementation
        data = self.client.get(self.resource_api_url).json()
        if not isinstance(data, list):
            return data

        result = {}
        for item in data:
            key = item["Type"].replace(self.resource_schema, "")
            result.setdefault(key, [])
            result[key].append(item["Value"])
        return result

    def _get_resource(self, access_token: str) -> dict:
        """Fetch and cache the CERN resource dictionary (request-scoped)."""
        # NOTE client.token is supposedly request-scoped via flask.g;
        #      the old mechanism was session-scoped;
        #      the shorter lifespan now is fine here because the call sites are limited (not every request);
        #      adding back the periodic sync will likely also require a different mechanism anyway (timestamps in the session)
        token = self.client.token
        if token and self.token_resource_key in token:
            return token[self.token_resource_key]

        try:
            data = self._get_resource_api_dict()
        except Exception:
            current_app.logger.exception("Could not get user info from CERN")
            data = {}

        if token is not None:
            token[self.token_resource_key] = data
        return data

    def get_more_user_info(self, access_token: str) -> dict:
        """Fetch the user info from the CERN resource API."""
        return self._get_resource(access_token)

    def parse_user_info(self, id_token: dict, extra_user_info: LazyDict) -> UserInfo:
        """Build the Invenio user info from the CERN resource claims.

        This combines the old ``_account_info()`` and ``fetch_extra_data()``.
        """
        data = dict(extra_user_info)

        identity_cls = data.get("IdentityClass", [None])[0]
        if identity_cls is None or identity_cls not in self.allowed_identity_classes:
            raise OAuthCERNRejectedAccountError(
                f"Identity class {identity_cls} is not one of {self.allowed_identity_classes}",
                self,
                None,
            )

        email = data["EmailAddress"][0]
        person_id = data.get("PersonID", [None])[0]
        external_id = (data.get("uidNumber") or data.get("PersonID") or [None])[0]
        username = data["CommonName"][0]
        name = data["DisplayName"][0]

        return UserInfo(
            user={
                "email": email.lower(),
                "profile": {"username": username, "full_name": name},
            },
            external_id=external_id,
            external_method=self.name,
            extra_data={
                "external_id": external_id,
                "person_id": person_id,
                "identity_class": identity_cls,
                "department": data.get("Department", [None])[0],
            },
        )

    def _fetch_groups(self, groups: list[str]) -> list[str]:
        """Prepare list of allowed group names."""
        hidden_groups = self.hidden_groups
        hidden_regexes = self.hidden_group_regexes

        groups = [g for g in groups if g not in hidden_groups]
        filter_groups = [
            g for g in groups for regex in hidden_regexes if regex.match(g)
        ]

        return [g for g in groups if g not in filter_groups]

    def get_groups(self, user_info: UserInfo, access_token: str) -> list[GroupInfo]:
        """Get the user's unmanaged groups from the CERN OAuth2 provider."""
        # TODO check with `account_groups_and_extra_data(...)`; looks quite different
        data = self._get_resource(access_token)
        return [
            GroupInfo(
                id=f"{self.name}:{group}",
                name=group,
                description=f"CERN group ({self.name})",
            )
            for group in self._fetch_groups(data.get("Group", []))
        ]


def CernSandboxRemoteApp(**kwargs):
    """Build a CERN remote app pointed at the CERN sandbox."""
    return CernRemoteApp(
        base_url="https://test-oauth.web.cern.ch/",
        name=kwargs.pop("name", "cern-sandbox"),
        **kwargs,
    )
