# SPDX-FileCopyrightText: 2026 TU Wien.
# SPDX-License-Identifier: MIT

"""Pre-configured :class:`RemoteApp` subclasses for well-known providers."""

from .eosc_aai import EoscAAIRemoteApp, EoscAAIStagingRemoteApp, EoscAAITestingRemoteApp
from .github import GitHubRemoteApp
from .globus import GlobusRemoteApp
from .keycloak import KeycloakRemoteApp
from .openaire_aai import OpenAIRERemoteApp, OpenAIRESandboxRemoteApp
from .orcid import ORCIDRemoteApp, ORCIDSandboxRemoteApp

__all__ = [
    "EoscAAIRemoteApp",
    "EoscAAIStagingRemoteApp",
    "EoscAAITestingRemoteApp",
    "GitHubRemoteApp",
    "GlobusRemoteApp",
    "KeycloakRemoteApp",
    "ORCIDRemoteApp",
    "ORCIDSandboxRemoteApp",
    "OpenAIRERemoteApp",
    "OpenAIRESandboxRemoteApp",
]
