"""Pre-configured remote applications for the OAuth client."""

from .base import RemoteApp as BaseRemoteApp
from .contrib import (
    CernOpenIDRemoteApp,
    CernRemoteApp,
    CernSandboxRemoteApp,
    EoscAAIRemoteApp,
    EoscAAIStagingRemoteApp,
    EoscAAITestingRemoteApp,
    GitHubRemoteApp,
    GlobusRemoteApp,
    KeycloakRemoteApp,
    OpenAIRERemoteApp,
    OpenAIRESandboxRemoteApp,
    ORCIDRemoteApp,
    ORCIDSandboxRemoteApp,
)
from .oidc import OIDCRemoteApp

__all__ = [
    "BaseRemoteApp",
    "CernOpenIDRemoteApp",
    "CernRemoteApp",
    "CernSandboxRemoteApp",
    "EoscAAIRemoteApp",
    "EoscAAIStagingRemoteApp",
    "EoscAAITestingRemoteApp",
    "GitHubRemoteApp",
    "GlobusRemoteApp",
    "KeycloakRemoteApp",
    "OIDCRemoteApp",
    "ORCIDRemoteApp",
    "ORCIDSandboxRemoteApp",
    "OpenAIRERemoteApp",
    "OpenAIRESandboxRemoteApp",
]
