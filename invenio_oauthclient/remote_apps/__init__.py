from .base import RemoteApp as BaseRemoteApp
from .contrib import (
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
