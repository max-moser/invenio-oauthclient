from .base import RemoteApp as BaseRemoteApp
from .contrib import GitHubRemoteApp, ORCIDRemoteApp, ORCIDSandboxRemoteApp
from .oidc import OIDCRemoteApp

__all__ = [
    "BaseRemoteApp",
    "GitHubRemoteApp",
    "OIDCRemoteApp",
    "ORCIDRemoteApp",
    "ORCIDSandboxRemoteApp",
]
