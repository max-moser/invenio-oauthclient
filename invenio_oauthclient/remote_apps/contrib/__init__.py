# SPDX-FileCopyrightText: 2026 TU Wien.
# SPDX-License-Identifier: MIT

"""Pre-configured :class:`RemoteApp` subclasses for well-known providers."""

from .github import GitHubRemoteApp
from .orcid import ORCIDRemoteApp, ORCIDSandboxRemoteApp

__all__ = [
    "GitHubRemoteApp",
    "ORCIDRemoteApp",
    "ORCIDSandboxRemoteApp",
]
