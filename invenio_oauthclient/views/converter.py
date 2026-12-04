# SPDX-FileCopyrightText: 2026 TU Wien.
# SPDX-License-Identifier: MIT

"""URL converters for the OAuth client blueprints."""

from werkzeug.routing import BaseConverter, ValidationError

from ..proxies import current_oauthclient
from ..remote_apps.base import RemoteApp


class RemoteAppConverter(BaseConverter):
    """Endpoint converter validating that the remote app is known."""

    def to_python(self, value: str) -> RemoteApp:
        """Resolve a URL parameter to a registered ``RemoteApp`` instance."""
        try:
            return current_oauthclient.clients[value]
        except KeyError:
            raise ValidationError(f"{value} is not a known remote app")

    def to_url(self, value: RemoteApp | str) -> str:
        """Render a ``RemoteApp`` instance back to its name for URL building."""
        if isinstance(value, RemoteApp):
            return value.name
        return value
