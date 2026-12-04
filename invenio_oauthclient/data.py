"""Data structures used by the OAuth client."""

from collections import UserDict
from dataclasses import dataclass, field


@dataclass
class UserInfo:
    """The normalized user information extracted from a remote provider."""

    user: dict
    external_id: str
    external_method: str
    extra_data: dict = field(default_factory=dict)


@dataclass
class GroupInfo:
    """A group (unmanaged role) associated with a remote account."""

    id: str
    name: str
    description: str


@dataclass
class ServerMetadata:
    """Provider metadata (URLs and parameters) for a remote app."""

    request_token_url: str = ""
    request_token_params: dict = field(default_factory=dict)
    access_token_url: str = ""
    access_token_params: dict = field(default_factory=dict)
    refresh_token_url: str = ""
    refresh_token_params: dict = field(default_factory=dict)
    authorize_url: str = ""
    authorize_params: dict = field(default_factory=dict)
    api_base_url: str = ""
    client_kwargs: dict = field(default_factory=dict)


class LazyDict(UserDict):
    """A dictionary whose values are loaded lazily from a callable."""

    def __init__(self, load_func):
        """Initialize with a callable that loads the backing data."""
        self._data = None
        self.load_func = load_func

    @property
    def data(self):
        """Return the backing data, loading it on first access."""
        if self._data is None:
            self._data = self.load_func()
        return self._data

    def __getitem__(self, key):
        """Return the value for the given key."""
        return self.data[key]

    def get(self, key, default=None):
        """Return the value for the given key or a default."""
        return self.data.get(key, default)

    def __len__(self):
        """Return the number of items in the backing data."""
        return len(self.data)
