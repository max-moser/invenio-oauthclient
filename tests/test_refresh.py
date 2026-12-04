# SPDX-FileCopyrightText: 2024 CESNET z.s.p.o.
# SPDX-FileCopyrightText: 2025 CERN.
# SPDX-License-Identifier: MIT

"""Test OAuth token refresh."""

from datetime import datetime, timedelta, timezone

from flask_security import login_user

from invenio_oauthclient.models import RemoteToken
from invenio_oauthclient.utils import refresh_token


def test_refresh(users, app):
    """Test token refresh callback used by Authlib."""
    remote_app = app.extensions["invenio-oauthclient"].clients["github"]
    user, *_ = users

    rt = RemoteToken.create(
        user.id,
        remote_app.client_id,
        "mytoken",
        "",
        refresh_token="myrefreshtoken",
        expires=datetime.now(tz=timezone.utc),
    )
    assert rt.is_expired is True

    # Simulate Authlib calling the ``update_token`` callback when it refreshes an access token
    new_token = {
        "access_token": "newtoken",
        "token_type": "bearer",
        "refresh_token": "newrefreshtoken",
        "expires_at": (datetime.now(tz=timezone.utc) + timedelta(hours=1)).timestamp(),
    }

    with app.test_request_context():
        user.confirmed_at = datetime.now(tz=timezone.utc)
        login_user(user)
        refresh_token("github", new_token, access_token="mytoken")

    updated = RemoteToken.get(user.id, remote_app.client_id)
    assert updated.access_token == "newtoken"
    assert updated.refresh_token == "newrefreshtoken"
    assert updated.is_expired is False
