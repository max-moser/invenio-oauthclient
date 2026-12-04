# SPDX-FileCopyrightText: 2016-2018 CERN.
# SPDX-License-Identifier: MIT

"""Views for OAuth."""

from flask_admin.contrib.sqla import ModelView as SqlaModelView
from invenio_accounts.admin import user_identity_adminview

from invenio_oauthclient.admin import (
    remote_account_adminview,
    remote_token_adminview,
)


def test_admin(app):
    """Test flask-admin interface."""
    assert isinstance(remote_account_adminview, dict)
    assert isinstance(remote_token_adminview, dict)
    assert isinstance(user_identity_adminview, dict)

    assert "model" in remote_account_adminview
    assert "modelview" in remote_account_adminview
    assert "model" in remote_token_adminview
    assert "modelview" in remote_token_adminview
    assert "model" in user_identity_adminview
    assert "modelview" in user_identity_adminview

    # The views are valid Flask-Admin SQLAlchemy ModelView subclasses.
    assert issubclass(remote_account_adminview["modelview"], SqlaModelView)
    assert issubclass(remote_token_adminview["modelview"], SqlaModelView)
    assert issubclass(user_identity_adminview["modelview"], SqlaModelView)

    # ``invenio-admin`` (initialized by ``create_app``) auto-registers the
    # OAuthClient admin views through the ``invenio_admin.views`` entry point
    # group, so they are already present on the running admin interface.
    state = app.extensions["invenio-admin"]
    registered_endpoints = {view.endpoint for view in state.admin._views}
    assert {"remoteaccount", "remotetoken"} <= registered_endpoints
