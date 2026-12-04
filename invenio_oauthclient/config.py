# SPDX-FileCopyrightText: 2015-2025 CERN.
# SPDX-FileCopyrightText: 2021 TU Wien.
# SPDX-License-Identifier: MIT

"""Configuration variables for defining remote applications.

================================ ==============================================
`OAUTHCLIENT_REMOTE_APPS`        List of remote applications, given as ``RemoteApp`` subclass instances (or import strings resolving to one). See example below. **Default:** ``[]``.
`OAUTHCLIENT_SESSION_KEY_PREFIX` Prefix for the session key used to store the an access token. **Default:** ``oauth_token``.
`OAUTHCLIENT_SIGNUP_FORM`        Function called to render the sign up form after authorization succeeded.
`OAUTHCLIENT_SIGNUP_TEMPLATE`    Template for the signup page.
================================ ==============================================

Each remote application must be defined in the ``OAUTHCLIENT_REMOTE_APPS`` list.
Each entry is a ``RemoteApp`` subclass instance (see ``invenio_oauthclient.remote_apps.contrib`` for pre-configured providers), or an import string resolving to one.
The entries are registered with Authlib via ``RemoteApp.register``.

.. code-block:: python

    from invenio_oauthclient.remote_apps import GitHubRemoteApp

    OAUTHCLIENT_REMOTE_APPS = [
        GitHubRemoteApp(
            client_id="changeme",
            client_secret="changeme",
        ),
    ]

The application ``name`` (a ``RemoteApp`` constructor argument) is used in the login, authorized, sign-up and disconnect endpoints:

- Login endpoint: ``/oauth/login/<REMOTE APP>/``.
- Authorized endpoint: ``/oauth/authorized/<REMOTE APP>/``.
- Disconnect endpoint: ``/oauth/disconnect/<REMOTE APP>/``.
- Sign up endpoint: ``/oauth/login/<REMOTE APP>/``.


Remote application
^^^^^^^^^^^^^^^^^^
A remote application is configured by instantiating a ``RemoteApp`` subclass.
The most relevant constructor arguments are:

- ``name`` - Unique name of the remote application, used in the endpoints and to namespace external identifiers/groups. Displayed to end-users under Account > Linked accounts.
- ``title`` - Title of remote application. Displayed to end-users under Account > Linked accounts.
- ``description`` - Short description of remote application. Displayed to end-users under Account > Linked accounts.
- ``icon`` - CSS class for icon of service (e.g. ``fa fa-github`` for using the Font-Awesome GitHub icon). Displayed to end-users.
- ``client_id`` / ``client_secret`` - The OAuth client credentials.
- ``server_metadata`` - A ``ServerMetadata`` describing the OAuth/OIDC endpoints, or a URL pointing at a discovery document for OIDC providers.
- ``scope`` - The requested OAuth scope.
- ``link_only`` - When ``True``, the remote app can only be linked to an already-authenticated user (no sign-up/login for anonymous users).
- ``hidden`` - Hide the remote app from the login list.
- ``precedence_mask`` - A mask determining which user info values should override user input during sign-up.
- ``signup_options`` - Sign-up behaviour (``auto_confirm``, ``send_register_msg``).
- ``client_kwargs`` - Additional keyword arguments passed to Authlib's client (e.g. ``{"code_challenge_method": "S256"}`` for PKCE).
- ``logout_url`` - URL for the client logout redirect.

.. code-block:: python

    from invenio_oauthclient.remote_apps import OIDCRemoteApp

    OAUTHCLIENT_REMOTE_APPS = [
        OIDCRemoteApp(
            name="my_idp",
            server_metadata="https://idp.example.org/.well-known/openid-configuration",
            client_id="changeme",
            client_secret="changeme",
            scope="openid email profile",
            title="My IdP",
            description="Sign in with My IdP.",
            icon="fa fa-sign-in",
            precedence_mask={
                "email": True,
            },
            signup_options={
                "auto_confirm": True,
                "send_register_msg": False,
            },
        ),
    ]

Note on the ``precedence_mask``:

This mask is used during sign-up of new users via external OAuth providers, to determine for which of the new user's properties the ``user_info`` given by the OAuth provider must take precedence over any user input.

Properties marked with ``False`` in the precedence mask will be used as specified by the user.
Any properties marked with ``True`` (or not appearing) in the precedence mask will be taken from the OAuth service's ``user_info`` dictionary, overriding any potential user input from registration forms.
If a property is missing from the ``user_info`` dictionary, the configured value in the precedence mask is irrelevant.

For instance, if the following user info were given by the OAuth remote app during signup, and the precedence mask configured as follows:

.. code-block:: python

    # user_info from the oauth remote app
    {
        "email": "user@inveniosoftware.org",
        "password": "somepassword",
        "profile": {
            "username": "test-user",
            "full_name": "Test User",
        }
    }

    # precedence_mask
    {
        "email": True,
        "profile": {
            "username": True,
            "full_name": False,
        }
    }

Then, the values for ``email`` and ``profile.username`` from the ``user_info`` would be overriding any user input from the registration form.
All other values would be used as provided by the user in the form.

WARNING: Allowing users to specify their email address arbitrarily (``precedence_mask["email"] = False``) during sign-up may have severe security implications, as the linking of external accounts with accounts in Invenio is done by matching email addresses!

Note on the ``signup_options``:

This parameter accepts a dictionary with ``auto_confirm`` and ``send_register_msg`` boolean values.

When ``auto_confirm`` is set to ``True`` (default), the user, after the first login, will be automatically confirmed and will not receive an e-mail with a link to confirm the account.
This is the common behaviour normally expected when authentication happens via an external provider.
The only exception is the ORCID contribution, given that the e-mail is input by the user (and therefore should be confirmed).

The ``send_register_msg`` allows to set if the welcome e-mail, after the first login, should be sent.
Normally, it should be disabled when using OAuth.
``True`` by default.


Remote REST application
^^^^^^^^^^^^^^^^^^^^^^^
REST applications are configured in the same way as regular remote applications (see above).
Their redirect behaviour on success/error/disconnect is controlled by the following configuration variables:

- ``OAUTHCLIENT_REST_DEFAULT_AUTHORIZED_REDIRECT_URL`` - URL path to redirect your SPA when login was successful. **Default:** ``/``.
- ``OAUTHCLIENT_REST_DEFAULT_SIGNUP_REDIRECT_URL`` - URL path to redirect your SPA to sign up a user. **Default:** ``/``.
- ``OAUTHCLIENT_REST_DEFAULT_DISCONNECT_REDIRECT_URL`` - URL path to redirect your SPA after logging out. **Default:** ``/``.
- ``OAUTHCLIENT_REST_DEFAULT_ERROR_REDIRECT_URL`` - URL path to redirect your SPA when an error occurred. **Default:** ``/``.


OAuth endpoints
^^^^^^^^^^^^^^^
The OAuth endpoints and required scopes are provider-specific; with ``RemoteApp`` they are expressed via ``server_metadata`` (a ``ServerMetadata``) or, for OIDC, discovered automatically from a ``server_metadata``.
See ``invenio_oauthclient.remote_apps.contrib`` for per-provider examples.

Custom remote application
^^^^^^^^^^^^^^^^^^^^^^^^^

Some OAuth/OIDC providers require a specific handling of the OAuth requests (e.g. custom claim parsing, extra user-info requests or custom group/role mapping).
This is achieved by subclassing ``RemoteApp`` (or ``OIDCRemoteApp`` for OIDC providers) and overriding the relevant methods, such as ``parse_user_info``, ``get_more_user_info`` or ``get_groups``:

.. code-block:: python

    from invenio_oauthclient.remote_apps.base import RemoteApp

    class MyRemoteApp(RemoteApp):
        def parse_user_info(self, id_token, extra_user_info):
            # ... translate the user information ...
            ...

Pre-configured subclasses for common providers are provided in ``invenio_oauthclient.remote_apps.contrib``.
The instances of these subclasses are the entries of ``OAUTHCLIENT_REMOTE_APPS``.

Since a remote application is an instance, the same subclass can be configured multiple times to register several variants (e.g. a sandbox and a production endpoint) under different names:

.. code-block:: python

    from invenio_oauthclient.remote_apps.contrib import ORCIDRemoteApp, ORCIDSandboxRemoteApp

    OAUTHCLIENT_REMOTE_APPS = [
        ORCIDRemoteApp(client_id="changeme", client_secret="changeme"),
        ORCIDSandboxRemoteApp(client_id="changeme", client_secret="changeme"),
    ]

The sensitive client id and secret are read from the instance configuration; it is recommended to pass them via ``InstanceConfig``/``invenio.cfg`` rather than hard-coding them in the module.
"""

from .utils import _create_registrationform

OAUTHCLIENT_REMOTE_APPS = []
"""Configuration of remote applications."""

OAUTHCLIENT_SESSION_KEY_PREFIX = "oauth_token"
"""Session key prefix used when storing the access token for a remote app."""

OAUTHCLIENT_SIGNUP_FORM = _create_registrationform
"""Function called to render the sign up form after authorization succeeded."""

OAUTHCLIENT_SIGNUP_TEMPLATE = "invenio_oauthclient/signup.html"
"""Template for the signup page."""

OAUTHCLIENT_REST_DEFAULT_AUTHORIZED_REDIRECT_URL = "/"

OAUTHCLIENT_REST_DEFAULT_SIGNUP_REDIRECT_URL = "/"

OAUTHCLIENT_REST_DEFAULT_DISCONNECT_REDIRECT_URL = "/"

OAUTHCLIENT_REST_DEFAULT_ERROR_REDIRECT_URL = "/"
"""Configuration of default error redirect URL."""

OAUTHCLIENT_AUTO_REDIRECT_TO_EXTERNAL_LOGIN = False
"""Redirect to the only external login service under specific conditions.

If this option is enabled and there is exactly one external authentication
service enabled (i.e. one OAuthClient remote app is configured, and local
login is disabled), the login view function will automatically redirect to
that external authentication service.
"""

OAUTHCLIENT_TOKEN_EXPIRES_LEEWAY = 10
"""The number of seconds before the actual expiration of an access token from which it is considered expired.

This ensures that it won't cause issues if some time passes between the check for whether the token is expired and any requests that the token is then used in.
"""
