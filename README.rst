..
    SPDX-FileCopyrightText: 2015-2018 CERN.
    SPDX-License-Identifier: MIT

=====================
 Invenio-OAuthClient
=====================

.. image:: https://img.shields.io/github/license/inveniosoftware/invenio-oauthclient.svg
        :target: https://github.com/inveniosoftware/invenio-oauthclient/blob/master/LICENSE

.. image:: https://github.com/inveniosoftware/invenio-oauthclient/workflows/CI/badge.svg
        :target: https://github.com/inveniosoftware/invenio-oauthclient/actions

.. image:: https://img.shields.io/coveralls/inveniosoftware/invenio-oauthclient.svg
        :target: https://coveralls.io/r/inveniosoftware/invenio-oauthclient

.. image:: https://img.shields.io/pypi/v/invenio-oauthclient.svg
        :target: https://pypi.org/pypi/invenio-oauthclient


Overview
--------

``Invenio-OAuthClient`` is an opinionated framework based on ``Authlib`` that aims to make it easy to enable login via OAuth2/OIDC in Invenio.

OAuth2 is typically used to allow access to resources owned by a specific user at a remote service (authorization).
When these resources include user information, it can be used for authentication as well.
An example is GitHub's social login.

OIDC (OpenID Connect) is an extension of OAuth2 that puts the focus on authentication.
It is a widely supported protocol implemented in many identity providers like Keycloak or Authentik.


Features
--------

Fixed *views* implement the outlines of the authentication workflows, while *remote apps handle the details like translating the user model from the external provider to Invenio's model.
The remote applications can be customized by sub-classing to fit particular use cases.
For well-known providers, suitable remote application classes are provided out of the box, including:

- GitHub
- ORCID
- Globus
- OpenAIRE AAI
- EOSC AAI


Usage
-----

A remote application is configured by adding a ``RemoteApp`` subclass instance to the ``OAUTHCLIENT_REMOTE_APPS`` list in your instance configuration.
The pre-configured providers in ``invenio_oauthclient.remote_apps.contrib`` can be used directly:

.. code-block:: python

    from invenio_oauthclient.remote_apps.contrib import GitHubRemoteApp

    OAUTHCLIENT_REMOTE_APPS = [
        GitHubRemoteApp(
            client_id="changeme",
            client_secret="changeme",
        ),
    ]



OIDC providers typically expose an endpoint ``/.well-known/openid-configuration`` that can be used for auto-discovery of the relevant connection information.

.. code-block:: python

    from invenio_oauthclient.remote_apps import OIDCRemoteApp

    OAUTHCLIENT_REMOTE_APPS = [
        OIDCRemoteApp(
            name="my_idp",
            server_metadata="https://idp.example.org/.well-known/openid-configuration",
            scope="openid email profile",
            client_id="the-client-id",
            client_secret="c2VjcmV0Cg==",
        ),
    ]

    # The remote app's credentials can be specified via separate config items
    # "${NAME}_APP_CLIENT_ID" and "${NAME}_APP_CLIENT_SECRET"
    MY_IDP_APP_CLIENT_ID = "the-client-id"
    MY_IDP_APP_CLIENT_SECRET = "c2VjcmV0Cg=="

    # Alternatively, provide a dictionary "${NAME}_APP_CREDENTIALS"
    MY_IDP_APP_CREDENTIALS = {
        "client_id": "the-client-id",
        "client_secret": "c2VjcmV0Cg==",
    }


To customize a remote application's behavior (e.g. different mapping of user claims), create a subclass of a ``RemoteApp`` and configure that in ``OAUTHCLIENT_REMOTE_APPS``.


Further reading
---------------

- `RFC6749 - The OAuth 2.0 Authorization Framework <http://tools.ietf.org/html/rfc6749>`_
- `OAuth 2 Simplified <http://aaronparecki.com/articles/2012/07/29/1/oauth2-simplified>`_
- `Authlib <https://authlib.readthedocs.io/>`_
