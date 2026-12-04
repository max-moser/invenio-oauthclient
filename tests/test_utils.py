# SPDX-FileCopyrightText: 2016-2018 CERN.
# SPDX-License-Identifier: MIT

"""Test utils."""

from urllib.parse import quote_plus

import pytest
from flask_security.confirmable import _security

from invenio_oauthclient.data import UserInfo
from invenio_oauthclient.models import RemoteAccount, RemoteToken
from invenio_oauthclient.proxies import current_oauthclient
from invenio_oauthclient.utils import (
    create_csrf_disabled_registrationform,
    create_registrationform,
    fill_form,
    filter_user_info,
    get_safe_redirect_target,
    oauth_authenticate,
    oauth_get_user,
    obj_or_import_string,
    patch_dictionary,
    rebuild_access_tokens,
)


def _github_app():
    """Return the registered GitHub remote app."""
    return current_oauthclient.clients["github"]


def test_utilities(app, db, users):
    """Test utilities."""
    datastore = app.extensions["invenio-accounts"].datastore
    assert obj_or_import_string("invenio_oauthclient.errors")

    remote_app = _github_app()

    # User
    existing_email = "existing@inveniosoftware.org"
    user = datastore.find_user(email=existing_email)

    # Authenticate (require an existing link -> no account yet -> False)
    assert not oauth_authenticate(
        remote_app, user, require_existing_link=True, require_user_confirmation=False
    )

    _security.confirmable = True
    _security.login_without_confirmation = False
    user.confirmed_at = None
    # No confirmed email -> cannot authenticate
    assert not oauth_authenticate(remote_app, user, require_user_confirmation=True)

    # Tokens
    t = RemoteToken.create(user.id, remote_app.client_id, "mytoken", "mysecret")
    assert RemoteToken.get(
        user.id, remote_app.client_id, access_token="mytoken"
    ) == RemoteToken.get_by_token(remote_app.client_id, "mytoken")

    assert oauth_get_user(remote_app, access_token=t.access_token) == user
    assert (
        oauth_get_user(
            remote_app,
            user_info=UserInfo(
                user={"email": existing_email},
                external_id="123",
                external_method=remote_app.name,
            ),
        )
        == user
    )

    # Cleanup
    acc = RemoteAccount.get(user.id, remote_app.client_id)
    acc.delete()


def test_rebuilding_access_tokens(app, db, users):
    """Test rebuilding access tokens with random new SECRET_KEY."""
    old_secret_key = app.secret_key

    datastore = app.extensions["invenio-accounts"].datastore
    existing_email = "existing@inveniosoftware.org"
    user = datastore.find_user(email=existing_email)

    # Creating a new remote token and commiting to the db
    test_token = "mytoken"
    token_type = "testing"
    with db.session.begin_nested():
        rt = RemoteToken.create(
            user.id, "testkey", test_token, app.secret_key, token_type
        )
        db.session.add(rt)
    db.session.commit()

    # Changing application SECRET_KEY
    app.secret_key = "NEW_SECRET_KEY"
    db.session.expunge_all()

    # Asserting the decoding error occurs with the stale SECRET_KEY
    with pytest.raises(ValueError):
        RemoteToken.query.first()

    db.session.expunge_all()
    rebuild_access_tokens(old_secret_key)
    remote_token = RemoteToken.query.filter_by(token_type=token_type).first()

    # Asserting the access_token is not changed after rebuilding
    assert remote_token.access_token == test_token


def test_app_registrationform_missing_csrf(app, db, form_test_data):
    """App with CSRF disabled, registration form should not have it."""
    filled_form = _fill_form(app, create_registrationform, form_test_data)
    _assert_no_csrf_token(filled_form)


def test_app_registrationform_has_csrf(app, db, form_test_data, mocker):
    """App with CSRF enabled, test if registration form has it."""
    mocker.patch.dict(app.config, {"WTF_CSRF_ENABLED": True})
    filled_form = _fill_form(app, create_registrationform, form_test_data)
    _assert_csrf_token(filled_form)


def test_registrationform_disable_csrf(app, db, form_test_data, mocker):
    """App with CSRF enabled, test if registration form removes it."""
    mocker.patch.dict(app.config, {"WTF_CSRF_ENABLED": True})
    first_remote_app = _first_client(app)
    filled_form = _fill_form(
        app,
        create_csrf_disabled_registrationform,
        form_test_data,
        remote=first_remote_app,
    )
    _assert_no_csrf_token(filled_form)


def test_registrationform_userprofile_missing_csrf(app, db, form_test_data):
    """App with CSRF disabled and UserProfile, reg. form should not have it."""
    filled_form = _fill_form(app, create_registrationform, form_test_data)

    _assert_no_csrf_token(filled_form)


def test_app_registrationform_userprofile_has_csrf(app, db, form_test_data, mocker):
    """App with CSRF enabled and UserProfile, test if reg. form removes it."""
    mocker.patch.dict(app.config, {"WTF_CSRF_ENABLED": True})
    filled_form = _fill_form(app, create_registrationform, form_test_data)

    _assert_csrf_token(filled_form)


def test_registrationform_userprofile_disable_csrf(app, db, form_test_data, mocker):
    """App with CSRF enabled and UserProfile, test if reg. form removes it."""
    mocker.patch.dict(app.config, {"WTF_CSRF_ENABLED": True})
    first_remote_app = _first_client(app)
    filled_form = _fill_form(
        app,
        create_csrf_disabled_registrationform,
        form_test_data,
        remote=first_remote_app,
    )

    _assert_no_csrf_token(filled_form)


def _first_client(app):
    """Return the first registered client."""
    with app.app_context():
        return next(iter(current_oauthclient.clients.values()))


@pytest.mark.parametrize(
    "test_input,expected",
    [
        (
            "https://invenio.org/search?page=1&q=&keywords=taxonomy&keywords=animali",
            "/search?page=1&q=&keywords=taxonomy&keywords=animali",
        ),
        ("/search?page=1&size=20", "/search?page=1&size=20"),
        ("https://localhost/search?page=1", "https://localhost/search?page=1"),
        # previously encoded parameter
        (
            "/oauth/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A5100%2Fauthorize",
            "/oauth/authorize?redirect_uri=http://127.0.0.1:5100/authorize",
        ),
    ],
)
def test_get_safe_redirect_target(app, db, test_input, expected):
    with app.test_request_context(f"/?next={quote_plus(test_input)}"):
        assert get_safe_redirect_target() == expected


def _assert_csrf_token(form):
    """Assert that the field `csrf_token` exists in the form."""
    assert "csrf_token" in form
    assert form.csrf_token


def _assert_no_csrf_token(form):
    """Assert that the field `csrf_token` does not exist in the form."""

    # Flask-WTF==0.13.1 adds always `csrf_token` field, but with None value
    # Flask-WTF>0.14.2 do not `csrf_token` field
    assert "csrf_token" not in form or form.csrf_token.data is None


def _fill_form(app, form, data, *form_args, **form_kwargs):
    """Fill the input form with the provided data."""
    with app.test_request_context():
        filled_form = fill_form(form(*form_args, **form_kwargs), data)

        filled_form.validate()

        return filled_form


def test_patch_dictionary():
    """Test the dictionary patch function."""
    orig_dict = {
        "email": "user@inveniosoftware.org",
        "username": "user",
    }

    # patch some existing properties, add new ones, and leave some as is
    patch_dict = {
        "email": "admin@inveniosoftware.org",
        "profile": {
            "full_name": "Test User",
        },
        "extra": [1, 2, 3],
    }

    expected = {
        "email": "admin@inveniosoftware.org",
        "username": "user",
        "profile": {
            "full_name": "Test User",
        },
        "extra": [1, 2, 3],
    }

    patch_dictionary(orig_dict, patch_dict)
    assert orig_dict == expected


def test_precedence_mask(app, db):
    """Test if the precedence mask configuration is read properly."""
    precedence_mask = {
        "email": True,
        "password": False,
        "profile": {
            "username": True,
            "full_name": False,
            "extra1": True,
            "extra2": True,
            "extra3": False,
        },
    }

    user_info = {
        "email": "user@inveniosoftware.org",
        "password": "somepassword",
        "profile": {
            "username": "test-user",
            "full_name": "Test User",
            "extra2": 2,
            "extra3": 3,
            "extra4": 4,
        },
    }

    expected_filtered_user_info = {
        "email": "user@inveniosoftware.org",
        "profile": {
            "username": "test-user",
            "extra2": 2,
            "extra4": 4,
        },
    }

    input_values = {
        "email": "admin@inveniosoftware.org",
        "password": "anotherpassword",
        "profile": {
            "username": "admin",
            "full_name": "Ruler of the World",
            "extra2": 0,
            "extra3": 0,
        },
    }

    expected_values = {
        "email": "user@inveniosoftware.org",
        "password": "anotherpassword",
        "profile": {
            "username": "test-user",
            "full_name": "Ruler of the World",
            "extra2": 2,
            "extra3": 0,
            "extra4": 4,
        },
    }

    filter_user_info(user_info, precedence_mask)

    assert user_info == expected_filtered_user_info

    patch_dictionary(input_values, user_info)

    assert input_values == expected_values
