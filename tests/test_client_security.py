import asyncio
from urllib.parse import urlencode

import pytest

from custom_components.butterflymx._client import (
    ButterflyMXApiError,
    ButterflyMXAuthError,
    ButterflyMXClient,
    ButterflyMXInvalidVerificationCode,
    ButterflyMXVerificationRequired,
)
from custom_components.butterflymx._client.client import _parse_verification_form


@pytest.mark.parametrize(
    "url",
    [
        "https://example.invalid/login",
        "//example.invalid/verify",
        "http://accounts.butterflymx.com/login",
    ],
)
def test_login_rejects_unexpected_origins(url):
    """The password or verification code must only be posted to the accounts host."""
    with pytest.raises(ButterflyMXAuthError, match="redirect origin"):
        ButterflyMXClient("unused@example.invalid", "unused")._absolute_url(url)


async def test_abandoned_verification_closes_accounts_session():
    """An expired challenge drops the client-side session and timer."""
    client = ButterflyMXClient("unused@example.invalid", "unused")

    class LoginSession:
        closed = False

        async def close(self):
            self.closed = True

    session = LoginSession()
    client._login_session = session
    client._verification_timeout = asyncio.get_running_loop().call_later(60, lambda: None)
    await client._expire_verification(session)
    assert session.closed
    assert client._login_session is None
    assert client._verification_timeout is None


def test_authenticator_code_form_uses_current_page_as_destination():
    """An authenticator form may omit its action and use a TOTP-specific field."""
    url = "https://accounts.butterflymx.com/login/totp"
    form = _parse_verification_form(
        '<form method="post"><input type="hidden" name="_csrf_token" value="test">'
        '<input name="totp" type="text"></form>',
        url,
    )
    assert form is not None
    assert form.action == url
    assert form.code_field == "totp"
    assert form.fields == {"_csrf_token": "test"}
    assert not form.can_resend


async def test_login_follows_authenticator_picker_and_retries_code(monkeypatch):
    """The picker and code form share the login session and preserve their fields."""
    client = ButterflyMXClient("resident@example.invalid", "test password")
    accounts = client.BASE_URL
    login_url = f"{accounts}/login"
    picker_path = "/login/two_factor_authentication"
    picker_url = f"{accounts}{picker_path}"
    authenticator_path = f"{picker_path}/new?type=authenticator_app&account_id=test-account"
    authorize_url = f"{accounts}/oauth/authorize"
    resumed_authorize_url = f"{authorize_url}?resume=true"
    code_form = (
        f'<form method="post" action="{picker_path}">'
        '<input type="hidden" name="_csrf_token" value="{csrf}">'
        '<input type="hidden" name="type" value="authenticator_app">'
        '<input type="text" name="code"></form>'
    )
    steps = iter([
        ("GET", authorize_url),
        ("POST", login_url),
        ("GET", picker_url),
        ("GET", f"{accounts}{authenticator_path}"),
        ("POST", picker_url),
        ("POST", picker_url),
        ("GET", resumed_authorize_url),
    ])
    login_session = None
    callback_state = None

    async def request(method, url, *, session, **kwargs):
        nonlocal login_session, callback_state
        assert (method, url) == next(steps)
        if login_session is None:
            login_session = session
        assert session is login_session
        if url == authorize_url:
            callback_state = kwargs["params"]["state"]
            return (
                200,
                '<form method="post" action="/login"><input type="hidden" name="_csrf_token" value="login-csrf">'
                '<input name="email" type="email"><input name="password" type="password"></form>',
                {},
            )
        assert kwargs["allow_redirects"] is False
        if url == login_url:
            assert kwargs["data"]["_csrf_token"] == "login-csrf"
            assert kwargs["data"]["email"] == "resident@example.invalid"
            assert kwargs["data"]["password"] == "test password"
            assert kwargs["headers"]["Origin"] == accounts
            return 302, "", {"Location": picker_path}
        if method == "GET" and url == picker_url:
            escaped_path = authenticator_path.replace("&", "&amp;")
            return (
                200,
                f'<a href="https://example.invalid{escaped_path}">Other origin</a>'
                f'<a href="{picker_path}/new?type=sms&amp;account_id=test-account">Text message</a>'
                f'<a href="{escaped_path}">Authenticator app</a>',
                {},
            )
        if url == f"{accounts}{authenticator_path}":
            return 200, code_form.format(csrf="first-code-csrf"), {}
        if method == "POST":
            data = kwargs["data"]
            assert data["type"] == "authenticator_app"
            assert kwargs["headers"]["Origin"] == accounts
            if data["code"] == "654321":
                assert data["_csrf_token"] == "first-code-csrf"
                return 200, code_form.format(csrf="new-code-csrf") + "Invalid verification code", {}
            assert data["code"] == "012345"
            assert data["_csrf_token"] == "new-code-csrf"
            return 302, "", {"Location": "/oauth/authorize?resume=true"}
        callback = urlencode({"code": "vendor-code", "state": callback_state}).replace("&", "&amp;")
        return 200, f'<a href="{client.REDIRECT_URI}?{callback}">Returning to app</a>', {}

    async def exchange_code(session, code, verifier):
        assert session is login_session
        assert code == "vendor-code"
        assert verifier

    monkeypatch.setattr(client, "_request", request)
    monkeypatch.setattr(client, "_exchange_code", exchange_code)
    try:
        with pytest.raises(ButterflyMXVerificationRequired) as challenge:
            await client.login()
        assert not challenge.value.can_resend
        with pytest.raises(ButterflyMXInvalidVerificationCode) as retry:
            await challenge.value.submit_code("654321")
        await retry.value.submit_code("012345")
        assert next(steps, None) is None
        assert login_session.closed
    finally:
        await client.close()


@pytest.mark.parametrize(
    ("page", "expected_error"),
    [
        ("Invalid email or password", ButterflyMXAuthError),
        ("Sign in to ButterflyMX", ButterflyMXApiError),
    ],
)
async def test_only_explicit_password_rejection_is_reported_as_invalid_credentials(monkeypatch, page, expected_error):
    """A generic sign-in page can signal a protocol change or lost session."""
    client = ButterflyMXClient("resident@example.invalid", "test password")

    async def request(method, url, **kwargs):
        if method == "POST":
            return 303, "", {"Location": "/login/new"}
        if url.endswith("/login/new"):
            return 200, page, {}
        return 200, '<form action="/login"><input type="hidden" name="_csrf_token" value="csrf"></form>', {}

    monkeypatch.setattr(client, "_request", request)
    try:
        with pytest.raises(expected_error):
            await client.login()
        assert client._login_session is None
    finally:
        await client.close()
