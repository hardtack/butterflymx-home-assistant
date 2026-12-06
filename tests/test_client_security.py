import asyncio

import pytest

from custom_components.butterflymx._client import ButterflyMXAuthError, ButterflyMXClient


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
