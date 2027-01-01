"""Sign-in, token handling and failures."""

import asyncio

import aiohttp
import pytest

from custom_components.hpe_instant_on import api

from .fake_cloud import CODE, PASSWORD, USER, FakeCloud, Response

TOKEN = "/as/token.oauth2"


async def signed_in(cloud, saved=None):
    client = api.InstantOnClient(cloud, on_token=saved.append if saved is not None else None)
    await client.sign_in(USER, PASSWORD, CODE)
    return client


async def test_sign_in_with_code():
    cloud, saved = FakeCloud(), []
    client = api.InstantOnClient(cloud, on_token=saved.append)
    with pytest.raises(api.InstantOnCodeRequired):
        await client.sign_in(USER, PASSWORD)
    with pytest.raises(api.InstantOnCodeRequired):
        await client.sign_in(USER, PASSWORD, "000000")
    await client.sign_in(USER, PASSWORD, "123 456")
    assert saved == ["refresh-1"]
    assert [s["name"] for s in await client.get_sites()] == ["Zuhause"]
    assert PASSWORD not in str(vars(client))


async def test_sign_in_without_code():
    await api.InstantOnClient(FakeCloud(mfa=False)).sign_in(USER, PASSWORD)


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        (Response(400, {"error": "invalid_grant", "error_description": "Account is locked"}), api.InstantOnAccountLocked),
        (Response(400, {"error": "invalid_grant", "error_description": "Nope"}), api.InstantOnAuthError),
        (Response(503), api.InstantOnError),
        (Response(429, headers={"Retry-After": "90"}), api.InstantOnRateLimitError),
        (aiohttp.ClientError("https://host/?sessionToken=secret"), api.InstantOnError),
    ],
)
async def test_sign_in_errors(answer, error):
    cloud = FakeCloud()
    cloud.fail["/aio/api/v1/mfa/validate/full"] = answer
    with pytest.raises(api.InstantOnError) as err:
        await api.InstantOnClient(cloud).sign_in(USER, PASSWORD, CODE)
    assert type(err.value) is error
    assert "secret" not in str(err.value)


async def test_foreign_state_is_rejected():
    cloud = FakeCloud()
    cloud.wrong_state = True
    with pytest.raises(api.InstantOnError, match="belong"):
        await signed_in(cloud)


@pytest.mark.parametrize("sso", ["https://evil.example", "http://sso.arubainstanton.com", "https://hpe.com.evil.example",
                                 "https://hpe.com@evil.example", "https://nothpe.com"])
async def test_password_only_goes_to_hpe(sso):
    cloud = FakeCloud()
    cloud.sso = sso
    with pytest.raises(api.InstantOnError, match="unexpected server"):
        await signed_in(cloud)
    assert cloud.forms == []


async def test_parallel_requests_renew_once():
    cloud, saved = FakeCloud(), []
    client = await signed_in(cloud, saved)
    client._renew_at = 0
    await asyncio.gather(client.get_sites(), client.get_clients("site-1"), client.get_inventory("site-1"))
    assert saved == ["refresh-1", "refresh-2"]


async def test_rejected_token_is_renewed_once():
    cloud = FakeCloud()
    client = await signed_in(cloud)
    cloud.access = "changed"
    assert await client.get_sites()
    cloud.fail["/api/sites/"] = Response(401)
    with pytest.raises(api.InstantOnAuthError):
        await client.get_sites()
    assert cloud.count == 3


@pytest.mark.parametrize("answer", [Response(500), Response(429), TimeoutError()])
async def test_outage_keeps_the_session(answer):
    cloud = FakeCloud()
    client = await signed_in(cloud)
    client._renew_at = 0
    cloud.fail[TOKEN] = answer
    with pytest.raises(api.InstantOnError) as err:
        await client.get_sites()
    assert not isinstance(err.value, api.InstantOnAuthError)
    cloud.fail.clear()
    assert await client.get_sites()


async def test_cancelled_renewal_keeps_the_new_token():
    cloud, saved = FakeCloud(), []
    client = await signed_in(cloud, saved)
    client._renew_at = 0
    cloud.delay = 0.05
    task = asyncio.create_task(client.get_sites())
    await asyncio.sleep(0.02)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.sleep(0.1)
    assert saved[-1] == cloud.valid == "refresh-2"
    assert await client.get_sites()


async def test_ended_session_needs_sign_in():
    with pytest.raises(api.InstantOnAuthError):
        await api.InstantOnClient(FakeCloud(), "old").get_sites()


async def test_revoke():
    cloud = FakeCloud()
    client = await signed_in(cloud)
    await client.revoke()
    assert cloud.revoked == ["refresh-1"] and client.refresh_token is None


async def test_data_is_only_read():
    cloud = FakeCloud()
    client = await signed_in(cloud)
    await client.get_sites()
    await client.get_clients("site-1")
    await client.get_inventory("site-1")
    assert {method for method, path in cloud.calls if path.startswith("/api/")} == {"GET"}
