"""A stand-in for the Instant On portal. Answers are made up from the documented fields, not recorded."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import json
from urllib.parse import urlsplit

USER, PASSWORD, CODE = "viewer@example.com", "geheim-123", "123456"
PORTAL, SSO = "https://portal.instant-on.hpe.com", "https://sso.arubainstanton.com"
PHONE, NAS = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"

SITE = {
    "id": "site-1", "name": "Zuhause", "health": "good", "activeAlertsCount": 1,
    "activeAlertsCounters": {"activeMinorAlertsCount": 1}, "currentHealthScore": {"score": 97},
}
CLIENTS = [
    {"id": PHONE, "macAddress": PHONE, "name": "Handy", "status": "up", "clientType": "wireless", "ipAddress": "192.168.1.20",
     "deviceId": "ap-1", "deviceName": "AP Flur", "wirelessBand": "5ghz", "downstreamThroughputInBitsPerSecond": 2_000_000},
    {"id": NAS, "macAddress": NAS, "hostName": "nas", "status": "up", "clientType": "wired", "ipAddress": "",
     "deviceId": "sw-1", "deviceName": "Switch Keller", "downstreamThroughputInBitsPerSecond": 1_000_000,
     "connectedToPorts": [{"deviceId": "sw-1", "deviceName": "Switch Keller", "portNumber": 3, "portName": "3"}]},
]
INVENTORY = [
    {"id": "sw-1", "macAddress": "aa:bb:cc:00:01:01", "name": "Switch Keller", "deviceType": "switch", "model": "1930", "status": "up",
     "poePseNominalPowerInWatts": 124, "poePseConsumedPowerInWatts": 26, "uplinkSummary": {"id": "router", "name": "OPNsense"},
     "ethernetPorts": [{"portNumber": 1, "isLinkUp": True, "speed": "mbps1000", "directlyConnectedDeviceId": "ap-1"}]},
    {"id": "ap-1", "macAddress": "aa:bb:cc:00:01:02", "name": "AP Flur", "deviceType": "accessPoint", "model": "AP22", "status": "up",
     "uplinkSummary": {"id": "sw-1", "name": "Switch Keller"},
     "radios": [{"id": "r1", "band": "5ghz", "channel": 36, "utilizationPercent": 12, "wirelessClientsCount": 1}]},
]


class Response:
    def __init__(self, status=200, body=None, headers=None):
        self.status, self._body, self.headers = status, body, headers or {}

    async def json(self, content_type=None):
        if self._body is None:
            raise ValueError("no JSON")
        return json.loads(json.dumps(self._body))


class FakeCloud:
    """Used in place of an aiohttp session. Refresh tokens work once; reusing one ends the session, like at HPE."""

    def __init__(self, mfa=True):
        self.mfa = mfa
        self.sso = SSO
        self.calls: list[tuple[str, str]] = []
        self.forms: list[dict] = []
        self.valid: str | None = None
        self.access: str | None = None
        self.count = 0
        self.fail: dict[str, Response | Exception] = {}  # path -> answer
        self.delay = 0.0
        self.revoked: list[str] = []
        self.wrong_state = False
        self.inventory = INVENTORY
        self.clients = CLIENTS

    def detach(self):
        pass

    @asynccontextmanager
    async def request(self, method, url, *, allow_redirects, timeout, data=None, params=None, headers=None):
        assert allow_redirects is False
        path = urlsplit(url).path
        self.calls.append((method, path))
        if data:
            self.forms.append(dict(data))
        await asyncio.sleep(0)
        answer = self.fail.get(path) or self.answer(path, data or {}, params or {}, headers or {})
        if isinstance(answer, Exception):
            raise answer
        if self.delay and path.endswith("token.oauth2"):
            await asyncio.sleep(self.delay)
        yield answer

    def _tokens(self):
        self.count += 1
        self.valid, self.access = f"refresh-{self.count}", f"access-{self.count}"
        return Response(body={"access_token": self.access, "refresh_token": self.valid, "expires_in": 1799})

    def answer(self, path, data, params, headers):
        if path == "/settings.json":
            return Response(body={"restApiUrl": PORTAL, "ssoFqdn": self.sso, "ssoClientIdAuthZ": "client", "ssoRedirectUrl": PORTAL})
        if path.endswith("/mfa/validate/full"):
            if (data["username"], data["password"]) != (USER, PASSWORD):
                return Response(400, {"error": "invalid_grant", "error_description": "Invalid credentials"})
            if self.mfa and data.get("otp") != CODE:
                return Response(400, {"error": "invalid_grant", "error_description": "OTP required"})
            return Response(body={"access_token": "session", "success": True})
        if path.endswith("authorization.oauth2"):
            assert params["sessionToken"] == "session"
            state = "x" if self.wrong_state else params["state"]
            return Response(302, headers={"Location": f"{PORTAL}?code=abc&state={state}"})
        if path.endswith("revoke_token.oauth2"):
            self.revoked.append(data["token"])
            return Response()
        if path.endswith("token.oauth2"):
            if data["grant_type"] == "refresh_token" and data["refresh_token"] != self.valid:
                self.valid = self.access = None
                return Response(400, {"error": "invalid_grant"})
            return self._tokens()
        if headers.get("Authorization") != f"Bearer {self.access}":
            return Response(401, {})
        return Response(body={
            "/api/sites/": {"elements": [SITE]},
            "/api/sites/site-1/clientSummary": {"elements": self.clients},
            "/api/sites/site-1/inventory": {"elements": self.inventory},
        }[path])
