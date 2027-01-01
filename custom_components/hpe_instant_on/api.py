"""Read-only client for the unofficial HPE Networking Instant On cloud API.

The sign-in follows the web portal: password and one-time code give a session token, which is exchanged for an
OAuth access token and a refresh token. Password and code are used once and never stored. Refresh tokens work once:
every renewal returns the next one, which is handed to `on_token` before anything else happens.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Callable
import hashlib
import logging
import secrets
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import aiohttp

from .const import API_VERSION, PORTAL_URL, TOKEN_LIFETIME_FALLBACK, TRUSTED_DOMAINS

_LOGGER = logging.getLogger(__name__)

TIMEOUT = aiohttp.ClientTimeout(total=30)
RENEW_BEFORE = 120  # seconds before the access token expires
DEFAULT_RETRY_AFTER = 300


class InstantOnError(Exception):
    """Network problem or unexpected answer. Trying again later may help."""


class InstantOnRateLimitError(InstantOnError):
    """Too many requests."""

    def __init__(self, retry_after: float) -> None:
        super().__init__(f"Too many requests, retry in {retry_after:.0f} s")
        self.retry_after = retry_after


class InstantOnAuthError(InstantOnError):
    """Sign-in needed or rejected."""


class InstantOnCodeRequired(InstantOnAuthError):
    """A one-time code is missing or wrong."""


class InstantOnAccountLocked(InstantOnAuthError):
    """HPE locked the account."""


def trusted_url(url: Any) -> str:
    """Return the URL if it may receive credentials, otherwise raise."""
    parts = urlsplit(str(url))
    host = parts.hostname or ""
    if parts.scheme != "https" or not any(host == d or host.endswith(f".{d}") for d in TRUSTED_DOMAINS):
        raise InstantOnError("The portal named an unexpected server; nothing was sent there")
    return str(url).rstrip("/")


def _random(size: int) -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(size)).rstrip(b"=").decode()


def _retry_after(value: str | None) -> float:
    try:
        return min(max(float(value or ""), 30), 3600)
    except ValueError:
        return DEFAULT_RETRY_AFTER


def _sign_in_error(status: int, body: dict[str, Any]) -> InstantOnError:
    """Explain a rejected sign-in. Only HPE's error text is read, never anything the user typed."""
    if status >= 500:
        return InstantOnError(f"Sign-in service unavailable (HTTP {status})")
    text = str(body.get("error_description") or "").lower()
    if "otp" in text:
        return InstantOnCodeRequired("One-time code missing or wrong")
    if "locked" in text or "disabled" in text:
        return InstantOnAccountLocked("Account locked")
    if status in (400, 401, 403) or body.get("error"):
        return InstantOnAuthError("Email or password rejected")
    return InstantOnError(f"Unexpected sign-in answer (HTTP {status})")


class InstantOnClient:
    """Sends GET requests to the API, and POST requests only to sign in and out."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        refresh_token: str | None = None,
        on_token: Callable[[str], None] | None = None,
    ) -> None:
        self._session = session
        self.refresh_token = refresh_token
        self._on_token = on_token
        self._settings: dict[str, str] | None = None
        self._access_token: str | None = None
        self._renew_at = 0.0
        self._lock = asyncio.Lock()

    # ---------------------------------------------------------------- HTTP
    async def _send(self, method: str, url: str, **kwargs: Any) -> tuple[int, Any, str]:
        """Return status, decoded JSON (None if it isn't JSON) and the Location header. Never follows redirects."""
        try:
            async with self._session.request(method, url, allow_redirects=False, timeout=TIMEOUT, **kwargs) as resp:
                if resp.status == 429:
                    raise InstantOnRateLimitError(_retry_after(resp.headers.get("Retry-After")))
                try:
                    body = await resp.json(content_type=None)
                except ValueError:
                    body = None
                return resp.status, body, resp.headers.get("Location", "")
        except (aiohttp.ClientError, TimeoutError, OSError) as err:
            # The exception text can contain the full URL with its session token, so name only its type.
            raise InstantOnError(f"Instant On not reachable ({type(err).__name__})") from None

    async def _get_settings(self) -> dict[str, str]:
        if self._settings is None:
            status, body, _ = await self._send("GET", f"{PORTAL_URL}/settings.json")
            if status != 200 or not isinstance(body, dict):
                raise InstantOnError(f"Portal settings not available (HTTP {status})")
            try:
                self._settings = {
                    "api": trusted_url(body["restApiUrl"]),
                    "sso": trusted_url(body["ssoFqdn"]),
                    "client_id": str(body["ssoClientIdAuthZ"]),
                    "redirect_uri": str(body["ssoRedirectUrl"]),
                }
            except KeyError as err:
                raise InstantOnError(f"Portal settings lack {err}") from err
        return self._settings

    # ------------------------------------------------------------- sign-in
    async def sign_in(self, username: str, password: str, code: str | None = None) -> None:
        """Sign in once. Raises InstantOnCodeRequired if the account asks for a one-time code."""
        cfg = await self._get_settings()
        form = {"username": username, "password": password}
        if code:
            form["otp"] = "".join(code.split())
        status, body, _ = await self._send("POST", f"{cfg['sso']}/aio/api/v1/mfa/validate/full", data=form)
        body = body if isinstance(body, dict) else {}
        session_token = body.get("access_token")
        if status != 200 or body.get("error") or not session_token:
            raise _sign_in_error(status, body)

        verifier, state = _random(48), _random(24)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        status, _, location = await self._send(
            "GET",
            f"{cfg['sso']}/as/authorization.oauth2",
            params={
                "client_id": cfg["client_id"],
                "redirect_uri": cfg["redirect_uri"],
                "response_type": "code",
                "scope": "profile openid",
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "sessionToken": session_token,
            },
        )
        answer = parse_qs(urlsplit(location).query)
        if "code" not in answer:
            raise InstantOnError(f"Sign-in was not completed (HTTP {status})")
        if not secrets.compare_digest(answer.get("state", [""])[0].encode(), state.encode()):
            raise InstantOnError("Sign-in answer doesn't belong to this request")

        status, body, _ = await self._send(
            "POST",
            f"{cfg['sso']}/as/token.oauth2",
            data={
                "client_id": cfg["client_id"],
                "redirect_uri": cfg["redirect_uri"],
                "code": answer["code"][0],
                "code_verifier": verifier,
                "grant_type": "authorization_code",
            },
        )
        self._store_tokens(status, body)

    def _store_tokens(self, status: int, body: Any) -> None:
        if status in (400, 401, 403):
            raise InstantOnAuthError("The saved session is no longer valid")
        if status != 200 or not isinstance(body, dict) or not body.get("access_token"):
            raise InstantOnError(f"Unexpected token answer (HTTP {status})")
        new = body.get("refresh_token")
        if new and new != self.refresh_token:
            self.refresh_token = new
            if self._on_token:
                self._on_token(new)
        if not self.refresh_token:
            raise InstantOnError("HPE didn't return a refresh token")
        self._access_token = body["access_token"]
        try:
            lifetime = float(body.get("expires_in"))
        except (TypeError, ValueError):
            lifetime = TOKEN_LIFETIME_FALLBACK
        self._renew_at = time.monotonic() + max(lifetime - RENEW_BEFORE, 30)

    async def _renew(self, rejected: str | None) -> None:
        """Get a new access token, unless another request already did."""
        async with self._lock:
            if self._access_token and self._access_token != rejected and time.monotonic() < self._renew_at:
                return
            if not self.refresh_token:
                raise InstantOnAuthError("Not signed in")
            cfg = await self._get_settings()
            status, body, _ = await self._send(
                "POST",
                f"{cfg['sso']}/as/token.oauth2",
                data={
                    "client_id": cfg["client_id"],
                    "grant_type": "refresh_token",
                    "refresh_token": self.refresh_token,
                },
            )
            self._store_tokens(status, body)

    async def _token(self, rejected: str | None = None) -> str:
        if not self._access_token or self._access_token == rejected or time.monotonic() >= self._renew_at:
            # Finish a started renewal even if the caller is cancelled (reload, shutdown). Otherwise HPE has used up
            # the old refresh token while the new one is lost, and the user would have to sign in again.
            await asyncio.shield(asyncio.create_task(self._renew(rejected)))
        assert self._access_token
        return self._access_token

    async def revoke(self) -> None:
        """End the session at HPE."""
        if not self.refresh_token:
            return
        cfg = await self._get_settings()
        status, _, _ = await self._send(
            "POST",
            f"{cfg['sso']}/as/revoke_token.oauth2",
            data={"client_id": cfg["client_id"], "token": self.refresh_token, "token_type_hint": "refresh_token"},
        )
        if status != 200:
            raise InstantOnError(f"Sign-out answered HTTP {status}")
        self.refresh_token = self._access_token = None

    # ----------------------------------------------------------------- API
    async def _get(self, path: str) -> Any:
        cfg = await self._get_settings()
        rejected: str | None = None
        for _ in range(2):
            token = await self._token(rejected)
            status, body, _ = await self._send(
                "GET",
                f"{cfg['api']}{path}",
                headers={
                    "Authorization": f"Bearer {token}",
                    "x-ion-api-version": API_VERSION,
                    "Accept": "application/json",
                },
            )
            if status != 401:
                break
            rejected = token
        if status == 401:
            raise InstantOnAuthError("Access rejected")
        if status != 200 or body is None:
            # Leave out the path: it holds the site id.
            raise InstantOnError(f"Instant On answered HTTP {status}")
        return body

    @staticmethod
    def _elements(body: Any) -> list[dict[str, Any]]:
        items = body.get("elements") if isinstance(body, dict) else body
        return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []

    async def get_sites(self) -> list[dict[str, Any]]:
        """Sites this account can see."""
        return self._elements(await self._get("/api/sites/"))

    async def get_clients(self, site_id: str) -> list[dict[str, Any]]:
        """Wired and wireless clients, including recently seen ones."""
        return self._elements(await self._get(f"/api/sites/{site_id}/clientSummary"))

    async def get_inventory(self, site_id: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Access points and switches, and the metaData that lists every device of the site."""
        body = await self._get(f"/api/sites/{site_id}/inventory")
        meta = body.get("metaData") if isinstance(body, dict) else None
        return self._elements(body), meta if isinstance(meta, dict) else {}
