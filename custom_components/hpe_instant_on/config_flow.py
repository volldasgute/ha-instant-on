"""Sign-in with optional one-time code, site selection, re-authentication and options."""

from __future__ import annotations

from collections.abc import Mapping
import logging
from typing import Any

import aiohttp
from homeassistant.config_entries import (
    SOURCE_REAUTH,
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
    OptionsFlowWithReload,
)
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import selector
from homeassistant.helpers.aiohttp_client import async_create_clientsession
import voluptuous as vol

from .api import (
    InstantOnAccountLocked,
    InstantOnAuthError,
    InstantOnClient,
    InstantOnCodeRequired,
    InstantOnError,
    InstantOnRateLimitError,
)
from .const import (
    CONF_ACCEPT_RISK,
    CONF_MFA_CODE,
    CONF_REFRESH_TOKEN,
    CONF_SCAN_INTERVAL,
    CONF_SITES,
    CONF_SPEEDTEST_HOURS,
    DOMAIN,
    MIN_SCAN_INTERVAL,
    OPTION_DEFAULTS,
    option,
)

_LOGGER = logging.getLogger(__name__)

EMAIL = selector.TextSelector(selector.TextSelectorConfig(type=selector.TextSelectorType.EMAIL, autocomplete="username"))
PASSWORD = selector.TextSelector(
    selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD, autocomplete="current-password")
)
CODE = selector.TextSelector(selector.TextSelectorConfig(autocomplete="one-time-code"))

USER_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_USERNAME): EMAIL,
        vol.Required(CONF_PASSWORD): PASSWORD,
        vol.Required(CONF_ACCEPT_RISK, default=False): selector.BooleanSelector(),
    }
)


async def _async_sign_out(hass: HomeAssistant, session: aiohttp.ClientSession, client: InstantOnClient) -> None:
    """End a session that no config entry uses."""
    try:
        await client.revoke()
    except InstantOnError as err:
        _LOGGER.debug("Unused session not ended: %s", err)
    finally:
        session.detach()


class InstantOnConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow."""

    VERSION = 1

    def __init__(self) -> None:
        self._username = ""
        self._password = ""  # only while the flow waits for the one-time code
        self._session: aiohttp.ClientSession | None = None
        self._client: InstantOnClient | None = None
        self._sites: dict[str, str] = {}
        self._keep_session = False

    @callback
    def async_remove(self) -> None:
        """Forget the password and sign out if the flow ends without an entry."""
        self._password = ""
        if self._session is None or self._client is None:
            return
        if self._keep_session or not self._client.refresh_token:
            self._session.detach()
        else:
            self.hass.async_create_background_task(
                _async_sign_out(self.hass, self._session, self._client), f"{DOMAIN} sign-out"
            )

    async def _async_sign_in(self, code: str | None = None) -> str | None:
        """Sign in and load the sites. Returns an error key, or None on success."""
        if self._client is None:
            self._session = async_create_clientsession(self.hass, auto_cleanup=False)
            self._client = InstantOnClient(self._session)
        try:
            if not self._client.refresh_token:
                await self._client.sign_in(self._username, self._password, code)
                self._password = ""
            self._sites = {str(s["id"]): str(s.get("name") or s["id"]) for s in await self._client.get_sites() if s.get("id")}
        except InstantOnCodeRequired:
            return "invalid_code" if code else "code_required"
        except InstantOnAccountLocked:
            return "account_locked"
        except InstantOnAuthError:
            return "invalid_auth"
        except InstantOnRateLimitError:
            return "rate_limited"
        except InstantOnError:
            return "cannot_connect"
        except Exception:
            _LOGGER.exception("Unexpected error during sign-in")
            return "unknown"
        return None if self._sites else "no_sites"

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Ask for email and password."""
        errors: dict[str, str] = {}
        suggested: dict[str, Any] = {}
        if user_input is not None:
            suggested = {k: v for k, v in user_input.items() if k != CONF_PASSWORD}
            username = user_input[CONF_USERNAME].strip()
            if not user_input[CONF_ACCEPT_RISK]:
                errors["base"] = "accept_risk"
            else:
                await self.async_set_unique_id(username.lower())
                self._abort_if_unique_id_configured()
                self._username, self._password = username, user_input[CONF_PASSWORD]
                error = await self._async_sign_in()
                if error == "code_required":
                    return await self.async_step_mfa()
                if error is None:
                    return await self._async_signed_in()
                errors["base"] = error
        return self.async_show_form(
            step_id="user", data_schema=self.add_suggested_values_to_schema(USER_SCHEMA, suggested), errors=errors
        )

    async def async_step_mfa(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Ask for the one-time code."""
        errors: dict[str, str] = {}
        if user_input is not None:
            error = await self._async_sign_in(user_input[CONF_MFA_CODE])
            if error is None:
                return await self._async_signed_in()
            errors["base"] = error
        return self.async_show_form(step_id="mfa", data_schema=vol.Schema({vol.Required(CONF_MFA_CODE): CODE}), errors=errors)

    async def _async_signed_in(self) -> ConfigFlowResult:
        assert self._client and self._client.refresh_token
        if self.source == SOURCE_REAUTH:
            self._keep_session = True
            return self.async_update_reload_and_abort(
                self._get_reauth_entry(), data_updates={CONF_REFRESH_TOKEN: self._client.refresh_token}
            )
        return await self.async_step_sites()

    async def async_step_sites(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Choose the sites."""
        errors: dict[str, str] = {}
        if user_input is not None:
            if user_input[CONF_SITES]:
                assert self._client
                self._keep_session = True
                return self.async_create_entry(
                    title=self._username,
                    data={
                        CONF_USERNAME: self._username,
                        CONF_REFRESH_TOKEN: self._client.refresh_token,
                        CONF_SITES: user_input[CONF_SITES],
                    },
                )
            errors["base"] = "select_site"
        choices = selector.SelectSelector(
            selector.SelectSelectorConfig(
                options=[selector.SelectOptionDict(value=k, label=v) for k, v in self._sites.items()], multiple=True
            )
        )
        return self.async_show_form(
            step_id="sites",
            data_schema=vol.Schema({vol.Required(CONF_SITES, default=list(self._sites)): choices}),
            errors=errors,
        )

    async def async_step_reauth(self, entry_data: Mapping[str, Any]) -> ConfigFlowResult:
        """Start again after HPE ended the session."""
        self._username = entry_data[CONF_USERNAME]
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Ask for the password of the same account."""
        errors: dict[str, str] = {}
        if user_input is not None:
            self._password = user_input[CONF_PASSWORD]
            error = await self._async_sign_in()
            if error == "code_required":
                return await self.async_step_mfa()
            if error is None:
                return await self._async_signed_in()
            errors["base"] = error
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema({vol.Required(CONF_PASSWORD): PASSWORD}),
            description_placeholders={"username": self._username},
            errors=errors,
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        """Return the options flow."""
        return InstantOnOptionsFlow()


class InstantOnOptionsFlow(OptionsFlowWithReload):
    """Change what is polled and shown."""

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Show all options."""
        if user_input is not None:
            return self.async_create_entry(data=user_input)
        limits = {
            CONF_SCAN_INTERVAL: vol.All(vol.Coerce(int), vol.Range(min=MIN_SCAN_INTERVAL, max=3600)),
            CONF_SPEEDTEST_HOURS: vol.All(vol.Coerce(int), vol.Range(min=0, max=168)),
        }
        schema = vol.Schema(
            {vol.Required(key, default=option(self.config_entry, key)): limits.get(key, bool) for key in OPTION_DEFAULTS}
        )
        return self.async_show_form(step_id="init", data_schema=schema)
