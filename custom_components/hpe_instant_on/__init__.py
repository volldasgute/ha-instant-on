"""HPE Aruba Networking Instant On integration (unofficial cloud API)."""
from __future__ import annotations

import logging
from pathlib import Path

from homeassistant.components import frontend, panel_custom
from homeassistant.components.frontend import add_extra_js_url
from homeassistant.components.http import StaticPathConfig
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.aiohttp_client import async_create_clientsession
from homeassistant.helpers.storage import Store
from homeassistant.helpers.typing import ConfigType

from . import websocket
from .api import InstantOnClient, InstantOnError
from .const import (
    CONF_ACTIVE_SCAN,
    CONF_INTERNET,
    CONF_NAME_LOOKUP,
    CONF_REFRESH_TOKEN,
    CONF_SHOW_PANEL,
    DOMAIN,
    PANEL_ICON,
    PANEL_URL_PATH,
    option,
)
from .coordinator import InstantOnCoordinator
from .entity import site_device_info
from .ha_devices import HaDevices
from .history import TalkerHistory
from .internet import InternetCoordinator
from .names import ClientNamer

_LOGGER = logging.getLogger(__name__)

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)
CARD_URL = "/hpe_instant_on/hpe-instant-on-card.js"
CARD_PATH = Path(__file__).parent / "frontend" / "hpe-instant-on-card.js"

PLATFORMS = [Platform.BINARY_SENSOR, Platform.BUTTON, Platform.DEVICE_TRACKER, Platform.SENSOR]

type InstantOnConfigEntry = ConfigEntry[InstantOnCoordinator]


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Serve the dashboard card and its data feed (once, for all entries)."""
    websocket.async_register(hass)
    await hass.http.async_register_static_paths([StaticPathConfig(CARD_URL, str(CARD_PATH), True)])
    # Version query busts browser caches after an update.
    version = await hass.async_add_executor_job(lambda: int(CARD_PATH.stat().st_mtime))
    hass.data[DOMAIN] = {"module_url": f"{CARD_URL}?v={version}"}
    add_extra_js_url(hass, hass.data[DOMAIN]["module_url"])
    return True


def _panel_wanted(hass: HomeAssistant) -> bool:
    return any(
        option(e, CONF_SHOW_PANEL)
        for e in hass.config_entries.async_entries(DOMAIN)
        if not e.disabled_by
    )


async def _async_update_panel(hass: HomeAssistant, keep: bool = True) -> None:
    """Show the built-in Network panel while any entry wants it, remove it otherwise."""
    registered = PANEL_URL_PATH in hass.data.get(frontend.DATA_PANELS, {})
    if keep and _panel_wanted(hass):
        if not registered:
            await panel_custom.async_register_panel(
                hass,
                frontend_url_path=PANEL_URL_PATH,
                webcomponent_name="hpe-instant-on-panel",
                module_url=hass.data[DOMAIN]["module_url"],
                sidebar_title="Netzwerk" if hass.config.language.startswith("de") else "Network",
                sidebar_icon=PANEL_ICON,
                # The panel lists every device with its MAC and IP address.
                require_admin=True,
                config={},
            )
    elif registered:
        frontend.async_remove_panel(hass, PANEL_URL_PATH)


async def async_setup_entry(hass: HomeAssistant, entry: InstantOnConfigEntry) -> bool:
    # Own session (own cookie jar) so SSO cookies don't leak into HA's shared session.
    # Home Assistant detaches it when the entry unloads.
    session = async_create_clientsession(hass)

    @callback
    def save_token(token: str) -> None:
        """Each refresh token works once, so the next one has to be stored right away."""
        hass.config_entries.async_update_entry(entry, data={**entry.data, CONF_REFRESH_TOKEN: token})

    client = InstantOnClient(session, entry.data[CONF_REFRESH_TOKEN], save_token)
    coordinator = InstantOnCoordinator(hass, entry, client)
    if option(entry, CONF_NAME_LOOKUP):
        namer = ClientNamer(hass, option(entry, CONF_ACTIVE_SCAN), coordinator.async_update_listeners)
        await namer.async_load()
        entry.async_on_unload(namer.async_cancel)
        coordinator.namer = namer
    ha = HaDevices(hass, entry.entry_id)
    await ha.async_load()
    for unsub in ha.async_listen():
        entry.async_on_unload(unsub)
    coordinator.ha = ha
    history = TalkerHistory(hass, entry.entry_id)
    await history.async_load()
    coordinator.history = history
    await coordinator.async_config_entry_first_refresh()
    # Register site devices first so APs and switches can link to them by id.
    dev_reg = dr.async_get(hass)
    for site_id, site_data in coordinator.data.items():
        device = dev_reg.async_get_or_create(config_entry_id=entry.entry_id, **_as_kwargs(site_device_info(site_data)))
        coordinator.site_device_ids[site_id] = device.id
    if option(entry, CONF_INTERNET):
        internet = InternetCoordinator(hass, entry)
        await internet.async_load_last_speedtest()
        await internet.async_config_entry_first_refresh()
        internet.async_start_schedule()
        coordinator.internet = internet
    entry.runtime_data = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    await _async_update_panel(hass)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: InstantOnConfigEntry) -> bool:
    unloaded = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unloaded:
        # Keep the panel only if another loaded entry still wants it.
        others = [
            e for e in hass.config_entries.async_loaded_entries(DOMAIN)
            if e.entry_id != entry.entry_id and option(e, CONF_SHOW_PANEL)
        ]
        await _async_update_panel(hass, keep=bool(others))
    return unloaded


async def async_remove_config_entry_device(
    hass: HomeAssistant, entry: InstantOnConfigEntry, device: dr.DeviceEntry
) -> bool:
    """Allow deleting a site or device that Instant On no longer reports."""
    data = entry.runtime_data.data or {}
    current = {f"site_{site_id}" for site_id in data} | {
        f"dev_{dev.get('id') or dev.get('macAddress')}" for sd in data.values() for dev in sd.inventory
    }
    if entry.runtime_data.internet:
        current.add(f"internet_{entry.entry_id}")
    return not any(len(i) == 2 and i[0] == DOMAIN and i[1] in current for i in device.identifiers)


def _as_kwargs(info) -> dict:
    """A DeviceInfo as keyword arguments: a dataclass with as_dict() on Home Assistant 2026.11+, a dict before."""
    return info.as_dict() if hasattr(info, "as_dict") else dict(info)


async def async_remove_entry(hass: HomeAssistant, entry: InstantOnConfigEntry) -> None:
    """Sign out at HPE and delete this entry's saved data."""
    session = async_create_clientsession(hass, auto_cleanup=False)
    try:
        await InstantOnClient(session, entry.data.get(CONF_REFRESH_TOKEN)).revoke()
    except InstantOnError as err:
        _LOGGER.warning("Couldn't end the Instant On session: %s", err)
    finally:
        session.detach()
    for key in (f"{DOMAIN}.talkers.{entry.entry_id}", f"{DOMAIN}.speedtest.{entry.entry_id}", f"{DOMAIN}.seen.{entry.entry_id}"):
        await Store(hass, 1, key).async_remove()

    if not [e for e in hass.config_entries.async_entries(DOMAIN) if e.entry_id != entry.entry_id]:
        await Store(hass, 1, f"{DOMAIN}.client_names").async_remove()
        vendors = Path(hass.config.path(".storage", f"{DOMAIN}.manuf.gz"))
        await hass.async_add_executor_job(lambda: vendors.unlink(missing_ok=True))
