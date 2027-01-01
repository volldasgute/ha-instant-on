"""Run the integration in Home Assistant against the fake cloud."""

from datetime import timedelta

from homeassistant.config_entries import ConfigEntryState
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed

from custom_components.hpe_instant_on.const import DOMAIN
from custom_components.hpe_instant_on.diagnostics import async_get_config_entry_diagnostics, redact
from custom_components.hpe_instant_on.ha_devices import plain

from .fake_cloud import CLIENTS, CODE, INVENTORY, NAS, PASSWORD, PHONE, USER, Response

LOGIN = {"username": USER, "password": PASSWORD, "accept_risk": True}


async def start(hass, step_input=LOGIN):
    flow = await hass.config_entries.flow.async_init(DOMAIN, context={"source": "user"})
    return await hass.config_entries.flow.async_configure(flow["flow_id"], step_input)


async def go_on(hass, flow, data):
    return await hass.config_entries.flow.async_configure(flow["flow_id"], data)


async def set_up(hass):
    flow = await start(hass)
    assert flow["step_id"] == "mfa"
    flow = await go_on(hass, flow, {"mfa_code": CODE})
    assert flow["step_id"] == "sites"
    result = await go_on(hass, flow, {"sites": ["site-1"]})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done(wait_background_tasks=True)
    return result["result"]


def state(hass, platform, unique_id):
    entity_id = er.async_get(hass).async_get_entity_id(platform, DOMAIN, unique_id)
    return hass.states.get(entity_id) if entity_id else None


async def poll(hass, seconds):
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=seconds))
    await hass.async_block_till_done(wait_background_tasks=True)


async def test_setup(hass, cloud):
    entry = await set_up(hass)
    assert entry.state is ConfigEntryState.LOADED
    assert dict(entry.data) == {"username": USER, "refresh_token": cloud.valid, "sites": ["site-1"]}
    assert state(hass, "sensor", "site-1_clients").state == "2"
    assert state(hass, "sensor", "site-1_throughput_down").state == "3.0"
    assert state(hass, "sensor", "dev_sw-1_poe_power").state == "26"
    assert state(hass, "sensor", "dev_ap-1_channel_utilization").state == "12"
    assert state(hass, "binary_sensor", "dev_ap-1_online").state == "on"
    # Nothing that contacts others or floods the registry without being asked.
    assert entry.runtime_data.internet is None
    assert not [e for e in er.async_get(hass).entities.values() if e.platform == DOMAIN and e.domain == "device_tracker"]
    assert await hass.config_entries.async_unload(entry.entry_id)


async def test_wrong_code_then_right(hass, cloud):
    flow = await go_on(hass, await start(hass), {"mfa_code": "000000"})
    assert flow["errors"] == {"base": "invalid_code"}
    flow = await go_on(hass, flow, {"mfa_code": CODE})
    assert flow["step_id"] == "sites"
    flow = await go_on(hass, flow, {"sites": []})
    assert flow["errors"] == {"base": "select_site"}


async def test_form_errors(hass, cloud):
    flow = await start(hass, {**LOGIN, "accept_risk": False})
    assert flow["errors"] == {"base": "accept_risk"}
    assert cloud.calls == []
    cloud.fail["/settings.json"] = Response(503)
    flow = await go_on(hass, flow, LOGIN)
    assert flow["errors"] == {"base": "cannot_connect"}
    cloud.fail.clear()
    flow = await go_on(hass, flow, {**LOGIN, "password": "falsch"})
    assert flow["errors"] == {"base": "invalid_auth"}
    assert (await go_on(hass, flow, LOGIN))["step_id"] == "mfa"


async def test_abandoned_sign_in_is_revoked(hass, cloud):
    flow = await go_on(hass, await start(hass), {"mfa_code": CODE})
    hass.config_entries.flow.async_abort(flow["flow_id"])
    await hass.async_block_till_done(wait_background_tasks=True)
    assert cloud.revoked == ["refresh-1"]


async def test_new_token_is_saved_without_reload(hass, cloud):
    entry = await set_up(hass)
    coordinator = entry.runtime_data
    coordinator.client._renew_at = 0
    await coordinator.async_refresh()
    await hass.async_block_till_done()
    assert entry.data["refresh_token"] == cloud.valid
    assert entry.runtime_data is coordinator


async def test_outage_and_recovery(hass, cloud):
    entry = await set_up(hass)
    cloud.fail["/api/sites/"] = Response(500)
    await entry.runtime_data.async_refresh()
    await hass.async_block_till_done()
    assert state(hass, "sensor", "site-1_clients").state == "unavailable"
    assert not hass.config_entries.flow.async_progress()
    cloud.fail.clear()
    await entry.runtime_data.async_refresh()
    await hass.async_block_till_done()
    assert state(hass, "sensor", "site-1_clients").state == "2"


async def test_slows_down_when_asked(hass, cloud):
    entry = await set_up(hass)
    cloud.fail["/api/sites/"] = Response(429, headers={"Retry-After": "600"})
    await poll(hass, 70)
    assert not entry.runtime_data.last_update_success
    before = len(cloud.calls)
    await poll(hass, 400)
    assert len(cloud.calls) == before


async def test_sign_in_again(hass, cloud):
    entry = await set_up(hass)
    cloud.valid = cloud.access = None  # HPE ended the session
    await entry.runtime_data.async_refresh()
    await hass.async_block_till_done()
    (flow,) = hass.config_entries.flow.async_progress()
    assert flow["step_id"] == "reauth_confirm"
    flow = await go_on(hass, flow, {"password": PASSWORD})
    assert flow["step_id"] == "mfa"
    result = await go_on(hass, flow, {"mfa_code": CODE})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert result["reason"] == "reauth_successful"
    assert entry.state is ConfigEntryState.LOADED
    assert entry.data["refresh_token"] == cloud.valid
    assert cloud.revoked == []


async def test_removal_signs_out(hass, cloud):
    entry = await set_up(hass)
    token = entry.data["refresh_token"]
    await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert cloud.revoked == [token]


async def test_options_add_trackers(hass, cloud):
    entry = await set_up(hass)
    flow = await hass.config_entries.options.async_init(entry.entry_id)
    defaults = flow["data_schema"]({})
    assert not (defaults["internet_health"] or defaults["active_scan"] or defaults["speedtest_hours"])
    await hass.config_entries.options.async_configure(flow["flow_id"], {**defaults, "track_clients": True})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert er.async_get(hass).async_get_entity_id("device_tracker", DOMAIN, PHONE)


async def test_new_device_appears(hass, cloud):
    entry = await set_up(hass)
    cloud.inventory = [*INVENTORY, {**INVENTORY[1], "id": "ap-2", "macAddress": "aa:bb:cc:00:01:03", "name": "AP Garten"}]
    await entry.runtime_data.async_refresh()
    await hass.async_block_till_done(wait_background_tasks=True)
    assert state(hass, "binary_sensor", "dev_ap-2_online").state == "on"


async def test_hostile_host_name(hass, cloud):
    entry = await set_up(hass)
    evil = "[Update](https://evil.example) **x**"
    cloud.clients = [*CLIENTS, {"macAddress": "aa:bb:cc:00:00:09", "hostName": evil, "status": "up", "clientType": "wired"}]
    await entry.runtime_data.async_refresh()
    await hass.async_block_till_done(wait_background_tasks=True)
    notes = hass.data["persistent_notification"]
    (note,) = notes.values()
    assert "](" not in note["message"] and "https://" not in note["message"]
    assert plain("a\nb") == "a b"


async def test_diagnostics_hide_personal_data(hass, cloud):
    entry = await set_up(hass)
    text = str(await async_get_config_entry_diagnostics(hass, entry))
    for secret in (USER, cloud.valid, PHONE, NAS, "192.168.1.20", "Zuhause", "Handy", "Keller", "OPNsense"):
        assert secret not in text, secret
    assert "1930" in text
    assert redact({"x": "fe80::1", PHONE: 1, "y": "2001:db8:0:0:1:2:3:4", "at": "12:30:15"}) == {
        "x": "**REDACTED**", "**REDACTED**1": 1, "y": "**REDACTED**", "at": "12:30:15"
    }


async def test_overview_is_for_admins(hass, cloud, hass_ws_client, hass_read_only_access_token):
    await set_up(hass)
    admin = await hass_ws_client(hass)
    await admin.send_json_auto_id({"type": "hpe_instant_on/overview"})
    (site,) = (await admin.receive_json())["result"]["sites"]
    assert site["gateway"] == "OPNsense"
    ap = next(d for d in site["devices"] if d["id"] == "ap-1")
    assert (ap["uplink"], ap["uplink_port"]) == ("sw-1", 1)
    other = await hass_ws_client(hass, hass_read_only_access_token)
    await other.send_json_auto_id({"type": "hpe_instant_on/overview"})
    assert (await other.receive_json())["error"]["code"] == "unauthorized"
    assert hass.data["frontend_panels"]["hpe-instant-on"].require_admin


async def test_devices_are_linked(hass, cloud):
    await set_up(hass)
    (entry,) = hass.config_entries.async_entries(DOMAIN)
    devices = {
        ident[1]: dev for dev in dr.async_entries_for_config_entry(dr.async_get(hass), entry.entry_id) for ident in dev.identifiers
    }
    assert devices["dev_ap-1"].via_device_id == devices["site_site-1"].id
