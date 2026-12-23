"""Compatibility with Home Assistant's built-in Nmap Tracker."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pytest_homeassistant.common import (
    MockConfigEntry,
    async_test_home_assistant,
    flush_store,
)

from homeassistant import config_entries, loader
from homeassistant.components.device_tracker import (
    CONF_CONSIDER_HOME,
    CONF_SCAN_INTERVAL,
)
from homeassistant.const import CONF_EXCLUDE, CONF_HOSTS, EVENT_HOMEASSISTANT_STARTED
from homeassistant.core import CoreState, HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import device_registry as dr, entity_registry as er
from homeassistant.helpers.translation import async_get_translations

from custom_components.nmap_tracker.const import (
    CONF_HOME_INTERVAL,
    CONF_HOSTS_EXCLUDE,
    CONF_HOSTS_LIST,
    CONF_MAC_EXCLUDE,
    CONF_OPENWRT_ENABLED,
    CONF_OPENWRT_PASSWORD,
    CONF_OPTIONS,
    DOMAIN,
)

from . import IP, MAC, NMAP_OPTIONS, OPTIONS, OTHER_MAC, ROUTER_OPTIONS, SECOND_IP


async def test_custom_loader(hass: HomeAssistant) -> None:
    """Load the override and its resolved forms through Core's own loader."""
    assert DOMAIN == "nmap_tracker"
    integration = await loader.async_get_integration(hass, DOMAIN)
    assert integration.pkg_path == "custom_components.nmap_tracker"
    assert integration.version is not None
    for name in ("config_flow", "device_tracker", "diagnostics"):
        platform = await integration.async_get_platform(name)
        assert platform.__name__ == f"{integration.pkg_path}.{name}"

    for category, step in (("config", "user"), ("options", "init")):
        labels = await async_get_translations(hass, "en", category, {DOMAIN})
        prefix = f"component.{DOMAIN}.{category}.step"
        assert labels[f"{prefix}.{step}.data.{CONF_OPENWRT_ENABLED}"]
        assert labels[f"{prefix}.openwrt.data.{CONF_OPENWRT_PASSWORD}"]
        assert all("[%key:" not in label for label in labels.values())


async def test_legacy_migration(hass: HomeAssistant) -> None:
    """Core's v1.1 entries retain their original options and gain v1.2 lists."""
    original = {
        CONF_HOSTS: f"{IP},{SECOND_IP}",
        CONF_EXCLUDE: SECOND_IP,
        CONF_HOME_INTERVAL: 4,
        CONF_OPTIONS: "-sn",
    }
    entry = MockConfigEntry(domain=DOMAIN, options=original, version=1, minor_version=1)
    entry.add_to_hass(hass)
    hass.set_state(CoreState.not_running)
    assert await hass.config_entries.async_setup(entry.entry_id)
    assert (entry.version, entry.minor_version) == (1, 2)
    assert entry.options == {
        **original,
        CONF_HOSTS_LIST: [IP, SECOND_IP],
        CONF_HOSTS_EXCLUDE: [SECOND_IP],
        CONF_MAC_EXCLUDE: [],
    }
    assert entry.data == {}


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_existing_entry_round_trip(
    hass: HomeAssistant,
    scanner: MagicMock,
    getmac: MagicMock,
    hints: AsyncMock,
    device_registry: dr.DeviceRegistry,
    entity_registry: er.EntityRegistry,
) -> None:
    """An existing entry, entity and device survive each automatic options reload."""
    original = {
        **NMAP_OPTIONS,
        CONF_HOSTS_EXCLUDE: [SECOND_IP],
        CONF_MAC_EXCLUDE: [OTHER_MAC],
        CONF_CONSIDER_HOME: 240,
        CONF_SCAN_INTERVAL: 90,
        CONF_HOME_INTERVAL: 3,
        CONF_OPTIONS: "-sn",
    }
    entry = MockConfigEntry(domain=DOMAIN, options=original, minor_version=2)
    entry.add_to_hass(hass)
    connections = {(dr.CONNECTION_NETWORK_MAC, MAC)}
    device = device_registry.async_get_or_create(
        config_entry_id=entry.entry_id, connections=connections, name="Phone"
    )
    entity = entity_registry.async_get_or_create(
        "device_tracker",
        DOMAIN,
        MAC,
        suggested_object_id="my_phone",
        config_entry=entry,
        device_id=device.id,
    )
    addresses = {"mac": MAC.upper().replace(":", "-")}
    host = {
        "addresses": addresses,
        "status": {"state": "up", "reason": "test"},
        "hostnames": [{"name": "phone.example"}],
    }
    scanner.scan.return_value = {"scan": {IP: host}}
    hass.set_state(CoreState.not_running)
    assert await hass.config_entries.async_setup(entry.entry_id)
    hass.set_state(CoreState.running)
    hass.bus.async_fire(EVENT_HOMEASSISTANT_STARTED)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options == original
    assert hass.states.get(entity.entity_id) is not None
    hints.assert_not_awaited()
    getmac.assert_not_called()

    # Each subsequent scan lacks a native MAC. Only the disabled scan uses getmac.
    addresses.clear()
    getmac.return_value = MAC.replace(":", "").upper()
    flow = hass.config_entries.options
    for enabled in (True, False):
        before = entry.runtime_data
        result = await flow.async_init(entry.entry_id)
        assert result["step_id"] == "init"
        assert set(original) <= set(result["data_schema"].schema)
        result = await flow.async_configure(
            result["flow_id"], {**original, CONF_OPENWRT_ENABLED: enabled}
        )
        if enabled:
            assert result["step_id"] == "openwrt"
            result = await flow.async_configure(result["flow_id"], ROUTER_OPTIONS)
        assert result["type"] is FlowResultType.CREATE_ENTRY
        await hass.async_block_till_done(wait_background_tasks=True)
        assert hass.config_entries.async_entries(DOMAIN) == [entry]
        assert entry.runtime_data is not before
        assert (entry.version, entry.minor_version) == (1, 2)
        assert {k: entry.options[k] for k in original} == original
        assert entry.runtime_data.devices.ipv4_last_mac == {IP: MAC}
        registered = entity_registry.async_get(entity.entity_id)
        assert registered is not None
        assert registered.unique_id == MAC
        assert registered.device_id == device.id
        assert hass.states.get(entity.entity_id) is not None
        current = device_registry.async_get(device.id)
        assert current is not None
        assert current.connections == connections
        assert current.identifiers == set()
        if enabled:
            assert entry.data == ROUTER_OPTIONS
            assert hints.await_count == 2  # Validation and initial refresh
            getmac.assert_not_called()
        else:
            assert entry.options == original
            assert entry.data == {}
            assert hints.await_count == 2
            getmac.assert_called_once_with(ip=IP)


async def test_password_only_reload(
    hass: HomeAssistant, hints: AsyncMock
) -> None:
    """Changing credentials alone restarts the poller exactly once."""
    hass.set_state(CoreState.not_running)
    entry = MockConfigEntry(domain=DOMAIN, options=NMAP_OPTIONS, minor_version=2)
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    flow = hass.config_entries.options
    for password in ("test-first", "test-second"):
        previous = entry.runtime_data
        previous_options = entry.options
        hints.reset_mock()
        result = await flow.async_init(entry.entry_id)
        result = await flow.async_configure(result["flow_id"], OPTIONS)
        result = await flow.async_configure(
            result["flow_id"], {**ROUTER_OPTIONS, CONF_OPENWRT_PASSWORD: password}
        )
        assert result["type"] is FlowResultType.CREATE_ENTRY
        await hass.async_block_till_done(wait_background_tasks=True)
        if password == "test-second":
            assert entry.options == previous_options
        assert entry.runtime_data is not previous
        assert entry.data[CONF_OPENWRT_PASSWORD] == password
        assert hints.await_count == 2


@pytest.mark.usefixtures("hints")
async def test_builtin_rollback(hass: HomeAssistant) -> None:
    """Restore a saved, enabled entry in a fresh Core without custom integrations."""
    # Also exercise a previous custom build that wrote credentials to options.
    entry = MockConfigEntry(
        domain=DOMAIN, options={**OPTIONS, **ROUTER_OPTIONS}, minor_version=2
    )
    entry.add_to_hass(hass)
    hass.set_state(CoreState.not_running)
    assert await hass.config_entries.async_setup(entry.entry_id)
    assert entry.data == ROUTER_OPTIONS
    assert entry.options == OPTIONS
    await flush_store(hass.config_entries._store)
    assert await hass.config_entries.async_unload(entry.entry_id)

    # The test helper defaults to an empty custom component catalog. Keep the
    # built-in config flow registration local to this simulated restart.
    with patch.dict(config_entries.HANDLERS):
        async with async_test_home_assistant(
            initial_state=CoreState.not_running
        ) as core:
            try:
                await core.config_entries.async_initialize()
                integration = await loader.async_get_integration(core, DOMAIN)
                assert integration.pkg_path == "homeassistant.components.nmap_tracker"
                component = await integration.async_get_component()
                with patch.object(component, "async_migrate_entry") as migrate:
                    assert await core.config_entries.async_setup(entry.entry_id)
                    migrate.assert_not_called()
                restored = core.config_entries.async_get_known_entry(entry.entry_id)
                assert restored.as_dict() == entry.as_dict()
                assert type(restored.runtime_data).__module__ == integration.pkg_path
                diagnostics = await integration.async_get_platform("diagnostics")
                report = await diagnostics.async_get_config_entry_diagnostics(
                    core, restored
                )
                assert not ROUTER_OPTIONS.keys() & report["options"].keys()
                result = await core.config_entries.options.async_init(entry.entry_id)
                assert CONF_OPENWRT_ENABLED not in result["data_schema"].schema
                assert await core.config_entries.async_unload(entry.entry_id)
            finally:
                await core.async_stop(force=True)
