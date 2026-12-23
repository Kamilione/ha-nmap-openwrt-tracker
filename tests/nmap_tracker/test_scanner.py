"""Test the MAC resolution boundary and existing Nmap presence semantics."""

from datetime import timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from freezegun.api import FrozenDateTimeFactory
import pytest
from pytest_homeassistant.common import MockConfigEntry, async_fire_time_changed

from homeassistant.components.device_tracker import CONF_CONSIDER_HOME
from homeassistant.const import EVENT_HOMEASSISTANT_STARTED, STATE_HOME, STATE_NOT_HOME
from homeassistant.core import CoreState, HomeAssistant

from custom_components.nmap_tracker.const import (
    CONF_MAC_EXCLUDE,
    DOMAIN,
    TRACKER_SCAN_INTERVAL,
)
from custom_components.nmap_tracker.diagnostics import (
    async_get_config_entry_diagnostics,
)
from custom_components.nmap_tracker.openwrt import OpenWrtError

from . import IP, MAC, NMAP_OPTIONS, OPTIONS, OTHER_MAC, PASSWORD, SECOND_IP, URL

pytestmark = pytest.mark.usefixtures("hints", "scanner", "getmac")


def _result(ip: str = IP, mac: str | None = None, up: bool = True) -> dict[str, Any]:
    """Build a single-host scan result."""
    return {
        "scan": {
            ip: {
                "addresses": {"mac": mac} if mac else {},
                "status": {"state": "up" if up else "down", "reason": "test"},
                "hostnames": [{"name": "phone.example"}],
            }
        }
    }


async def _start(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    """Start Nmap after the device tracker platform has been set up."""
    hass.set_state(CoreState.not_running)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    hass.set_state(CoreState.running)
    hass.bus.async_fire(EVENT_HOMEASSISTANT_STARTED)
    await hass.async_block_till_done(wait_background_tasks=True)


async def _scan(hass: HomeAssistant, freezer: FrozenDateTimeFactory) -> None:
    """Wait for the next regular scan."""
    freezer.tick(timedelta(seconds=TRACKER_SCAN_INTERVAL))
    async_fire_time_changed(hass)
    await hass.async_block_till_done(wait_background_tasks=True)


async def test_disabled(
    hass: HomeAssistant,
    scanner: MagicMock,
    getmac: MagicMock,
    hints: AsyncMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Legacy entries use the original Nmap and getmac paths without router I/O."""
    entry = MockConfigEntry(domain=DOMAIN, options=NMAP_OPTIONS, minor_version=2)
    entry.add_to_hass(hass)
    scanner.scan.return_value = _result(mac=MAC)
    with patch("custom_components.nmap_tracker.openwrt.async_get_clientsession") as get:
        await _start(hass, entry)
        getmac.assert_not_called()
        scanner.scan.return_value = _result(SECOND_IP)
        getmac.return_value = OTHER_MAC
        await _scan(hass, freezer)
        getmac.assert_called_once_with(ip=SECOND_IP)
        get.assert_not_called()
    hints.assert_not_awaited()
    assert entry.options == NMAP_OPTIONS
    assert entry.runtime_data.devices.ipv4_last_mac == {IP: MAC, SECOND_IP: OTHER_MAC}


async def test_hit_and_miss(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    scanner: MagicMock,
    getmac: MagicMock,
    hints: AsyncMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Hits identify existing Nmap results only and misses still use getmac."""
    scanner.scan.return_value = _result()
    await _start(hass, entry)
    getmac.assert_not_called()
    devices = entry.runtime_data.devices
    assert devices.ipv4_last_mac == {IP: MAC}
    assert devices.tracked[MAC].hostname == "phone.example"
    scanner.scan.return_value = _result(SECOND_IP)
    getmac.return_value = OTHER_MAC
    await _scan(hass, freezer)
    getmac.assert_called_once_with(ip=SECOND_IP)
    assert devices.ipv4_last_mac[SECOND_IP] == OTHER_MAC
    hints.assert_awaited_once()
    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    for value in (PASSWORD, URL, "ha-reader"):
        assert value not in str(diagnostics)


async def test_mismatch(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    scanner: MagicMock,
    getmac: MagicMock,
    freezer: FrozenDateTimeFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Warn once per distinct conflict and allow a fresh warning after agreement."""
    scanner.scan.return_value = _result(mac=OTHER_MAC.upper())
    await _start(hass, entry)
    assert entry.runtime_data.devices.ipv4_last_mac[IP] == OTHER_MAC
    assert entry.runtime_data._mac_cache.get_mac(IP) == MAC
    scanner.scan.return_value = _result(mac=OTHER_MAC.replace(":", "-"))
    await _scan(hass, freezer)
    assert caplog.text.count("MAC mismatch") == 1
    scanner.scan.return_value = _result(mac=MAC.upper().replace(":", "-"))
    await _scan(hass, freezer)
    assert caplog.text.count("MAC mismatch") == 1
    scanner.scan.return_value = _result(mac=OTHER_MAC)
    await _scan(hass, freezer)
    assert caplog.text.count("MAC mismatch") == 2
    getmac.assert_not_called()


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_presence(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    scanner: MagicMock,
    getmac: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """A fresh hint neither creates an offline host nor resets consider_home."""
    hass.config_entries.async_update_entry(
        entry, options={**OPTIONS, CONF_CONSIDER_HOME: 180}
    )
    scanner.scan.return_value = _result(up=False)
    await _start(hass, entry)
    assert not entry.runtime_data.devices.tracked
    assert hass.states.get("device_tracker.phone") is None
    scanner.scan.return_value = _result()
    await _scan(hass, freezer)
    device = entry.runtime_data.devices.tracked[MAC]
    last_up = device.last_update
    assert hass.states.get("device_tracker.phone").state == STATE_HOME
    scanner.scan.return_value = _result(up=False)
    await _scan(hass, freezer)
    first_offline = device.first_offline
    assert first_offline is not None
    await _scan(hass, freezer)
    assert device.first_offline == first_offline
    assert hass.states.get("device_tracker.phone").state == STATE_HOME
    await _scan(hass, freezer)
    assert hass.states.get("device_tracker.phone").state == STATE_NOT_HOME
    assert device.last_update == last_up
    assert entry.runtime_data._mac_cache.get_mac(IP) == MAC
    getmac.assert_not_called()


async def test_initial_outage_and_missing_mac(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    scanner: MagicMock,
    getmac: MagicMock,
    hints: AsyncMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A failed initial refresh still runs Nmap and preserves its failure behavior."""
    hints.side_effect = OpenWrtError
    scanner.scan.return_value = _result()
    await _start(hass, entry)
    scanner.scan.assert_called_once()
    getmac.assert_called_once_with(ip=IP)
    assert f"No MAC address found for {IP}" in caplog.text
    assert not entry.runtime_data.devices.tracked


async def test_cache_respects_exclusions(
    hass: HomeAssistant, entry: MockConfigEntry, scanner: MagicMock, getmac: MagicMock
) -> None:
    """A cached MAC passes through the usual exclusion filter."""
    hass.config_entries.async_update_entry(
        entry, options={**OPTIONS, CONF_MAC_EXCLUDE: [MAC]}
    )
    scanner.scan.return_value = _result()
    await _start(hass, entry)
    assert not entry.runtime_data.devices.tracked
    getmac.assert_not_called()
