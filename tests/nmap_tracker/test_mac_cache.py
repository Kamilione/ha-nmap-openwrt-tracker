"""Exercise the cache with Home Assistant timers and in-memory Store I/O."""

import asyncio
from datetime import timedelta
import logging
from time import time
from typing import Any
from unittest.mock import AsyncMock

from freezegun.api import FrozenDateTimeFactory
import pytest
from pytest_homeassistant.common import MockConfigEntry, async_fire_time_changed

from homeassistant.core import CoreState, HomeAssistant

from custom_components.nmap_tracker.const import (
    CONF_HOSTS_LIST,
    CONF_OPENWRT_EXPIRATION,
    CONF_OPENWRT_REFRESH_INTERVAL,
    DOMAIN,
)
from custom_components.nmap_tracker.mac_cache import MacCache
from custom_components.nmap_tracker.openwrt import OpenWrtError

from . import (
    HINTS,
    IP,
    MAC,
    OPTIONS,
    OTHER_MAC,
    PASSWORD,
    ROUTER_OPTIONS,
    SECOND_IP,
    URL,
)

pytestmark = pytest.mark.usefixtures("hints", "scanner", "getmac")


def _key(entry: MockConfigEntry) -> str:
    return f"{DOMAIN}.{entry.entry_id}.openwrt"


async def _start(hass: HomeAssistant, entry: MockConfigEntry) -> MacCache:
    """Load the entry before HA starts Nmap, isolating the independent timer."""
    hass.set_state(CoreState.not_running)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    cache = entry.runtime_data._mac_cache
    assert isinstance(cache, MacCache)
    return cache


async def _advance(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory, seconds: int
) -> None:
    """Advance the clock and drain timer jobs."""
    freezer.tick(timedelta(seconds=seconds))
    async_fire_time_changed(hass)
    await hass.async_block_till_done(wait_background_tasks=True)


async def test_parse(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    hints: AsyncMock,
    hass_storage: dict[str, Any],
) -> None:
    """Keep all valid IPv4 addresses for a locally administered unicast MAC."""
    hints.return_value = {
        MAC.upper().replace(":", "-"): {
            "ipaddrs": [IP, SECOND_IP, IP, "bad ip", 123, "::1", None],
            "name": "speaker.example",
        },
        OTHER_MAC: {"ipaddrs": [], "ip6addrs": ["fe80::a"]},
        "00:00:00:00:00:01": {"ip6addrs": ["fe80::b"]},
        "00:00:00:00:00:02": {"ipaddrs": "192.0.2.1"},
        "00:00:00:00:00:03": None,
        "ff:ff:ff:ff:ff:ff": {"ipaddrs": [IP]},
        "01:00:5e:00:00:01": {"ipaddrs": [IP]},
        "00:00:00:00:00:00": {"ipaddrs": [IP]},
        "00:00:00:00:00:gg": {"ipaddrs": [IP]},
        "0--0123456789a---": {"ipaddrs": [IP]},
        "bad": {"ipaddrs": [IP]},
    }
    cache = await _start(hass, entry)
    assert cache.get_mac(IP) == cache.get_mac(SECOND_IP) == MAC
    assert cache.get_mac("::1") is None
    envelope = hass_storage[_key(entry)]
    assert envelope["version"] == 1
    assert envelope["data"]["hosts"] == {
        ip: {"mac": MAC, "hostname": "speaker.example"} for ip in (IP, SECOND_IP)
    }
    assert PASSWORD not in str(envelope)


async def test_conflicts_and_replacement(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    hints: AsyncMock,
    freezer: FrozenDateTimeFactory,
    caplog: pytest.LogCaptureFixture,
    hass_storage: dict[str, Any],
) -> None:
    """Ambiguity lasts for a full response even with a third claimant."""
    cache = await _start(hass, entry)
    assert cache.get_mac(IP) == MAC
    hints.return_value = {
        MAC: {"ipaddrs": [IP, SECOND_IP]},
        OTHER_MAC: {"ipaddrs": [IP]},
        "00:00:00:00:00:01": {"ipaddrs": [IP]},
    }
    for _ in range(2):
        await _advance(hass, freezer, 300)
        assert cache.get_mac(IP) is None
        assert cache.get_mac(SECOND_IP) == MAC
    assert caplog.text.count("Multiple OpenWrt MAC addresses") == 1

    hints.return_value = {OTHER_MAC: {"ipaddrs": [SECOND_IP]}}
    await _advance(hass, freezer, 300)
    assert cache.get_mac(SECOND_IP) == OTHER_MAC
    hints.return_value = {}
    await _advance(hass, freezer, 300)
    assert cache.get_mac(SECOND_IP) is None
    assert hass_storage[_key(entry)]["data"]["hosts"] == {}


async def test_schedule_and_checkpoint(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    hints: AsyncMock,
    freezer: FrozenDateTimeFactory,
    hass_storage: dict[str, Any],
) -> None:
    """The default poll is every five minutes. Unchanged data skips one write."""
    cache = await _start(hass, entry)
    saved = hass_storage[_key(entry)]
    assert hints.await_count == 1
    await _advance(hass, freezer, 299)
    assert hints.await_count == 1
    assert cache.get_mac(IP) == MAC
    await _advance(hass, freezer, 1)
    assert hints.await_count == 2
    assert hass_storage[_key(entry)] is saved
    await _advance(hass, freezer, 300)
    assert hints.await_count == 3
    assert hass_storage[_key(entry)]["data"]["last_seen"] == time()


async def test_outage_and_recovery(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    hints: AsyncMock,
    freezer: FrozenDateTimeFactory,
    hass_storage: dict[str, Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Neither failures nor lookups extend expiration, including across restart."""
    caplog.set_level(logging.INFO)
    cache = await _start(hass, entry)
    saved = hass_storage[_key(entry)]
    hints.side_effect = OpenWrtError(PASSWORD)
    for _ in range(2):
        await _advance(hass, freezer, 300)
        assert cache.get_mac(IP) == MAC
    assert caplog.text.count("OpenWrt host hint refresh failed") == 1
    assert PASSWORD not in caplog.text
    assert hass_storage[_key(entry)] is saved
    assert await hass.config_entries.async_unload(entry.entry_id)
    restored = await _start(hass, entry)
    assert restored.get_mac(IP) == MAC
    await _advance(hass, freezer, 300)
    assert restored.get_mac(IP) is None
    assert await hass.config_entries.async_unload(entry.entry_id)
    expired = await _start(hass, entry)
    assert expired.get_mac(IP) is None
    hints.side_effect = None
    await _advance(hass, freezer, 300)
    assert expired.get_mac(IP) == MAC
    assert "OpenWrt host hint refresh recovered" in caplog.text


@pytest.mark.parametrize(
    "invalid",
    [
        {"hosts": [], "url": URL},
        {"hosts": {IP: None}, "url": URL},
        {"hosts": {IP: {"mac": MAC}}, "url": "https://other.example"},
        {"hosts": {IP: {"mac": MAC}}, "url": URL, "last_seen": "wrong"},
        {"hosts": {IP: {"mac": "invalid"}}, "url": URL},
    ],
)
async def test_invalid_store(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    hints: AsyncMock,
    hass_storage: dict[str, Any],
    invalid: dict[str, Any],
) -> None:
    """Discard bad records and snapshots belonging to a different router."""
    hass_storage[_key(entry)] = {
        "version": 1,
        "data": {"last_seen": time(), **invalid},
    }
    hints.side_effect = OpenWrtError
    cache = await _start(hass, entry)
    assert cache.get_mac(IP) is None


async def test_shared_polling_and_removal(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    hints: AsyncMock,
    freezer: FrozenDateTimeFactory,
    hass_storage: dict[str, Any],
) -> None:
    """Share one connection but respect each entry's TTL, store and lifetime."""
    first = await _start(hass, entry)
    second_entry = MockConfigEntry(
        domain=DOMAIN,
        data=ROUTER_OPTIONS,
        options={
            **OPTIONS,
            CONF_HOSTS_LIST: [SECOND_IP],
            CONF_OPENWRT_EXPIRATION: 60,
            CONF_OPENWRT_REFRESH_INTERVAL: 30,
        },
        minor_version=2,
    )
    second_entry.add_to_hass(hass)
    second = await _start(hass, second_entry)
    assert hints.await_count == 1
    assert first.get_mac(IP) == second.get_mac(IP) == MAC
    assert _key(entry) in hass_storage
    assert _key(second_entry) in hass_storage
    hints.side_effect = OpenWrtError
    await _advance(hass, freezer, 30)
    assert hints.await_count == 2
    await _advance(hass, freezer, 30)
    assert hints.await_count == 3
    assert first.get_mac(IP) == MAC
    assert second.get_mac(IP) is None
    await hass.config_entries.async_remove(second_entry.entry_id)
    assert _key(second_entry) not in hass_storage
    assert _key(entry) in hass_storage
    await _advance(hass, freezer, 30)
    assert hints.await_count == 3
    await _advance(hass, freezer, 270)
    assert hints.await_count == 4
    assert await hass.config_entries.async_unload(entry.entry_id)
    await _advance(hass, freezer, 300)
    assert hints.await_count == 4
    assert _key(entry) in hass_storage
    await hass.config_entries.async_remove(entry.entry_id)
    assert _key(entry) not in hass_storage


async def test_join_during_outage(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    hints: AsyncMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Share a failed attempt and preserve the original snapshot's age."""
    await _start(hass, entry)
    hints.side_effect = OpenWrtError
    await _advance(hass, freezer, 300)
    second_entry = MockConfigEntry(
        domain=DOMAIN,
        data=ROUTER_OPTIONS,
        options={
            **OPTIONS,
            CONF_HOSTS_LIST: [SECOND_IP],
            CONF_OPENWRT_EXPIRATION: 350,
        },
        minor_version=2,
    )
    second_entry.add_to_hass(hass)
    second = await _start(hass, second_entry)
    assert hints.await_count == 2
    assert second.get_mac(IP) == MAC
    await _advance(hass, freezer, 50)
    assert second.get_mac(IP) is None


async def test_no_overlap_and_cancel(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    hints: AsyncMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """A slow router cannot start a second request or survive the last unload."""
    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def blocked_request() -> dict[str, Any]:
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()
        return HINTS

    await _start(hass, entry)
    hints.side_effect = blocked_request
    freezer.tick(timedelta(seconds=300))
    async_fire_time_changed(hass)
    await asyncio.wait_for(started.wait(), 1)
    freezer.tick(timedelta(seconds=300))
    async_fire_time_changed(hass)
    await asyncio.sleep(0)
    assert hints.await_count == 2
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert cancelled.is_set()
