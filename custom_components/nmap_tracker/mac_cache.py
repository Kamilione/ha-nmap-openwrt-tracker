"""Refresh and persist OpenWrt host hints independently of Nmap scans."""

import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import AddressValueError, IPv4Address
import logging
import re
from time import time
from typing import Any, TypedDict

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import CALLBACK_TYPE, HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.device_registry import format_mac
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.storage import Store
from homeassistant.util.hass_dict import HassKey

from .const import (
    CONF_OPENWRT_EXPIRATION,
    CONF_OPENWRT_REFRESH_INTERVAL,
    DEFAULT_OPENWRT_EXPIRATION,
    DEFAULT_OPENWRT_REFRESH_INTERVAL,
    DOMAIN,
)
from .openwrt import OpenWrtClient, OpenWrtConfig, OpenWrtError

_LOGGER = logging.getLogger(__name__)
_STORAGE_VERSION = 1
_MAC = re.compile(
    r"[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}"
    r"|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|[0-9a-f]{12}",
    re.IGNORECASE,
)


class _Host(TypedDict):
    """Identification only. A hint says nothing about reachability."""

    mac: str
    hostname: str | None


@dataclass(frozen=True, slots=True)
class _Snapshot:
    """All hosts in one complete response have the same timestamp."""

    hosts: dict[str, _Host]
    last_seen: float


def _normalize_mac(value: object) -> str | None:
    """Accept unicast MACs, including locally administered addresses."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not _MAC.fullmatch(value):
        return None
    mac = format_mac(value)
    if int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
        return None
    return mac


def _normalize_ipv4(value: object) -> str | None:
    """Ignore IPv6 and invalid address types, including integers."""
    if not isinstance(value, str):
        return None
    try:
        return str(IPv4Address(value.strip()))
    except AddressValueError:
        return None


def _parse_hints(hints: dict[str, Any]) -> tuple[dict[str, _Host], set[str]]:
    """Build a replacement map, excluding all claimants of ambiguous IPs."""
    hosts: dict[str, _Host] = {}
    ambiguous: set[str] = set()
    for raw_mac, hint in hints.items():
        if not (mac := _normalize_mac(raw_mac)) or not isinstance(hint, dict):
            continue
        addresses = hint.get("ipaddrs")
        if not isinstance(addresses, list):
            continue
        name = hint.get("name")
        host = _Host(mac=mac, hostname=name if isinstance(name, str) else None)
        for address in addresses:
            if not (ip := _normalize_ipv4(address)) or ip in ambiguous:
                continue
            if ip in hosts and hosts[ip]["mac"] != mac:
                ambiguous.add(ip)
                del hosts[ip]
                continue
            hosts[ip] = host
    return hosts, ambiguous


def _store(hass: HomeAssistant, entry_id: str) -> Store[dict[str, Any]]:
    """Keep each entry's snapshot separate, even when polling is shared."""
    return Store(
        hass,
        _STORAGE_VERSION,
        f"{DOMAIN}.{entry_id}.openwrt",
        private=True,
        atomic_writes=True,
        serialize_in_event_loop=False,
    )


async def async_remove_cache(hass: HomeAssistant, entry_id: str) -> None:
    """Delete the snapshot, including for a previously disabled cache."""
    await _store(hass, entry_id).async_remove()


class MacCache:
    """An entry's snapshot, expiration policy and storage."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, url: str) -> None:
        """Initialize an empty cache."""
        self._hass = hass
        self._entry = entry
        self._url = url
        self._store = _store(hass, entry.entry_id)
        self.interval: int = entry.options.get(
            CONF_OPENWRT_REFRESH_INTERVAL, DEFAULT_OPENWRT_REFRESH_INTERVAL
        )
        self.expiration: int = entry.options.get(
            CONF_OPENWRT_EXPIRATION, DEFAULT_OPENWRT_EXPIRATION
        )
        self._snapshot = _Snapshot({}, 0)
        self._last_saved = 0.0

    def get_mac(self, ipv4: str) -> str | None:
        """Look up one address without I/O or extending its lifetime."""
        snapshot = self._snapshot
        if (host := snapshot.hosts.get(ipv4)) is None:
            _LOGGER.debug("OpenWrt cache miss for %s", ipv4)
            return None
        if not 0 <= time() - snapshot.last_seen < self.expiration:
            _LOGGER.debug("OpenWrt cache entry expired for %s", ipv4)
            return None
        return host["mac"]

    async def async_restore(self) -> None:
        """Restore only fresh, valid data for the configured router."""
        try:
            data = await self._store.async_load()
        except (
            HomeAssistantError,
            OSError,
            ValueError,
            TypeError,
            KeyError,
            NotImplementedError,
        ):
            _LOGGER.warning("Unable to load OpenWrt cache, starting empty")
            return

        if not isinstance(data, dict) or data.get("url") != self._url:
            return
        seen = data.get("last_seen")
        records = data.get("hosts")
        now = time()
        if (
            not isinstance(seen, (int, float))
            or not now - self.expiration < seen <= now
            or not isinstance(records, dict)
        ):
            return

        hosts: dict[str, _Host] = {}
        for ip, record in records.items():
            if (
                not isinstance(ip, str)
                or _normalize_ipv4(ip) != ip
                or not isinstance(record, dict)
                or not (mac := _normalize_mac(record.get("mac")))
            ):
                continue
            name = record.get("hostname")
            hosts[ip] = _Host(mac=mac, hostname=name if isinstance(name, str) else None)
        self._snapshot = _Snapshot(hosts, seen)
        self._last_saved = seen
        _LOGGER.debug("Restored %d OpenWrt cache mappings", len(hosts))

    @callback
    def async_accept(self, snapshot: _Snapshot) -> None:
        """Swap snapshots atomically and checkpoint unchanged data at half its TTL."""
        changed = snapshot.hosts != self._snapshot.hosts
        self._snapshot = snapshot
        if not changed and (
            not snapshot.hosts
            or snapshot.last_seen - self._last_saved < self.expiration / 2
        ):
            return

        self._last_saved = snapshot.last_seen
        # The entry waits for pending saves on unload, before storage removal.
        self._entry.async_create_task(
            self._hass,
            self._store.async_save(
                {
                    "url": self._url,
                    "last_seen": snapshot.last_seen,
                    "hosts": snapshot.hosts,
                }
            ),
            "Save OpenWrt MAC cache",
        )


class _Poller:
    """Share one session and one timer among entries with the same connection."""

    def __init__(self, hass: HomeAssistant, config: OpenWrtConfig) -> None:
        """Initialize a poller without any subscribers."""
        self._hass = hass
        self._config = config
        self._client = OpenWrtClient(hass, config)
        self._caches: set[MacCache] = set()
        self._interval = 0
        self._cancel: CALLBACK_TYPE | None = None
        self._task: asyncio.Task[None] | None = None
        self._last_attempt: float | None = None
        self._latest: _Snapshot | None = None
        self._ambiguous: set[str] = set()
        self._failed = False

    async def async_subscribe(self, entry: ConfigEntry, cache: MacCache) -> None:
        """Subscribe and wait for initial data before starting the scanner."""
        self._caches.add(cache)
        entry.async_on_unload(lambda: self._unsubscribe(cache))
        self._reschedule()

        # A second entry can join during an outage or an in-flight poll. Use
        # the latest available snapshot, but never refresh its timestamp here.
        now = time()
        if self._latest and 0 <= now - self._latest.last_seen < cache.expiration:
            cache.async_accept(self._latest)
        if self._task is not None and not self._task.done():
            await asyncio.shield(self._task)
        elif self._last_attempt is None or not 0 <= now - self._last_attempt < min(
            self._interval, cache.expiration
        ):
            await asyncio.shield(self._start_refresh())

    @callback
    def _unsubscribe(self, cache: MacCache) -> None:
        """Stop the timer and any outstanding request after the last unload."""
        self._caches.remove(cache)
        self._reschedule()
        if not self._caches:
            if self._task is not None:
                self._task.cancel()
            del self._hass.data[_POLLERS][self._config]

    @callback
    def _reschedule(self) -> None:
        """Use the shortest requested refresh period on a shared connection."""
        interval = min((cache.interval for cache in self._caches), default=0)
        if interval == self._interval:
            return
        if self._cancel is not None:
            self._cancel()
            self._cancel = None
        self._interval = interval
        if interval:
            self._cancel = async_track_time_interval(
                self._hass, self._tick, timedelta(seconds=interval)
            )

    @callback
    def _tick(self, now: datetime) -> None:
        """Skip ticks while a request is still in flight."""
        if self._caches and (self._task is None or self._task.done()):
            self._start_refresh()

    @callback
    def _start_refresh(self) -> asyncio.Task[None]:
        """Run independently of any one subscriber's lifecycle."""
        self._last_attempt = time()
        self._task = self._hass.async_create_background_task(
            self._async_refresh(), "Refresh Nmap Tracker OpenWrt cache"
        )
        return self._task

    async def _async_refresh(self) -> None:
        """Publish only complete, successful responses to all subscribers."""
        try:
            hints = await self._client.async_get_host_hints()
        except OpenWrtError:
            if not self._failed:
                _LOGGER.warning(
                    "OpenWrt host hint refresh failed. Check connectivity, credentials "
                    "and getHostHints permissions. Keeping unexpired mappings"
                )
            self._failed = True
            return

        if self._failed:
            _LOGGER.info("OpenWrt host hint refresh recovered")
            self._failed = False

        hosts, ambiguous = _parse_hints(hints)
        for ip in ambiguous - self._ambiguous:
            _LOGGER.warning("Multiple OpenWrt MAC addresses claim %s, ignoring it", ip)
        self._ambiguous = ambiguous
        self._latest = _Snapshot(hosts, time())
        for cache in self._caches:
            cache.async_accept(self._latest)
        _LOGGER.debug("Refreshed OpenWrt cache with %d mappings", len(hosts))


_POLLERS: HassKey[dict[OpenWrtConfig, _Poller]] = HassKey(f"{DOMAIN}_openwrt")


async def async_setup_cache(hass: HomeAssistant, entry: ConfigEntry) -> MacCache:
    """Restore a private cache and join or start the router's poller."""
    config = OpenWrtConfig.from_settings(entry.data)
    cache = MacCache(hass, entry, config.url)
    await cache.async_restore()
    pollers = hass.data.setdefault(_POLLERS, {})
    if (poller := pollers.get(config)) is None:
        poller = pollers[config] = _Poller(hass, config)
    await poller.async_subscribe(entry, cache)
    return cache
