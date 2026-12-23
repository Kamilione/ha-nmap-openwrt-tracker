"""Fixtures for the local custom integration."""

from collections.abc import Generator
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pytest_homeassistant.common import MockConfigEntry

from homeassistant.core import HomeAssistant

from custom_components.nmap_tracker.const import DOMAIN

from . import HINTS, OPTIONS, ROUTER_OPTIONS


@pytest.fixture
def entry(hass: HomeAssistant) -> MockConfigEntry:
    """An enabled entry with default cache timings."""
    config = MockConfigEntry(
        domain=DOMAIN, data=ROUTER_OPTIONS, options=OPTIONS, minor_version=2
    )
    config.add_to_hass(hass)
    return config


@pytest.fixture
def hints() -> Generator[AsyncMock]:
    """Mock the router at the boundary with the cache."""
    with patch(
        "custom_components.nmap_tracker.openwrt.OpenWrtClient.async_get_host_hints",
        return_value=HINTS,
    ) as mock:
        yield mock


@pytest.fixture
def scanner() -> Generator[MagicMock]:
    """Never start Nmap or look up a vendor on the network."""
    with (
        patch("custom_components.nmap_tracker.PortScanner") as port_scanner,
        patch("custom_components.nmap_tracker.aiooui.is_loaded", return_value=True),
        patch(
            "custom_components.nmap_tracker.aiooui.get_vendor", return_value="Vendor"
        ),
    ):
        scanner = port_scanner.return_value
        scanner.scan.return_value = {"scan": {}}
        yield scanner


@pytest.fixture
def getmac() -> Generator[MagicMock]:
    """Avoid all real getmac lookups."""
    with patch(
        "custom_components.nmap_tracker.get_mac_address", return_value=None
    ) as mock:
        yield mock
