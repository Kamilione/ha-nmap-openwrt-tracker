"""Configuration and options tests for the optional OpenWrt step."""

from collections.abc import Generator
from unittest.mock import AsyncMock, patch

import pytest
from pytest_homeassistant.common import MockConfigEntry

from homeassistant import config_entries
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType

from custom_components.nmap_tracker.const import (
    CONF_OPENWRT_ENABLED,
    CONF_OPENWRT_EXPIRATION,
    CONF_OPENWRT_PASSWORD,
    CONF_OPENWRT_REFRESH_INTERVAL,
    CONF_OPENWRT_URL,
    CONF_OPENWRT_VERIFY_SSL,
    DOMAIN,
)
from custom_components.nmap_tracker.openwrt import (
    OpenWrtAuthError,
    OpenWrtError,
    OpenWrtPermissionError,
)

from . import IP, NMAP_OPTIONS, PASSWORD, ROUTER_OPTIONS, URL

_ENABLED = {**NMAP_OPTIONS, CONF_OPENWRT_ENABLED: True}


@pytest.fixture(autouse=True)
def mock_network() -> Generator[None]:
    """Mock adapter detection and prevent setup from touching the network."""
    with (
        patch(
            "custom_components.nmap_tracker.config_flow.network.async_get_source_ip",
            return_value=IP,
        ),
        patch(
            "custom_components.nmap_tracker.config_flow.network.async_get_adapters",
            return_value=[],
        ),
        patch("custom_components.nmap_tracker.async_setup_entry", return_value=None),
    ):
        yield


async def test_default_flow(hass: HomeAssistant, hints: AsyncMock) -> None:
    """Submitting the original schema still creates an unchanged config entry."""
    flow = hass.config_entries.flow
    result = await flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    assert result["step_id"] == "user"
    result = await flow.async_configure(result["flow_id"], NMAP_OPTIONS)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"] == {}
    assert result["options"] == NMAP_OPTIONS
    hints.assert_not_awaited()


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (OpenWrtAuthError, "invalid_auth"),
        (OpenWrtPermissionError, "permission_denied"),
        (OpenWrtError, "cannot_connect"),
    ],
)
async def test_enable_and_validate(
    hass: HomeAssistant, hints: AsyncMock, error: type[OpenWrtError], reason: str
) -> None:
    """Check permissions before creating an entry and supply secure defaults."""
    flow = hass.config_entries.flow
    result = await flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    result = await flow.async_configure(result["flow_id"], _ENABLED)
    assert result["step_id"] == "openwrt"
    inputs = {**ROUTER_OPTIONS, CONF_OPENWRT_URL: f"{URL}/ubus/"}
    del inputs[CONF_OPENWRT_VERIFY_SSL]
    hints.side_effect = error
    result = await flow.async_configure(result["flow_id"], inputs)
    assert result["errors"] == {"base": reason}
    hints.side_effect = None
    result = await flow.async_configure(result["flow_id"], inputs)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"] == ROUTER_OPTIONS
    assert result["options"] == {
        **_ENABLED,
        CONF_OPENWRT_EXPIRATION: 900,
        CONF_OPENWRT_REFRESH_INTERVAL: 300,
    }
    assert hints.await_count == 2


@pytest.mark.parametrize("url", ["ftp://host.example", "https://user@host.example"])
async def test_invalid_url(
    hass: HomeAssistant, entry: MockConfigEntry, hints: AsyncMock, url: str
) -> None:
    """The router URL cannot embed credentials or use another scheme."""
    flow = hass.config_entries.options
    result = await flow.async_init(entry.entry_id)
    result = await flow.async_configure(result["flow_id"], _ENABLED)
    result = await flow.async_configure(
        result["flow_id"], {**ROUTER_OPTIONS, CONF_OPENWRT_URL: url}
    )
    assert result["errors"] == {CONF_OPENWRT_URL: "invalid_url"}
    hints.assert_not_awaited()


async def test_options(
    hass: HomeAssistant, entry: MockConfigEntry, hints: AsyncMock
) -> None:
    """Only reuse the saved password for the same router and TLS settings."""
    flow = hass.config_entries.options
    result = await flow.async_init(entry.entry_id)
    result = await flow.async_configure(result["flow_id"], _ENABLED)
    assert result["step_id"] == "openwrt"
    assert CONF_OPENWRT_PASSWORD not in result["data_schema"]({})
    for change in (
        {CONF_OPENWRT_URL: "https://other.example"},
        {CONF_OPENWRT_URL: URL, CONF_OPENWRT_VERIFY_SSL: False},
    ):
        result = await flow.async_configure(result["flow_id"], change)
        assert result["errors"] == {CONF_OPENWRT_PASSWORD: "password_required"}
    hints.assert_not_awaited()
    result = await flow.async_configure(
        result["flow_id"],
        {CONF_OPENWRT_VERIFY_SSL: True, CONF_OPENWRT_REFRESH_INTERVAL: 120},
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.data[CONF_OPENWRT_PASSWORD] == PASSWORD
    assert CONF_OPENWRT_PASSWORD not in entry.options
    assert entry.options[CONF_OPENWRT_REFRESH_INTERVAL] == 120
    hints.assert_awaited_once()


async def test_disable(
    hass: HomeAssistant, entry: MockConfigEntry, hints: AsyncMock
) -> None:
    """Disabling a broken connection needs no router and removes the credentials."""
    flow = hass.config_entries.options
    result = await flow.async_init(entry.entry_id)
    result = await flow.async_configure(
        result["flow_id"], {**NMAP_OPTIONS, CONF_OPENWRT_ENABLED: False}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert not any(key.startswith("openwrt_") for key in entry.options)
    assert entry.data == {}
    hints.assert_not_awaited()
