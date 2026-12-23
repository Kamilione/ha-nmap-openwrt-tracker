"""Test the ubus client using a mocked shared HTTP session."""

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from homeassistant.core import HomeAssistant

from custom_components.nmap_tracker.openwrt import (
    OpenWrtAuthError,
    OpenWrtClient,
    OpenWrtConfig,
    OpenWrtError,
    OpenWrtPermissionError,
)

from . import HINTS, PASSWORD, ROUTER_OPTIONS, URL

_LOGIN = {"result": [0, {"ubus_rpc_session": "first-session"}]}
_LOGIN_AGAIN = {"result": [0, {"ubus_rpc_session": "second-session"}]}
_SUCCESS = {"result": [0, HINTS]}


def _response(payload: Any, status: int = 200) -> MagicMock:
    """Build an aiohttp request context manager."""
    request = MagicMock()
    response = request.__aenter__.return_value
    response.status = status
    response.json = AsyncMock(return_value=payload)
    return request


async def test_login_and_reuse(hass: HomeAssistant) -> None:
    """Log in once and reuse the authenticated session for the entire snapshot."""
    with patch("custom_components.nmap_tracker.openwrt.async_get_clientsession") as get:
        post = get.return_value.post
        post.side_effect = [_response(p) for p in (_LOGIN, _SUCCESS, _SUCCESS)]
        client = OpenWrtClient(hass, OpenWrtConfig.from_settings(ROUTER_OPTIONS))
        assert await client.async_get_host_hints() == HINTS
        assert await client.async_get_host_hints() == HINTS

    get.assert_called_once_with(hass, verify_ssl=True)
    assert post.call_count == 3
    for call in post.call_args_list:
        assert call.args == (f"{URL}/ubus",)
        assert call.kwargs["allow_redirects"] is False
        assert call.kwargs["timeout"].total == 5
        assert call.kwargs["json"]["method"] == "call"
        assert call.kwargs["json"]["jsonrpc"] == "2.0"
    assert post.call_args_list[0].kwargs["json"]["params"] == [
        "0" * 32,
        "session",
        "login",
        {"username": "ha-reader", "password": PASSWORD},
    ]
    for call in post.call_args_list[1:]:
        assert call.kwargs["json"]["params"] == [
            "first-session",
            "luci-rpc",
            "getHostHints",
            {},
        ]


@pytest.mark.parametrize(
    ("payload", "status"),
    [
        ({"result": [6]}, 200),
        ({"error": {"code": -32001}}, 200),
        ({"error": {"code": -32002}}, 200),
        (None, 401),
        (None, 403),
    ],
)
async def test_refresh_expired_session(
    hass: HomeAssistant, payload: Any, status: int
) -> None:
    """Retry a rejected session with a new login and keep the new session."""
    with patch("custom_components.nmap_tracker.openwrt.async_get_clientsession") as get:
        post = get.return_value.post
        post.side_effect = [
            _response(_LOGIN),
            _response(_SUCCESS),
            _response(payload, status),
            _response(_LOGIN_AGAIN),
            _response(_SUCCESS),
            _response(_SUCCESS),
        ]
        client = OpenWrtClient(hass, OpenWrtConfig(URL, "user", PASSWORD, False))
        for _ in range(3):
            assert await client.async_get_host_hints() == HINTS
    get.assert_called_once_with(hass, verify_ssl=False)
    assert [call.kwargs["json"]["params"][0] for call in post.call_args_list] == [
        "0" * 32,
        "first-session",
        "first-session",
        "0" * 32,
        "second-session",
        "second-session",
    ]


async def test_retry_limit(
    hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    """Persistently denied access ends after one retry and logs no secrets."""
    denied = {"error": {"code": -32002, "message": PASSWORD}}
    with patch("custom_components.nmap_tracker.openwrt.async_get_clientsession") as get:
        post = get.return_value.post
        post.side_effect = [
            _response(p) for p in (_LOGIN, denied, _LOGIN_AGAIN, denied)
        ]
        client = OpenWrtClient(hass, OpenWrtConfig.from_settings(ROUTER_OPTIONS))
        with pytest.raises(OpenWrtPermissionError):
            await client.async_get_host_hints()
    assert post.call_count == 4
    assert PASSWORD not in caplog.text
    assert "first-session" not in caplog.text
    assert "second-session" not in caplog.text


@pytest.mark.parametrize(
    "payload",
    [None, {}, {"result": [1]}, {"result": [0]}, {"result": [0, []]}],
)
async def test_bad_reply(hass: HomeAssistant, payload: Any) -> None:
    """Malformed or failed RPCs must not be interpreted as empty snapshots."""
    with patch("custom_components.nmap_tracker.openwrt.async_get_clientsession") as get:
        get.return_value.post.side_effect = [_response(_LOGIN), _response(payload)]
        client = OpenWrtClient(hass, OpenWrtConfig.from_settings(ROUTER_OPTIONS))
        with pytest.raises(OpenWrtError):
            await client.async_get_host_hints()


async def test_login_failure_and_timeout(hass: HomeAssistant) -> None:
    """Reject failed logins and wrap network timeouts."""
    with patch("custom_components.nmap_tracker.openwrt.async_get_clientsession") as get:
        get.return_value.post.side_effect = [_response({"result": [6]}), TimeoutError]
        client = OpenWrtClient(hass, OpenWrtConfig.from_settings(ROUTER_OPTIONS))
        with pytest.raises(OpenWrtAuthError):
            await client.async_get_host_hints()
        with pytest.raises(OpenWrtError):
            await client.async_get_host_hints()
