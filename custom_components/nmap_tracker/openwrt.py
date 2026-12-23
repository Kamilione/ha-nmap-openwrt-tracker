"""Read host hints from OpenWrt's HTTP ubus endpoint."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from http import HTTPStatus
from typing import Any, Self

from aiohttp import ClientError, ClientTimeout

from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .const import (
    CONF_OPENWRT_PASSWORD,
    CONF_OPENWRT_URL,
    CONF_OPENWRT_USERNAME,
    CONF_OPENWRT_VERIFY_SSL,
)

_ANONYMOUS_SESSION = "0" * 32
_TIMEOUT = ClientTimeout(total=5)
_UBUS_PERMISSION_DENIED = 6
# uhttpd can report expiration as either a missing session or denied access.
_RPC_AUTH_ERRORS = (-32001, -32002)


def pop_openwrt_connection(settings: dict[str, Any]) -> dict[str, Any]:
    """Keep router credentials out of options exported by built-in diagnostics."""
    return {
        key: settings.pop(key)
        for key in (
            CONF_OPENWRT_URL,
            CONF_OPENWRT_USERNAME,
            CONF_OPENWRT_PASSWORD,
            CONF_OPENWRT_VERIFY_SSL,
        )
        if key in settings
    }


class OpenWrtError(Exception):
    """The router did not return a usable ubus response."""


class OpenWrtAuthError(OpenWrtError):
    """The login or session was rejected."""


class OpenWrtPermissionError(OpenWrtError):
    """A fresh session could not read host hints."""


@dataclass(frozen=True, slots=True)
class OpenWrtConfig:
    """Identify connections that can safely share a session."""

    url: str
    username: str
    password: str = field(repr=False)
    verify_ssl: bool = True

    @classmethod
    def from_settings(cls, settings: Mapping[str, Any]) -> Self:
        """Read the connection settings of an enabled entry."""
        return cls(
            settings[CONF_OPENWRT_URL],
            settings[CONF_OPENWRT_USERNAME],
            settings[CONF_OPENWRT_PASSWORD],
            settings.get(CONF_OPENWRT_VERIFY_SSL, True),
        )


class OpenWrtClient:
    """A ubus session used by one router poller or configuration flow."""

    def __init__(self, hass: HomeAssistant, config: OpenWrtConfig) -> None:
        """Use Home Assistant's shared HTTP session."""
        self._config = config
        self._http = async_get_clientsession(hass, verify_ssl=config.verify_ssl)
        self._session_id: str | None = None

    async def _async_call(
        self, session_id: str, obj: str, method: str, arguments: dict[str, str]
    ) -> dict[str, Any]:
        """Call ubus without exposing request data or router errors in logs."""
        request = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "call",
            "params": [session_id, obj, method, arguments],
        }
        try:
            async with self._http.post(
                f"{self._config.url}/ubus",
                json=request,
                timeout=_TIMEOUT,
                allow_redirects=False,
            ) as response:
                if response.status in (HTTPStatus.UNAUTHORIZED, HTTPStatus.FORBIDDEN):
                    raise OpenWrtAuthError
                if response.status != HTTPStatus.OK:
                    raise OpenWrtError
                payload = await response.json(content_type=None)
        except (ClientError, OSError, ValueError) as err:
            raise OpenWrtError from err

        if not isinstance(payload, dict):
            raise OpenWrtError
        if "error" in payload:
            error = payload["error"]
            if isinstance(error, dict) and error.get("code") in _RPC_AUTH_ERRORS:
                raise OpenWrtAuthError
            raise OpenWrtError

        result = payload.get("result")
        if not isinstance(result, list) or not result or type(result[0]) is not int:
            raise OpenWrtError
        if result[0] == _UBUS_PERMISSION_DENIED:
            raise OpenWrtAuthError
        if result[0] != 0 or len(result) != 2 or not isinstance(result[1], dict):
            raise OpenWrtError
        return result[1]

    async def _async_login(self) -> str:
        """Start a new authenticated session."""
        data = await self._async_call(
            _ANONYMOUS_SESSION,
            "session",
            "login",
            {"username": self._config.username, "password": self._config.password},
        )
        token = data.get("ubus_rpc_session")
        if not isinstance(token, str) or not token or token == _ANONYMOUS_SESSION:
            raise OpenWrtAuthError
        return token

    async def async_get_host_hints(self) -> dict[str, Any]:
        """Read the complete host list, retrying an expired session once."""
        if self._session_id is None:
            self._session_id = await self._async_login()
        try:
            return await self._async_call(
                self._session_id, "luci-rpc", "getHostHints", {}
            )
        except OpenWrtAuthError:
            self._session_id = None

        self._session_id = await self._async_login()
        try:
            return await self._async_call(
                self._session_id, "luci-rpc", "getHostHints", {}
            )
        except OpenWrtAuthError as err:
            self._session_id = None
            raise OpenWrtPermissionError from err
