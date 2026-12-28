# Modified from Home Assistant Core 2026.12.2 to configure the OpenWrt cache.
"""Config flow for Nmap Tracker integration."""

from ipaddress import ip_address, ip_network, summarize_address_range
import re
from typing import Any, override

import probatio
from yarl import URL

from homeassistant.components import network
from homeassistant.components.device_tracker import (
    CONF_CONSIDER_HOME,
    CONF_SCAN_INTERVAL,
    DEFAULT_CONSIDER_HOME,
)
from homeassistant.components.network import MDNS_TARGET_IP
from homeassistant.config_entries import (
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlowWithReload,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.device_registry import format_mac
from homeassistant.helpers.selector import (
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)
from homeassistant.helpers.typing import VolDictType

from . import NmapTrackerConfigEntry
from .const import (
    CONF_HOME_INTERVAL,
    CONF_HOSTS_EXCLUDE,
    CONF_HOSTS_LIST,
    CONF_MAC_EXCLUDE,
    CONF_OPENWRT_ENABLED,
    CONF_OPENWRT_EXPIRATION,
    CONF_OPENWRT_PASSWORD,
    CONF_OPENWRT_REFRESH_INTERVAL,
    CONF_OPENWRT_URL,
    CONF_OPENWRT_USERNAME,
    CONF_OPENWRT_VERIFY_SSL,
    CONF_OPTIONS,
    DEFAULT_OPENWRT_EXPIRATION,
    DEFAULT_OPENWRT_REFRESH_INTERVAL,
    DEFAULT_OPTIONS,
    DOMAIN,
    TRACKER_SCAN_INTERVAL,
)
from .openwrt import (
    OpenWrtAuthError,
    OpenWrtClient,
    OpenWrtConfig,
    OpenWrtError,
    OpenWrtPermissionError,
    pop_openwrt_connection,
)

MAX_SCAN_INTERVAL = 3600
MAX_CONSIDER_HOME = MAX_SCAN_INTERVAL * 6
DEFAULT_NETWORK_PREFIX = 24
_CONNECTION_FIELDS = (CONF_OPENWRT_URL, CONF_OPENWRT_USERNAME, CONF_OPENWRT_VERIFY_SSL)


async def async_get_network(hass: HomeAssistant) -> str:
    """Search adapters for the network."""
    # We want the local ip that is most likely to be
    # on the LAN and not the WAN so we use MDNS_TARGET_IP
    local_ip = await network.async_get_source_ip(hass, MDNS_TARGET_IP)
    network_prefix = DEFAULT_NETWORK_PREFIX
    for adapter in await network.async_get_adapters(hass):
        for ipv4 in adapter["ipv4"]:
            if ipv4["address"] == local_ip:
                network_prefix = ipv4["network_prefix"]
                break
    return str(ip_network(f"{local_ip}/{network_prefix}", False))


def _normalize_ips_and_network(hosts: list[str]) -> list[str] | None:
    """Check if a list of hosts are all ips or ip networks."""
    normalized_hosts = []

    for host in sorted(hosts):
        try:
            start, end = host.split("-", 1)
            if "." not in end:
                ip_1, ip_2, ip_3, _ = start.split(".", 3)
                end = f"{ip_1}.{ip_2}.{ip_3}.{end}"
            summarize_address_range(ip_address(start), ip_address(end))
        except ValueError:
            pass
        else:
            normalized_hosts.append(host)
            continue

        try:
            normalized_hosts.append(str(ip_address(host)))
        except ValueError:
            pass
        else:
            continue

        try:
            normalized_hosts.append(str(ip_network(host)))
        except ValueError:
            return None

    return normalized_hosts


def _is_valid_mac(mac_address: str) -> bool:
    """Check if a mac address is valid."""
    is_valid_mac = re.fullmatch(
        r"[0-9A-F]{12}", string=mac_address, flags=re.IGNORECASE
    )
    if is_valid_mac is not None:
        return True
    return False


def _normalize_mac_addresses(mac_addresses: list[str]) -> list[str] | None:
    """Check if a list of mac addresses are all valid."""
    normalized_mac_addresses = []

    for mac_address in sorted(mac_addresses):
        mac_address = mac_address.replace(":", "").replace("-", "").upper().strip()
        if not _is_valid_mac(mac_address):
            return None

        formatted_mac_address = format_mac(mac_address)
        normalized_mac_addresses.append(formatted_mac_address)

    return normalized_mac_addresses


def normalize_input(user_input: dict[str, Any]) -> dict[str, str]:
    """Validate hosts and exclude are valid."""
    errors = {}
    normalized_hosts = _normalize_ips_and_network(user_input[CONF_HOSTS_LIST])
    if not normalized_hosts:
        errors[CONF_HOSTS_LIST] = "invalid_hosts"
    else:
        user_input[CONF_HOSTS_LIST] = normalized_hosts

    normalized_exclude = _normalize_ips_and_network(user_input[CONF_HOSTS_EXCLUDE])
    if normalized_exclude is None:
        errors[CONF_HOSTS_EXCLUDE] = "invalid_hosts"
    else:
        user_input[CONF_HOSTS_EXCLUDE] = normalized_exclude

    normalized_mac_exclude = _normalize_mac_addresses(user_input[CONF_MAC_EXCLUDE])
    if normalized_mac_exclude is None:
        errors[CONF_MAC_EXCLUDE] = "invalid_hosts"
    else:
        user_input[CONF_MAC_EXCLUDE] = normalized_mac_exclude

    return errors


def _update_options(
    options: dict[str, Any], user_input: dict[str, Any]
) -> dict[str, str]:
    """Keep disabled entries in the original format and discard old credentials."""
    errors = normalize_input(user_input)
    options.update(user_input)
    if not user_input.get(CONF_OPENWRT_ENABLED):
        pop_openwrt_connection(options)
        for key in (
            CONF_OPENWRT_ENABLED,
            CONF_OPENWRT_REFRESH_INTERVAL,
            CONF_OPENWRT_EXPIRATION,
        ):
            options.pop(key, None)
    return errors


def _openwrt_schema(
    options: dict[str, Any], user_input: dict[str, Any] | None
) -> probatio.Schema:
    """Show connection details without sending stored passwords to the frontend."""
    values = user_input or options
    password = (
        probatio.Optional(CONF_OPENWRT_PASSWORD)
        if options.get(CONF_OPENWRT_PASSWORD)
        else probatio.Required(CONF_OPENWRT_PASSWORD)
    )
    return probatio.Schema(
        {
            probatio.Required(
                CONF_OPENWRT_URL, default=values.get(CONF_OPENWRT_URL, "")
            ): TextSelector(TextSelectorConfig(type=TextSelectorType.URL)),
            probatio.Required(
                CONF_OPENWRT_USERNAME, default=values.get(CONF_OPENWRT_USERNAME, "")
            ): TextSelector(),
            password: TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD)),
            probatio.Required(
                CONF_OPENWRT_VERIFY_SSL,
                default=values.get(CONF_OPENWRT_VERIFY_SSL, True),
            ): bool,
            probatio.Required(
                CONF_OPENWRT_REFRESH_INTERVAL,
                default=values.get(
                    CONF_OPENWRT_REFRESH_INTERVAL, DEFAULT_OPENWRT_REFRESH_INTERVAL
                ),
            ): probatio.All(probatio.Coerce(int), probatio.Range(min=1, max=2**31 - 1)),
            probatio.Required(
                CONF_OPENWRT_EXPIRATION,
                default=values.get(CONF_OPENWRT_EXPIRATION, DEFAULT_OPENWRT_EXPIRATION),
            ): probatio.All(probatio.Coerce(int), probatio.Range(min=1, max=2**31 - 1)),
        }
    )


async def _async_validate_openwrt(
    hass: HomeAssistant, options: dict[str, Any], user_input: dict[str, Any]
) -> dict[str, str]:
    """Verify both login and access to getHostHints before saving settings."""
    try:
        url = URL(cv.url(user_input[CONF_OPENWRT_URL]))
    except (ValueError, probatio.Invalid):
        return {CONF_OPENWRT_URL: "invalid_url"}
    if (
        url.scheme not in ("http", "https")
        or not url.host
        or url.user is not None
        or url.password is not None
        or url.query_string
        or url.fragment
    ):
        return {CONF_OPENWRT_URL: "invalid_url"}
    settings = dict(user_input)
    settings[CONF_OPENWRT_URL] = str(url).rstrip("/").removesuffix("/ubus")
    settings[CONF_OPENWRT_USERNAME] = settings[CONF_OPENWRT_USERNAME].strip()
    if not settings[CONF_OPENWRT_USERNAME]:
        return {CONF_OPENWRT_USERNAME: "invalid_auth"}
    if not settings.get(CONF_OPENWRT_PASSWORD):
        # Never forward a saved password to a new endpoint or weaker TLS policy.
        if not options.get(CONF_OPENWRT_PASSWORD) or any(
            settings[key] != options.get(key) for key in _CONNECTION_FIELDS
        ):
            return {CONF_OPENWRT_PASSWORD: "password_required"}
        settings[CONF_OPENWRT_PASSWORD] = options[CONF_OPENWRT_PASSWORD]

    client = OpenWrtClient(hass, OpenWrtConfig.from_settings(settings))
    try:
        await client.async_get_host_hints()
    except OpenWrtAuthError:
        return {"base": "invalid_auth"}
    except OpenWrtPermissionError:
        return {"base": "permission_denied"}
    except OpenWrtError:
        return {"base": "cannot_connect"}
    options.update(settings)
    return {}


async def _async_build_schema_with_user_input(
    hass: HomeAssistant, user_input: dict[str, Any], include_options: bool
) -> probatio.Schema:
    hosts = user_input.get(CONF_HOSTS_LIST, [await async_get_network(hass)])
    ip_exclude = user_input.get(
        CONF_HOSTS_EXCLUDE, [await network.async_get_source_ip(hass, MDNS_TARGET_IP)]
    )

    mac_exclude = user_input.get(CONF_MAC_EXCLUDE, [])

    schema: VolDictType = {
        probatio.Required(CONF_HOSTS_LIST, default=hosts): TextSelector(
            TextSelectorConfig(multiple=True)
        ),
        probatio.Required(
            CONF_HOME_INTERVAL, default=user_input.get(CONF_HOME_INTERVAL, 0)
        ): int,
        probatio.Optional(
            CONF_HOSTS_EXCLUDE,
            default=[],
            description={"suggested_value": ip_exclude},
        ): TextSelector(TextSelectorConfig(multiple=True)),
        probatio.Optional(
            CONF_MAC_EXCLUDE,
            default=[],
            description={"suggested_value": mac_exclude},
        ): TextSelector(TextSelectorConfig(multiple=True)),
        probatio.Optional(
            CONF_OPTIONS, default=user_input.get(CONF_OPTIONS, DEFAULT_OPTIONS)
        ): str,
    }
    if include_options:
        schema.update(
            {
                # Approved exemption: nmap scan interval is user-configurable
                # pylint: disable-next=home-assistant-config-flow-polling-field
                probatio.Optional(
                    CONF_SCAN_INTERVAL,
                    default=user_input.get(CONF_SCAN_INTERVAL, TRACKER_SCAN_INTERVAL),
                ): probatio.All(
                    probatio.Coerce(int), probatio.Range(min=10, max=MAX_SCAN_INTERVAL)
                ),
                probatio.Optional(
                    CONF_CONSIDER_HOME,
                    default=user_input.get(CONF_CONSIDER_HOME)
                    or DEFAULT_CONSIDER_HOME.total_seconds(),
                ): probatio.All(
                    probatio.Coerce(int), probatio.Range(min=1, max=MAX_CONSIDER_HOME)
                ),
            }
        )
    schema[
        probatio.Optional(
            CONF_OPENWRT_ENABLED,
            description={
                "suggested_value": user_input.get(CONF_OPENWRT_ENABLED, False)
            },
        )
    ] = bool
    return probatio.Schema(schema)


class OptionsFlowHandler(OptionsFlowWithReload):
    """Handle an option flow for nmap tracker."""

    def __init__(self, config_entry: NmapTrackerConfigEntry) -> None:
        """Initialize options flow."""
        self.options = dict(config_entry.options)
        self._data = dict(config_entry.data)
        self.options.update(pop_openwrt_connection(self._data))

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle options flow."""
        errors = {}
        if user_input is not None:
            errors = _update_options(self.options, user_input)

            if not errors:
                if self.options.get(CONF_OPENWRT_ENABLED):
                    return await self.async_step_openwrt()
                return self._finish()

        return self.async_show_form(
            step_id="init",
            data_schema=await _async_build_schema_with_user_input(
                self.hass, self.options, True
            ),
            errors=errors,
        )

    async def async_step_openwrt(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Validate changes to the optional router connection."""
        errors = {}
        if user_input is not None:
            errors = await _async_validate_openwrt(self.hass, self.options, user_input)
            if not errors:
                return self._finish()
        return self.async_show_form(
            step_id="openwrt",
            data_schema=_openwrt_schema(self.options, user_input),
            errors=errors,
        )

    @callback
    def _finish(self) -> ConfigFlowResult:
        """Save options and let Home Assistant reload the scanner."""
        entry = self.config_entry
        data = self._data | pop_openwrt_connection(self.options)
        if self.hass.config_entries.async_update_entry(entry, data=data):
            # OptionsFlowWithReload only schedules a reload for changed options.
            if self.options == entry.options:
                self.hass.config_entries.async_schedule_reload(entry.entry_id)
        title_hosts = ", ".join(self.options[CONF_HOSTS_LIST])
        return self.async_create_entry(
            title=f"Nmap Tracker {title_hosts}", data=self.options
        )


class NmapTrackerConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Nmap Tracker."""

    VERSION = 1
    MINOR_VERSION = 2

    def __init__(self) -> None:
        """Initialize config flow."""
        self.options: dict[str, Any] = {}

    @override
    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the initial step."""
        errors = {}
        if user_input is not None:
            if not self._async_is_unique_host_list(user_input):
                return self.async_abort(reason="already_configured")

            errors = _update_options(self.options, user_input)

            if not errors:
                if self.options.get(CONF_OPENWRT_ENABLED):
                    return await self.async_step_openwrt()
                return self._finish()

        return self.async_show_form(
            step_id="user",
            data_schema=await _async_build_schema_with_user_input(
                self.hass, self.options, False
            ),
            errors=errors,
        )

    async def async_step_openwrt(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Validate the optional router connection."""
        errors = {}
        if user_input is not None:
            errors = await _async_validate_openwrt(self.hass, self.options, user_input)
            if not errors:
                return self._finish()
        return self.async_show_form(
            step_id="openwrt",
            data_schema=_openwrt_schema(self.options, user_input),
            errors=errors,
        )

    @callback
    def _finish(self) -> ConfigFlowResult:
        """Create an entry in the existing Nmap Tracker format."""
        title_hosts = ", ".join(self.options[CONF_HOSTS_LIST])
        data = pop_openwrt_connection(self.options)
        return self.async_create_entry(
            title=f"Nmap Tracker {title_hosts}", data=data, options=self.options
        )

    def _async_is_unique_host_list(self, user_input: dict[str, Any]) -> bool:
        hosts = _normalize_ips_and_network(user_input[CONF_HOSTS_LIST])
        for entry in self._async_current_entries():
            if _normalize_ips_and_network(entry.options[CONF_HOSTS_LIST]) == hosts:
                return False
        return True

    @staticmethod
    @callback
    @override
    def async_get_options_flow(
        config_entry: NmapTrackerConfigEntry,
    ) -> OptionsFlowHandler:
        """Get the options flow for this handler."""
        return OptionsFlowHandler(config_entry)
