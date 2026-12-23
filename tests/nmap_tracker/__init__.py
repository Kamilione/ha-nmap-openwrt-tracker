"""Shared Nmap Tracker test data."""

from typing import Any

from custom_components.nmap_tracker.const import (
    CONF_HOME_INTERVAL,
    CONF_HOSTS_EXCLUDE,
    CONF_HOSTS_LIST,
    CONF_MAC_EXCLUDE,
    CONF_OPENWRT_ENABLED,
    CONF_OPENWRT_PASSWORD,
    CONF_OPENWRT_URL,
    CONF_OPENWRT_USERNAME,
    CONF_OPENWRT_VERIFY_SSL,
    CONF_OPTIONS,
    DEFAULT_OPTIONS,
)

IP = "192.0.2.7"
SECOND_IP = "198.51.100.8"
MAC = "02:1a:2b:3c:4d:5e"
OTHER_MAC = "00:06:78:ef:84:4c"
URL = "https://router.example"
PASSWORD = "test-only-password"
NMAP_OPTIONS: dict[str, Any] = {
    CONF_HOSTS_LIST: [IP, SECOND_IP],
    CONF_HOME_INTERVAL: 0,
    CONF_HOSTS_EXCLUDE: [],
    CONF_MAC_EXCLUDE: [],
    CONF_OPTIONS: DEFAULT_OPTIONS,
}
ROUTER_OPTIONS: dict[str, Any] = {
    CONF_OPENWRT_URL: URL,
    CONF_OPENWRT_USERNAME: "ha-reader",
    CONF_OPENWRT_PASSWORD: PASSWORD,
    CONF_OPENWRT_VERIFY_SSL: True,
}
OPTIONS = {**NMAP_OPTIONS, CONF_OPENWRT_ENABLED: True}
HINTS = {MAC: {"ipaddrs": [IP], "name": "speaker.example"}}
