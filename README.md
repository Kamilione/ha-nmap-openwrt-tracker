# Nmap Tracker with optional OpenWrt MAC lookup

## ABOUT

**The problem**

When your local network has a separate subnet (for e.g. IoT devices, 
with access from the main subnet), then the Home Assistant’s built-in 
Nmap Tracker will be able to detect the other subnet devices by ping, 
but will fail to resolve their MAC addresses. The logs then show
`No MAC address found for x.x.x.x` for each affected IP address.

Reason: [ARP](https://www.rfc-editor.org/rfc/rfc826.html) requests stay on the local
network segment. Your router connects to both subnets, so it can
resolve MAC addresses of the other subnet.

**The solution**

This version adds **MAC address lookup via OpenWrt** to Home Assistant Core’s
[Nmap Tracker](https://www.home-assistant.io/integrations/nmap_tracker/).

The lookup is off by default. When enabled, the tracker calls
`luci-rpc.getHostHints` via `/ubus` and caches IP-to-MAC mappings locally.
The default polling interval is five minutes and can be changed in the UI.
If Nmap detects an online device but can’t resolve its MAC address, the
tracker looks up its IP address in the cache.

The integration keeps the `nmap_tracker` domain to reuse your existing
settings, device registry connections and entity unique IDs.

**This component [replaces the built-in tracker](https://www.home-assistant.io/integrations/marketplace/#when-an-installation-replaces-a-built-in-integration)
for all entries.** Home Assistant Core updates no longer apply to this tracker.
Update it through the Marketplace or manually copy the matching [release](https://github.com/Kamilione/ha-nmap-openwrt-tracker/releases) (`nmap_tracker`
folder) to your `custom_components/`.

See the [version history](CHANGELOG.md) for changes in each release.

<!-- ha-marketplace:exclude-start -->

## Install the integration

[![Open Nmap Tracker with OpenWrt MAC Lookup in the Home Assistant Marketplace](https://my.home-assistant.io/badges/marketplace_repository.svg)](https://my.home-assistant.io/redirect/marketplace_repository/?owner=Kamilione&repository=ha-nmap-openwrt-tracker&category=integration)

Sign in to Home Assistant as an administrator and click the badge above.
Connect GitHub if prompted, add this repository, then select **Install**.
Confirm the replacement of the built-in Nmap Tracker and restart Home Assistant.

For a manual installation, copy the entire `custom_components/nmap_tracker/`
directory, including `translations/en.json`, to
`<config>/custom_components/nmap_tracker/` and restart Home Assistant.

<!-- ha-marketplace:exclude-end -->

## Set up the OpenWrt account

The router must expose its ubus JSON-RPC endpoint to Home Assistant and provide
`luci-rpc.getHostHints`. The usual endpoint is `/ubus`. Keep authentication
enabled and restrict router access to trusted management clients. Prefer HTTPS
with a certificate Home Assistant trusts. HTTP exposes the login and session
to anyone able to observe the connection.

1. On OpenWrt, save this file as
   `/usr/share/rpcd/acl.d/ha-nmap-hints.json`.

   ```json
   {
     "ha-nmap-hints": {
       "description": "Read OpenWrt host hints for Home Assistant",
       "read": {
         "ubus": {
           "luci-rpc": ["getHostHints"]
         }
       }
     }
   }
   ```

   The [standard rpcd unauthenticated ACL](https://github.com/openwrt/rpcd/blob/master/unauthenticated.json)
   already allows login. This group grants only the one read method from
   [LuCI's network status ACL](https://github.com/openwrt/luci/blob/master/modules/luci-base/root/usr/share/rpcd/acl.d/luci-base.json).

2. Choose a unique password for a dedicated rpcd account. On a trusted machine
   with OpenSSL, use [`openssl passwd -6`](https://docs.openssl.org/3.5/man1/openssl-passwd/)
   and type the password at the prompt. Copy the full generated hash including
   its `$6$` prefix. Keep the password out of command history.

3. Append this login section to `/etc/config/rpcd`, replacing the placeholder
   inside the single quotes with the full hash. Preserve the existing sections.

   ```uci
   config login
       option username 'ha-nmap'
       option password 'REPLACE_WITH_FULL_PASSWORD_HASH'
       list read 'ha-nmap-hints'
   ```

   [rpcd checks the hash and grants the listed group](https://github.com/openwrt/rpcd/blob/master/session.c).
   Leave out write groups, wildcards and system account references. This login
   needs no shell account.

4. Restart the **rpcd** service using the router's service controls. Keep the
   ACL file in router backups and check that it survives firmware upgrades.

## Enable the cache in Home Assistant

1. Open **Settings → Devices & services → Nmap Tracker**. Configure an existing
   entry or add one. Keep the desired scan ranges and exclusions in Nmap.
2. Enable **Use the OpenWrt IP-to-MAC cache** and continue. Enter the router's
   base URL (for example `https://router.example`), username `ha-nmap` and the
   original password. The integration appends `/ubus`. Use the final URL
   directly because requests do not follow redirects.
3. Leave certificate verification enabled. The defaults refresh every 300
   seconds and expire mappings after 900 seconds. A longer expiration than
   refresh interval allows the cache to survive missed polls.
4. Submit to check login and permission to read host hints. When changing
   timing alone, leave the password blank to reuse the saved value. Changing
   the URL, username or certificate setting requires entering it again.
   Disabling the feature removes the router settings without contacting it.

Home Assistant stores the connection settings in config entry data. An
earlier custom build stored them in options. This version moves those fields
on first setup so [Core's Nmap Tracker diagnostics](https://github.com/home-assistant/core/blob/2026.12.2/homeassistant/components/nmap_tracker/diagnostics.py)
will omit them after rollback. Protect the configuration directory and
backups. The cache file contains IPs, MACs, hostnames, the router URL and a
timestamp.

## Revert to the built-in integration

The config entry format stays at version 1, minor version 2, including Core's
existing upgrade from 1.1. The custom manifest version is independent of it.

1. To clear the saved router credentials, disable the cache on each enabled
   entry before reverting. This step is optional. Core ignores the extra
   settings if they remain.
2. Keep the Nmap Tracker entries in **Devices & services**. Uninstall the
   component from the Marketplace or, for a manual installation, move the
   `nmap_tracker` folder outside `custom_components`. Restart Home Assistant.
3. Check that the existing trackers still have their original entity IDs.
   Clients whose MACs were available only from OpenWrt may no longer be
   identifiable across routed networks. Core ignores any remaining cache files.

## Behavior

- Startup restores unexpired mappings for the same URL from
  `.storage/nmap_tracker.<entry_id>.openwrt` and attempts a refresh before
  the first scan. Requests have a five-second timeout each. Authentication
  failure during a read triggers one new login and one retry.
- Entries with identical router URLs, accounts, passwords and certificate
  settings use one session and timer at the shortest requested interval.
  Each entry has its own expiration and storage. Unloading the last subscriber
  cancels polling. Deleting an entry removes its file.
- Each successful response replaces the whole snapshot. Its timestamp records
  when OpenWrt returned the hints. OpenWrt can retain hints for offline hosts.
  Invalid or conflicting mappings are omitted. Failures leave the timestamp
  unchanged. Mapping changes are saved immediately. For unchanged data the
  first refresh after half the expiration period checkpoints freshness.
  After a restart during an outage a mapping may expire earlier than it
  would have in memory.
- Only a host Nmap reports as up enters MAC resolution. Nmap wins over a fresh
  OpenWrt mapping, followed by the original getmac fallback. Only Nmap
  determines reachability. Existing exclusions and `consider_home` still apply.
  The cache cannot make a routed device respond to Nmap.
- For troubleshooting, enable debug logging for
  `custom_components.nmap_tracker`. Look for the number of mappings and the MAC
  source. A mismatch warning indicates that the native Nmap MAC was used.

## Recommended Nmap arguments

For this setup, I especially recommend `-sn` and `--discovery-ignore-rst` for
[host discovery](https://nmap.org/book/man-host-discovery.html).

Here’s what I use in Home Assistant’s **Nmap scan options** field.

```text
-n -sn -T4 --min-rate 10 --host-timeout 2s --discovery-ignore-rst
```

| Parameter | Meaning |
|---|---|
| `-n` | Disable reverse DNS resolution |
| `-sn` | Host discovery only, no port scanning |
| `-T4` | Aggressive timing |
| `--min-rate 10` | Send at least 10 packets per second when possible |
| `--host-timeout 2s` | Give up on slow hosts after 2 seconds |
| `--discovery-ignore-rst` | Ignore TCP reset responses as evidence of presence |

Ignoring TCP resets helps avoid false positives when a firewall sends resets
for unused IP addresses. Nmap may miss devices that respond only with resets.

## Tests

The mocked tests under `tests/nmap_tracker` use the matching
[Home Assistant test plugin](https://github.com/home-assistant/core/tree/2026.12.2/packages/pytest-homeassistant)
with its Bluetooth fixture dependencies
(`pytest-homeassistant[bluetooth]==2026.12.2`) and the integration's existing
requirements. They use mocked HTTP, Nmap, getmac and in-memory Home Assistant
storage. The rollback test restores a saved entry in a second Home Assistant
instance that loads only built-in integrations.
