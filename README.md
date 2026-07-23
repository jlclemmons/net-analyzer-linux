# net-analyzer

An adaptive network diagnostics tool for GNOME and Phosh (FuriOS/FLX1s), in
the vein of Android's Net Analyzer. Built with Rust, [zbus](https://crates.io/crates/zbus),
and [Relm4](https://relm4.org/)/libadwaita.

## Screenshots

Running on a FuriPhone FLX1s (Phosh, dark theme). Public addresses, BSSIDs and
network names are redacted.

<p align="center">
  <img src="docs/screenshots/overview.png" width="160" alt="Overview — interfaces and the Internet section">
  <img src="docs/screenshots/wifi.png" width="160" alt="WiFi — networks grouped by SSID">
  <img src="docs/screenshots/cellular.png" width="160" alt="Cellular — modem, SIM, IMS and packet data">
  <img src="docs/screenshots/diagnostics.png" width="160" alt="Diagnostics — DNS lookup">
  <img src="docs/screenshots/speed-test.png" width="160" alt="Speed Test">
</p>

<p align="center"><sub>Overview · WiFi · Cellular · Diagnostics · Speed Test</sub></p>

## Layout

- **`net-core`** — headless backend: NetworkManager D-Bus (WiFi, interface
  gateway/DNS), oFono D-Bus (cellular), sysfs/`/proc`/`ip` (interfaces, link
  type), an embedded offline Wireshark `manuf` database (MAC vendor lookup),
  and DNS/ping/traceroute/port-scan/speed-test/LAN-scan tools. No UI deps,
  usable from a CLI or tests on its own.
- **`net-ui`** — adaptive Relm4/libadwaita front end (binary: `net-analyzer`)
  with an `AdwViewStack` of Overview / WiFi / Cellular / Diagnostics / Speed
  Test pages.

## Status

**Phase 1 (done):** connection/interface overview (with IPv4/IPv6 gateway
and DNS, subnet mask, VPN detection), WiFi scan (grouped by SSID, per-band
BSSID/channel/vendor), cellular registration info, DNS lookup.

**Phase 2 (done):** ping (unprivileged ICMP), traceroute (shells out to the
system binary), TCP port scan, and an HTTP speed test against Cloudflare
(multiple parallel streams, IPv4/IPv6 toggle across all Diagnostics tools).

**Phase 3 (done):** LAN host discovery — sweeps the local subnet with
unprivileged ICMP pings (the same mechanism `ping` uses) to prime the
kernel's ARP cache, then reads the results back from `/proc/net/arp`. No
raw sockets, no `arp-scan` dependency.

**Cellular detail (done):** the Cellular page reads every oFono interface the
modem actually advertises, rather than network registration alone — modem
identity and firmware, SIM (ICCID/IMSI/own number, home PLMN, PIN state), IMS
registration with VoLTE/SMS capability, radio access preference, packet-data
attach state, and one block per APN context showing the addressing the network
assigned. Roaming is derived by comparing the serving PLMN against the SIM's
home PLMN, since an MVNO registers on a partner network and still reports
`registered`. Subscriber identifiers are masked by default behind a "Show
identifiers" toggle.

**Internet section (done):** at the top of Overview — the public address the
far end sees for each family, NAT64 prefix discovery (RFC 7050, via a
synthesised `AAAA` for `ipv4only.arpa`) reported alongside whether a local
CLAT translator is up, and a captive-portal check. Together these separate
"IPv4 is gone", "DNS is lying", "a portal is intercepting" and "genuinely
offline", which otherwise all look identical.

**DNS record types (done):** the Diagnostics DNS tool queries A/AAAA, MX,
TXT, NS, CNAME, SOA and PTR rather than addresses alone. A name that exists
but has no records of the requested type reports as an empty result, not an
error — that's the answer to the question, not a failure.

**Auto-refresh (done):** Overview, WiFi and Cellular update on their own, so
there is no refresh button. Only the visible page polls, and each source runs
at its own interval — interfaces every 2s and the modem every 3s (cheap local
reads), WiFi every 20s (it requests an active radio scan), and the internet
probes every 2 minutes (real HTTP requests). A header-bar toggle pauses
everything while diagnosing something, and resuming refreshes immediately.

Packaged as a `.deb` and running on FLX1s hardware, with a `.desktop` entry
and AppStream metainfo in `data/`, which passes `appstreamcli validate`,
plus a scalable application icon under `data/icons/hicolor/`.

Not yet done: radio signal metrics (RSRP/RSRQ/SINR) and serving cell ID/TAC.
oFono's `NetworkMonitor` and `org.nemomobile.ofono.CellInfo` both return
nothing on this modem, and ModemManager's `--signal-get` reports what look
like unconverted raw indices. The data is reachable through FuriLabs'
`org.ofono.FuriLabs.AT` interface (`AT+CESQ`, `AT+CEREG?`) instead — note that
this MediaTek modem returns nine `+CESQ` fields rather than the six in
3GPP TS 27.007, so the NR field order needs pinning down empirically.

## Privileges

None needed. Every tool here (ping, traceroute, LAN scan included) runs
fully unprivileged on a standard Debian/FuriOS setup — `ping`'s unprivileged
ICMP sockets work as long as `net.ipv4.ping_group_range` allows it (the
default), and `traceroute` is already correctly privileged as a system
package. No `setcap`/`CAP_NET_RAW` grant is required.

## Building

This is a standard Cargo workspace:

```
cargo build --workspace
```

Cross-compiling for the FLX1s (aarch64):

```
PKG_CONFIG_ALLOW_CROSS=1 PKG_CONFIG_LIBDIR=/usr/lib/aarch64-linux-gnu/pkgconfig:/usr/share/pkgconfig \
  cargo build --release --target aarch64-unknown-linux-gnu -p net-ui
```
