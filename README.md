# net-analyzer

An adaptive network diagnostics tool for GNOME and Phosh (FuriOS/FLX1s), in
the vein of Android's Net Analyzer. Built with Rust, [zbus](https://crates.io/crates/zbus),
and [Relm4](https://relm4.org/)/libadwaita.

## Layout

- **`net-core`** — headless backend: NetworkManager D-Bus (WiFi), oFono
  D-Bus (cellular), sysfs/`/proc` (interfaces), and DNS lookups. No UI deps,
  usable from a CLI or tests on its own.
- **`net-ui`** — adaptive Relm4/libadwaita front end (binary: `net-analyzer`)
  with an `AdwViewStack` of Overview / WiFi / Cellular / Diagnostics pages.

## Status

**Phase 1 (this scaffold):** connection/interface overview, WiFi scan,
cellular registration info, DNS lookup — all D-Bus/sysfs/userspace, no
elevated privileges required.

**Phase 2 (not yet implemented):** ping, traceroute, TCP port scan.

**Phase 3 (not yet implemented):** LAN host discovery (ARP scan).

## Privileges

Ping, traceroute, and ARP scan need `CAP_NET_RAW`. This project targets a
native `.deb` (not Flatpak, whose sandbox blocks raw sockets by default) and
will grant the capability via `setcap cap_net_raw+ep` on the installed
binary, the same way system `ping` is set up.

## Building

This is a standard Cargo workspace:

```
cargo build --workspace
```

No local `cargo`/`rustc` was available in the environment this scaffold was
written in, so none of this has been compiled yet — expect some friction
against the exact `zbus` 5 proxy-macro API and `adw`/`gtk4` binding surface
on first build.
