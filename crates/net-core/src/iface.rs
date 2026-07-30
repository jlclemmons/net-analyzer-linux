//! Interface listing via sysfs + `/proc` for the basics, plus
//! NetworkManager D-Bus for gateway/DNS — there's no `ip route`-equivalent
//! for DNS, and this system has no `resolvectl`/systemd-resolved to query,
//! so NM (which already knows this authoritatively either way) is the only
//! real source for it.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use zbus::proxy;
use zbus::zvariant::{OwnedObjectPath, OwnedValue};
use zbus::Connection;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceKind {
    Wifi,
    Cellular,
    /// 464XLAT client-side translator (NAT64) — technically a kernel `tun`
    /// device like a VPN client, but it isn't one; worth calling out
    /// separately rather than mislabeling it.
    Clat,
    Vpn,
    Wired,
}

#[derive(Debug, Clone)]
pub struct Interface {
    pub name: String,
    pub kind: InterfaceKind,
    pub operstate: String,
    pub mac: Option<String>,
    pub mtu: Option<u32>,
    /// Link speed in Mbps, where the kernel exposes one — generally only
    /// wired Ethernet; sysfs reports -1 (filtered out here) for WiFi and
    /// most virtual interfaces.
    pub speed_mbps: Option<u32>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub ipv4: IpFamilyInfo,
    pub ipv6: IpFamilyInfo,
    /// True for the interface carrying IPv4 off this link. Which interface
    /// that is — rather than whether an IPv4 probe succeeds — is the only way
    /// to tell a native IPv4 path from a translated one: a working CLAT makes
    /// IPv4 reach the internet perfectly well. A VPN is resolved through to
    /// the bearer underneath it, so this stays an answer about the network.
    pub ipv4_default_exit: bool,
    /// True for a VPN tunnel that IPv4 traffic is currently routed into,
    /// which is what makes the public IPv4 address the tunnel's rather than
    /// this network's.
    pub ipv4_vpn_exit: bool,
}

#[derive(Debug, Clone, Default)]
pub struct IpFamilyInfo {
    pub addresses: Vec<AddressInfo>,
    pub gateway: Option<String>,
    pub dns: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AddressInfo {
    pub address: String,
    pub prefix: u8,
    /// Dotted-decimal form — IPv4 only. IPv6 has no equivalent notion; the
    /// prefix length is the whole story there.
    pub netmask: Option<String>,
}

#[proxy(
    interface = "org.freedesktop.NetworkManager",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager"
)]
trait NetworkManager {
    fn get_device_by_ip_iface(&self, iface: &str) -> zbus::Result<OwnedObjectPath>;
}

#[proxy(
    interface = "org.freedesktop.NetworkManager.Device",
    default_service = "org.freedesktop.NetworkManager"
)]
trait Device {
    #[zbus(property, name = "Ip4Config")]
    fn ip4_config(&self) -> zbus::Result<OwnedObjectPath>;

    #[zbus(property, name = "Ip6Config")]
    fn ip6_config(&self) -> zbus::Result<OwnedObjectPath>;
}

#[proxy(
    interface = "org.freedesktop.NetworkManager.IP4Config",
    default_service = "org.freedesktop.NetworkManager"
)]
trait Ip4Config {
    #[zbus(property, name = "Gateway")]
    fn gateway(&self) -> zbus::Result<String>;

    #[zbus(property, name = "NameserverData")]
    fn nameserver_data(&self) -> zbus::Result<Vec<HashMap<String, OwnedValue>>>;
}

#[proxy(
    interface = "org.freedesktop.NetworkManager.IP6Config",
    default_service = "org.freedesktop.NetworkManager"
)]
trait Ip6Config {
    #[zbus(property, name = "Gateway")]
    fn gateway(&self) -> zbus::Result<String>;

    #[zbus(property, name = "NameserverData")]
    fn nameserver_data(&self) -> zbus::Result<Vec<HashMap<String, OwnedValue>>>;
}

#[derive(Default)]
struct NmIpInfo {
    gateway4: Option<String>,
    dns4: Vec<String>,
    gateway6: Option<String>,
    dns6: Vec<String>,
}

pub async fn list_interfaces() -> anyhow::Result<Vec<Interface>> {
    let conn = Connection::system().await.ok();
    // Asked once, then matched against each interface's name below.
    let v4_exit = ipv4_exit();
    let mut interfaces = Vec::new();

    for entry in fs::read_dir("/sys/class/net")? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "lo" {
            continue;
        }

        let base = entry.path();
        let is_wireless = base.join("wireless").is_dir();
        let link = read_link_details(&name);
        let kind = if is_wireless {
            InterfaceKind::Wifi
        } else if name.starts_with("clat") {
            InterfaceKind::Clat
        } else if CELLULAR_NAME_PREFIXES.iter().any(|p| name.starts_with(p)) {
            InterfaceKind::Cellular
        } else if link
            .kind
            .as_deref()
            .is_some_and(|k| VPN_LINK_KINDS.contains(&k))
        {
            InterfaceKind::Vpn
        } else {
            InterfaceKind::Wired
        };

        let mut operstate = fs::read_to_string(base.join("operstate"))
            .unwrap_or_default()
            .trim()
            .to_string();
        // Tunnel-type interfaces (WireGuard, tun/tap) commonly never report
        // a real operstate — the kernel has no physical link-detect concept
        // for them, so it's stuck at "unknown" even when fully up and
        // passing traffic. The link flags are still meaningful, so use
        // those instead when that's the situation.
        if operstate == "unknown"
            && link.flags.iter().any(|f| f == "UP")
            && link.flags.iter().any(|f| f == "LOWER_UP")
        {
            operstate = "up".to_string();
        }

        let (ipv4_addrs, ipv6_addrs) = read_addresses(&name).unwrap_or_default();

        // A down interface with no address at all (most of a phone's spare,
        // inactive cellular PDN contexts, for instance) isn't showing
        // anything useful. One that's down but still has an address — like
        // rndis0 sitting there configured but link-down because nothing's
        // plugged into the USB port — is still worth showing.
        if operstate != "up" && ipv4_addrs.is_empty() && ipv6_addrs.is_empty() {
            continue;
        }

        let mac = fs::read_to_string(base.join("address"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "00:00:00:00:00:00");
        let mtu = read_sysfs_num(&base, "mtu");
        let speed_mbps = read_sysfs_num::<i64>(&base, "speed")
            .filter(|&v| v > 0)
            .map(|v| v as u32);
        let (rx_bytes, tx_bytes) = read_counters(&base).unwrap_or((0, 0));
        let ipv4_default_exit = v4_exit.bearer.as_deref() == Some(name.as_str());
        let ipv4_vpn_exit = v4_exit.vpn.as_deref() == Some(name.as_str());

        let nm_info = match &conn {
            Some(conn) => read_nm_ip_info(conn, &name).await.unwrap_or_default(),
            None => NmIpInfo::default(),
        };

        interfaces.push(Interface {
            name,
            kind,
            operstate,
            mac,
            mtu,
            speed_mbps,
            rx_bytes,
            tx_bytes,
            ipv4: IpFamilyInfo {
                addresses: ipv4_addrs,
                gateway: nm_info.gateway4,
                dns: nm_info.dns4,
            },
            ipv6: IpFamilyInfo {
                addresses: ipv6_addrs,
                gateway: nm_info.gateway6,
                dns: nm_info.dns6,
            },
            ipv4_default_exit,
            ipv4_vpn_exit,
        });
    }

    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(interfaces)
}

/// Best-effort: an interface NetworkManager doesn't manage (or doesn't have
/// IPv4/IPv6 configured) just yields empty results here, not an error.
async fn read_nm_ip_info(conn: &Connection, name: &str) -> anyhow::Result<NmIpInfo> {
    let nm = NetworkManagerProxy::new(conn).await?;
    let device_path = nm.get_device_by_ip_iface(name).await?;
    if device_path.as_str() == "/" {
        anyhow::bail!("{name} is not NetworkManager-managed");
    }
    let device = DeviceProxy::builder(conn)
        .path(device_path)?
        .build()
        .await?;

    let mut info = NmIpInfo::default();

    if let Ok(path) = device.ip4_config().await {
        if path.as_str() != "/" {
            if let Ok(cfg) = Ip4ConfigProxy::builder(conn).path(path)?.build().await {
                info.gateway4 = cfg
                    .gateway()
                    .await
                    .ok()
                    .filter(|g| !g.is_empty())
                    .map(|g| crate::canonical_ip(&g));
                info.dns4 = extract_nameservers(cfg.nameserver_data().await.unwrap_or_default());
            }
        }
    }
    if let Ok(path) = device.ip6_config().await {
        if path.as_str() != "/" {
            if let Ok(cfg) = Ip6ConfigProxy::builder(conn).path(path)?.build().await {
                info.gateway6 = cfg
                    .gateway()
                    .await
                    .ok()
                    .filter(|g| !g.is_empty())
                    .map(|g| crate::canonical_ip(&g));
                info.dns6 = extract_nameservers(cfg.nameserver_data().await.unwrap_or_default());
            }
        }
    }

    Ok(info)
}

fn extract_nameservers(data: Vec<HashMap<String, OwnedValue>>) -> Vec<String> {
    data.into_iter()
        .filter_map(|entry| {
            entry
                .get("address")
                .and_then(|v| String::try_from(v.clone()).ok())
                .map(|address| crate::canonical_ip(&address))
        })
        .collect()
}

/// A public address used purely as a route-lookup target — nothing is ever
/// sent to it. Cloudflare's resolver, for symmetry with the other probes.
const V4_ROUTE_TARGET: &str = "1.1.1.1";

/// Where IPv4 leaves this host, in the two parts that answer different
/// questions.
#[derive(Default)]
struct V4Exit {
    /// The bearer-level exit: the interface carrying IPv4 off the link, with
    /// any VPN resolved through to what the network itself provides. `None`
    /// means there's no IPv4 route out at all.
    bearer: Option<String>,
    /// The tunnel currently capturing IPv4, when one is.
    vpn: Option<String>,
}

/// Resolves both halves of [`V4Exit`].
///
/// Asking the routing table is the only way to tell a native IPv4 path from
/// one translated through a CLAT: a reachability probe succeeds either way,
/// because making IPv4 reachable is exactly what a working CLAT does.
/// `ip route get` resolves it the way the kernel actually would, policy rules
/// and non-main tables included — parsing `/proc/net/route` would see only
/// the main table, and a CLAT's default route can live elsewhere.
///
/// A full-tunnel VPN is the case that needs unpicking: WireGuard's fwmark
/// rule sends the lookup into its own table, so `route get` answers `wg0`,
/// which says nothing about whether the *network* offers IPv4 — and calling a
/// tunnel "native IPv4" is exactly the error this is meant to avoid. The
/// bearer's own default route, one table down, is the answer to that.
fn ipv4_exit() -> V4Exit {
    let Some(dev) = route_get_device() else {
        return V4Exit::default();
    };
    if !is_vpn_device(&dev) {
        return V4Exit {
            bearer: Some(dev),
            vpn: None,
        };
    }
    V4Exit {
        bearer: main_default_device(),
        vpn: Some(dev),
    }
}

/// The device the kernel picks for [`V4_ROUTE_TARGET`] right now, policy
/// rules included.
fn route_get_device() -> Option<String> {
    let entries = ip_json(&["-j", "-4", "route", "get", V4_ROUTE_TARGET])?;
    entries
        .first()?
        .get("dev")
        .and_then(|d| d.as_str())
        .map(str::to_string)
}

/// The lowest-metric IPv4 default route in the main table, skipping tunnels —
/// i.e. the path the network itself hands out.
fn main_default_device() -> Option<String> {
    let entries = ip_json(&["-j", "-4", "route", "show", "default"])?;
    entries
        .iter()
        .filter_map(|entry| {
            let dev = entry.get("dev").and_then(|d| d.as_str())?;
            (!is_vpn_device(dev)).then(|| {
                let metric = entry.get("metric").and_then(|m| m.as_u64()).unwrap_or(0);
                (metric, dev.to_string())
            })
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, dev)| dev)
}

/// Same rule the interface listing classifies by: a `tun`-kind device is a
/// VPN unless its name marks it as a CLAT, which is also `tun`.
fn is_vpn_device(name: &str) -> bool {
    !name.starts_with("clat")
        && read_link_details(name)
            .kind
            .as_deref()
            .is_some_and(|k| VPN_LINK_KINDS.contains(&k))
}

/// Shared `ip -j …` invocation: absent or unparseable output is `None`, never
/// an error — every caller has a sensible answer for "couldn't tell".
fn ip_json(args: &[&str]) -> Option<Vec<serde_json::Value>> {
    let output = std::process::Command::new("ip").args(args).output().ok()?;
    serde_json::from_slice(&output.stdout).ok()
}

fn read_sysfs_num<T: std::str::FromStr>(base: &Path, file: &str) -> Option<T> {
    fs::read_to_string(base.join(file))
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

fn read_counters(iface_path: &Path) -> Option<(u64, u64)> {
    let rx = fs::read_to_string(iface_path.join("statistics/rx_bytes")).ok()?;
    let tx = fs::read_to_string(iface_path.join("statistics/tx_bytes")).ok()?;
    Some((rx.trim().parse().ok()?, tx.trim().parse().ok()?))
}

/// Link kinds iproute2 reports (`linkinfo.info_kind`) that represent a VPN
/// tunnel rather than a real network segment. Covers the in-kernel
/// WireGuard module ("wireguard") and the tun/tap devices OpenVPN and most
/// userspace WireGuard implementations (e.g. Tailscale) create. Checked only
/// after ruling out CLAT by name — a CLAT interface is also kernel `tun`,
/// but isn't a VPN.
const VPN_LINK_KINDS: &[&str] = &["wireguard", "tun", "tap"];

/// Cellular modem data interfaces aren't NetworkManager-managed netdevs (the
/// modem itself shows up as a separate NM "gsm"-type pseudo-device instead),
/// so there's no D-Bus signal to key off here — just the kernel driver's
/// naming convention: MediaTek ("ccmni"), Qualcomm ("rmnet"), and generic
/// USB/PCIe modems ("wwan").
const CELLULAR_NAME_PREFIXES: &[&str] = &["ccmni", "rmnet", "wwan"];

#[derive(Default)]
struct LinkDetails {
    flags: Vec<String>,
    kind: Option<String>,
}

/// Shells out to `ip -d -j link show` for the flags and link-type info
/// sysfs doesn't expose on its own — parsed as loosely-typed JSON rather
/// than a strict struct so an unexpected/missing field just falls back to
/// empty instead of failing the whole lookup.
fn read_link_details(name: &str) -> LinkDetails {
    let Ok(output) = std::process::Command::new("ip")
        .args(["-d", "-j", "link", "show", "dev", name])
        .output()
    else {
        return LinkDetails::default();
    };

    let Ok(mut parsed) = serde_json::from_slice::<Vec<serde_json::Value>>(&output.stdout) else {
        return LinkDetails::default();
    };
    let Some(entry) = parsed.first_mut().map(std::mem::take) else {
        return LinkDetails::default();
    };

    let flags = entry
        .get("flags")
        .and_then(|f| f.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let kind = entry
        .get("linkinfo")
        .and_then(|li| li.get("info_kind"))
        .and_then(|k| k.as_str())
        .map(str::to_string);

    LinkDetails { flags, kind }
}

/// Shells out to `ip addr` rather than pulling in a netlink crate just for
/// address listing — cheap and this is an on-demand tool, not a hot loop.
/// Returns `(ipv4_addresses, ipv6_addresses)`.
fn read_addresses(name: &str) -> anyhow::Result<(Vec<AddressInfo>, Vec<AddressInfo>)> {
    let output = std::process::Command::new("ip")
        .args(["-o", "addr", "show", "dev", name])
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout);

    let mut v4 = Vec::new();
    let mut v6 = Vec::new();

    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(idx) = fields.iter().position(|f| *f == "inet" || *f == "inet6") else {
            continue;
        };
        let is_v6 = fields[idx] == "inet6";
        let Some(cidr) = fields.get(idx + 1) else {
            continue;
        };
        let Some((address, prefix_str)) = cidr.split_once('/') else {
            continue;
        };
        let Ok(prefix) = prefix_str.parse::<u8>() else {
            continue;
        };

        let info = AddressInfo {
            address: crate::canonical_ip(address),
            prefix,
            netmask: (!is_v6).then(|| ipv4_netmask(prefix)),
        };
        if is_v6 {
            v6.push(info);
        } else {
            v4.push(info);
        }
    }

    Ok((v4, v6))
}

fn ipv4_netmask(prefix: u8) -> String {
    let prefix = prefix.min(32);
    let mask: u32 = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    format!(
        "{}.{}.{}.{}",
        (mask >> 24) & 0xFF,
        (mask >> 16) & 0xFF,
        (mask >> 8) & 0xFF,
        mask & 0xFF
    )
}
