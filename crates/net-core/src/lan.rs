//! LAN host discovery. No raw sockets, no `arp-scan` dependency: ping every
//! address in the local subnet with the same unprivileged ICMP sockets
//! `ping` already uses (that alone makes the kernel resolve each host's MAC
//! via ARP as a side effect of routing the packet), then read back who
//! actually answered from `/proc/net/arp`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use surge_ping::{Client, Config, PingIdentifier, PingSequence, ICMP};

use crate::vendor::{self, Vendor};

const SWEEP_TIMEOUT: Duration = Duration::from_millis(800);
/// Auto-detected subnets are clamped to a /24-sized slice (at most) even if
/// the real netmask is broader, so we never accidentally try to sweep
/// something huge. An explicit override can go a bit bigger, but is still
/// rejected past this.
const MIN_PREFIX: u8 = 20;

#[derive(Debug, Clone)]
pub struct Host {
    pub ip: IpAddr,
    pub mac: String,
    pub vendor: Vendor,
    pub hostname: Option<String>,
}

pub async fn scan(subnet_override: Option<&str>) -> anyhow::Result<Vec<Host>> {
    let (network, prefix, nameserver) =
        match subnet_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(text) => {
                let (network, prefix) = parse_cidr(text)?;
                if prefix < MIN_PREFIX {
                    anyhow::bail!(
                        "subnet too large to scan (/{prefix}) — try a /{MIN_PREFIX} or smaller"
                    );
                }
                (network, prefix, None)
            }
            None => detect_subnet().await?,
        };

    let host_ips = hosts_in_subnet(network, prefix);
    sweep(&host_ips).await;

    let mut hosts: Vec<Host> = read_arp_table()?
        .into_iter()
        .filter(|(ip, _mac)| host_ips.contains(ip))
        .map(|(ip, mac)| Host {
            ip: IpAddr::V4(ip),
            vendor: vendor::lookup(&mac),
            mac,
            hostname: None,
        })
        .collect();

    // Best-effort reverse DNS, concurrently, against the subnet's own
    // gateway when we auto-detected one — routers commonly know DHCP
    // client hostnames, whereas the system's configured DNS frequently
    // doesn't (it's often a public resolver with no idea about LAN hosts).
    let mut lookups = Vec::with_capacity(hosts.len());
    for host in &hosts {
        let ip = host.ip;
        lookups.push(tokio::spawn(async move {
            crate::dns::reverse_lookup(ip, nameserver).await
        }));
    }
    for (host, task) in hosts.iter_mut().zip(lookups) {
        host.hostname = task.await.ok().flatten();
    }

    hosts.sort_by_key(|h| h.ip);
    Ok(hosts)
}

/// Picks the first "up" interface with an IPv4 address and scans around it,
/// clamped to a /24-sized slice regardless of the real netmask.
async fn detect_subnet() -> anyhow::Result<(Ipv4Addr, u8, Option<IpAddr>)> {
    let interfaces = crate::iface::list_interfaces().await?;
    for iface in interfaces {
        if iface.operstate != "up" {
            continue;
        }
        if let Some(addr) = iface.ipv4.addresses.first() {
            if let Ok(ip) = addr.address.parse::<Ipv4Addr>() {
                let prefix = addr.prefix.max(24);
                let gateway = iface.ipv4.gateway.as_deref().and_then(|g| g.parse().ok());
                return Ok((network_address(ip, prefix), prefix, gateway));
            }
        }
    }
    anyhow::bail!("no active interface with an IPv4 address found")
}

fn parse_cidr(text: &str) -> anyhow::Result<(Ipv4Addr, u8)> {
    let (addr_str, prefix_str) = text
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("expected CIDR notation, e.g. 192.168.1.0/24"))?;
    let addr: Ipv4Addr = addr_str.parse()?;
    let prefix: u8 = prefix_str.parse()?;
    if prefix > 32 {
        anyhow::bail!("invalid prefix length /{prefix}");
    }
    Ok((network_address(addr, prefix), prefix))
}

fn network_address(addr: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let mask = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    Ipv4Addr::from(u32::from(addr) & mask)
}

/// Every usable host address in the subnet, excluding the network and
/// broadcast addresses.
fn hosts_in_subnet(network: Ipv4Addr, prefix: u8) -> Vec<Ipv4Addr> {
    let host_bits = 32 - u32::from(prefix);
    let count = 1u32 << host_bits;
    let base = u32::from(network);

    (1..count.saturating_sub(1))
        .map(|i| Ipv4Addr::from(base + i))
        .collect()
}

async fn sweep(hosts: &[Ipv4Addr]) {
    let Ok(client) = Client::new(&Config::builder().kind(ICMP::V4).build()) else {
        return;
    };

    let mut tasks = Vec::with_capacity(hosts.len());
    for &ip in hosts {
        let client = client.clone();
        tasks.push(tokio::spawn(async move {
            let mut pinger = client
                .pinger(IpAddr::V4(ip), PingIdentifier(rand::random()))
                .await;
            pinger.timeout(SWEEP_TIMEOUT);
            let _ = pinger.ping(PingSequence(0), &[0; 8]).await;
        }));
    }
    for task in tasks {
        let _ = task.await;
    }
}

/// Parses `/proc/net/arp`, keeping only entries with a resolved (not
/// incomplete/failed) hardware address — flag `0x2` in the kernel's ARP
/// table means "complete".
fn read_arp_table() -> anyhow::Result<Vec<(Ipv4Addr, String)>> {
    let text = fs::read_to_string("/proc/net/arp")?;

    let entries = text
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let ip: Ipv4Addr = fields.first()?.parse().ok()?;
            let flags = fields.get(2)?;
            if *flags != "0x2" {
                return None;
            }
            let mac = fields.get(3)?.to_string();
            Some((ip, mac))
        })
        .collect();

    Ok(entries)
}
