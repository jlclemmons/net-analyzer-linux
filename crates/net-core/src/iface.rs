//! Interface listing via sysfs + `/proc`, no elevated privileges required.

use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Interface {
    pub name: String,
    pub is_wireless: bool,
    pub operstate: String,
    pub mac: Option<String>,
    pub addresses: Vec<String>,
    pub mtu: Option<u32>,
    /// Link speed in Mbps, where the kernel exposes one — generally only
    /// wired Ethernet; sysfs reports -1 (filtered out here) for WiFi and
    /// most virtual interfaces.
    pub speed_mbps: Option<u32>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

pub fn list_interfaces() -> anyhow::Result<Vec<Interface>> {
    let mut interfaces = Vec::new();

    for entry in fs::read_dir("/sys/class/net")? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "lo" {
            continue;
        }

        let base = entry.path();
        let is_wireless = base.join("wireless").is_dir();
        let operstate = fs::read_to_string(base.join("operstate"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let mac = fs::read_to_string(base.join("address"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| s != "00:00:00:00:00:00");
        let mtu = read_sysfs_num(&base, "mtu");
        let speed_mbps = read_sysfs_num::<i64>(&base, "speed")
            .filter(|&v| v > 0)
            .map(|v| v as u32);
        let (rx_bytes, tx_bytes) = read_counters(&base).unwrap_or((0, 0));
        let addresses = read_addresses(&name).unwrap_or_default();

        interfaces.push(Interface {
            name,
            is_wireless,
            operstate,
            mac,
            addresses,
            mtu,
            speed_mbps,
            rx_bytes,
            tx_bytes,
        });
    }

    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(interfaces)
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

/// Shells out to `ip addr` rather than pulling in a netlink crate just for
/// address listing — cheap and this is an on-demand tool, not a hot loop.
fn read_addresses(name: &str) -> anyhow::Result<Vec<String>> {
    let output = std::process::Command::new("ip")
        .args(["-o", "addr", "show", "dev", name])
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout);

    let addrs = text
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let idx = fields.iter().position(|f| *f == "inet" || *f == "inet6")?;
            fields.get(idx + 1).map(|s| s.to_string())
        })
        .collect();

    Ok(addrs)
}
