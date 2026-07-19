//! Interface listing via sysfs + `/proc`, no elevated privileges required.

use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Interface {
    pub name: String,
    pub operstate: String,
    pub mac: Option<String>,
    pub addresses: Vec<String>,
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
        let operstate = fs::read_to_string(base.join("operstate"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let mac = fs::read_to_string(base.join("address"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| s != "00:00:00:00:00:00");
        let (rx_bytes, tx_bytes) = read_counters(&base).unwrap_or((0, 0));
        let addresses = read_addresses(&name).unwrap_or_default();

        interfaces.push(Interface {
            name,
            operstate,
            mac,
            addresses,
            rx_bytes,
            tx_bytes,
        });
    }

    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(interfaces)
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
