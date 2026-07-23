//! Traceroute by shelling out to the system `traceroute` binary. Reimplementing
//! ICMP time-exceeded correlation ourselves would need either a raw socket or
//! the IP_RECVERR/UDP trick — not worth it when every distro already ships a
//! working, correctly-privileged `traceroute`.

use std::time::Duration;

use crate::IpVersion;

#[derive(Debug, Clone)]
pub struct Hop {
    pub number: u8,
    pub host: Option<String>,
    pub rtts: Vec<Option<Duration>>,
}

pub async fn traceroute(target: &str, max_hops: u8, family: IpVersion) -> anyhow::Result<Vec<Hop>> {
    let family_flag = match family {
        IpVersion::V4 => "-4",
        IpVersion::V6 => "-6",
    };
    let output = tokio::process::Command::new("traceroute")
        .args([
            family_flag,
            "-m",
            &max_hops.to_string(),
            "-w",
            "1",
            "-q",
            "3",
            target,
        ])
        .output()
        .await
        .map_err(|e| anyhow::anyhow!("failed to launch traceroute: {e}"))?;

    if !output.status.success() && output.stdout.is_empty() {
        anyhow::bail!(
            "traceroute failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text.lines().skip(1).filter_map(parse_hop_line).collect())
}

fn parse_hop_line(line: &str) -> Option<Hop> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let mut iter = tokens.iter();
    let number: u8 = iter.next()?.parse().ok()?;

    let rest = iter.as_slice();
    let mut host = None;
    let mut rtts = Vec::new();
    let mut i = 0;

    while i < rest.len() {
        let tok = rest[i];
        if tok == "*" {
            rtts.push(None);
            i += 1;
        } else if rest.get(i + 1) == Some(&"ms") {
            if let Ok(ms) = tok.parse::<f64>() {
                rtts.push(Some(Duration::from_secs_f64(ms / 1000.0)));
            }
            i += 2;
        } else {
            // A hop is either a bare address or `hostname (address)`; both
            // halves go through canonicalisation so the address form matches
            // the rest of the app. Hostnames pass through untouched.
            let mut name = crate::canonical_ip(tok);
            if rest.get(i + 1).is_some_and(|t| t.starts_with('(')) {
                let bracketed = rest[i + 1].trim_matches(['(', ')']);
                name.push_str(&format!(" ({})", crate::canonical_ip(bracketed)));
                i += 2;
            } else {
                i += 1;
            }
            if host.is_none() {
                host = Some(name);
            }
        }
    }

    Some(Hop { number, host, rtts })
}
