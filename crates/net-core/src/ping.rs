//! ICMP echo via unprivileged ("ping" socket) sockets — no CAP_NET_RAW
//! needed as long as `net.ipv4.ping_group_range` permits it, which is the
//! Debian/FuriOS default.

use std::net::IpAddr;
use std::time::Duration;

use surge_ping::{Client, Config, PingIdentifier, PingSequence, ICMP};

const PAYLOAD: [u8; 32] = [0; 32];
const TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct PingReply {
    pub seq: u16,
    pub rtt: Option<Duration>,
}

#[derive(Debug, Clone)]
pub struct PingResult {
    pub target: String,
    pub resolved_ip: IpAddr,
    pub replies: Vec<PingReply>,
}

pub async fn ping(target: &str, addr: IpAddr, count: u16) -> anyhow::Result<PingResult> {
    let kind = if addr.is_ipv4() { ICMP::V4 } else { ICMP::V6 };
    let config = Config::builder().kind(kind).build();
    let client = Client::new(&config)?;
    let mut pinger = client
        .pinger(addr, PingIdentifier(rand::random()))
        .await;
    pinger.timeout(TIMEOUT);

    let mut replies = Vec::with_capacity(count as usize);
    for seq in 0..count {
        let rtt = match pinger.ping(PingSequence(seq), &PAYLOAD).await {
            Ok((_packet, duration)) => Some(duration),
            Err(_) => None,
        };
        replies.push(PingReply { seq, rtt });
    }

    Ok(PingResult {
        target: target.to_string(),
        resolved_ip: addr,
        replies,
    })
}
