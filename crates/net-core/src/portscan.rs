//! TCP connect-scan. No privileges needed — a SYN scan would, and isn't
//! worth it for a phone diagnostics tool.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::timeout;

const CONNECT_TIMEOUT: Duration = Duration::from_millis(800);

pub const COMMON_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995, 3306, 3389, 5432, 8080, 8443,
];

#[derive(Debug, Clone)]
pub struct PortResult {
    pub port: u16,
    pub open: bool,
}

pub async fn scan_ports(addr: IpAddr, ports: &[u16]) -> Vec<PortResult> {
    let mut tasks = Vec::with_capacity(ports.len());
    for &port in ports {
        tasks.push(tokio::spawn(async move {
            let sock = SocketAddr::new(addr, port);
            let open = timeout(CONNECT_TIMEOUT, TcpStream::connect(sock))
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);
            PortResult { port, open }
        }));
    }

    let mut results = Vec::with_capacity(tasks.len());
    for task in tasks {
        if let Ok(result) = task.await {
            results.push(result);
        }
    }
    results.sort_by_key(|r| r.port);
    results
}
