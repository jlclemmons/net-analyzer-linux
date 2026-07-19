//! DNS lookups via hickory-resolver (same crate/version as whitecloud).

use std::net::IpAddr;
use std::time::{Duration, Instant};

use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::TokioResolver;

#[derive(Debug, Clone)]
pub struct DnsLookup {
    pub query: String,
    pub addresses: Vec<IpAddr>,
    pub elapsed: Duration,
}

pub async fn lookup(query: &str) -> anyhow::Result<DnsLookup> {
    let resolver = TokioResolver::builder(TokioRuntimeProvider::default())?.build()?;

    let start = Instant::now();
    let response = resolver.lookup_ip(query).await?;
    let elapsed = start.elapsed();

    Ok(DnsLookup {
        query: query.to_string(),
        addresses: response.iter().collect(),
        elapsed,
    })
}
