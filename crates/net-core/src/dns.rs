//! DNS lookups via hickory-resolver (same crate/version as whitecloud).

use std::net::IpAddr;
use std::time::{Duration, Instant};

use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::TokioResolver;

use crate::IpVersion;

#[derive(Debug, Clone)]
pub struct DnsLookup {
    pub query: String,
    pub addresses: Vec<IpAddr>,
    pub elapsed: Duration,
}

pub async fn lookup(query: &str, family: IpVersion) -> anyhow::Result<DnsLookup> {
    let resolver = TokioResolver::builder(TokioRuntimeProvider::default())?.build()?;

    let start = Instant::now();
    let response = resolver.lookup_ip(query).await?;
    let elapsed = start.elapsed();

    Ok(DnsLookup {
        query: query.to_string(),
        addresses: response.iter().filter(|ip| family.matches(ip)).collect(),
        elapsed,
    })
}

/// Resolves a hostname to its first address matching `family`, or passes an
/// already-literal IP straight through (erroring if its family doesn't
/// match). Shared by ping and port-scan, which both just need *an* address
/// to connect to, not the full lookup record.
pub async fn resolve_one(target: &str, family: IpVersion) -> anyhow::Result<IpAddr> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        if family.matches(&ip) {
            return Ok(ip);
        }
        anyhow::bail!("{target} is not an {family} address");
    }

    lookup(target, family)
        .await?
        .addresses
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no {family} address found for {target}"))
}
