//! DNS lookups via hickory-resolver (same crate/version as whitecloud).

use std::net::IpAddr;
use std::time::{Duration, Instant};

use hickory_resolver::config::{NameServerConfig, ResolverConfig};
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

/// Best-effort reverse (PTR) lookup — `None` on any failure (no PTR record,
/// no responsive resolver for it, timeout).
///
/// `nameserver`, when given, queries that server directly instead of
/// whatever's in the system's resolver config. This matters a lot for LAN
/// hosts: the system's configured DNS is frequently a public resolver (e.g.
/// Cloudflare) that has never heard of a private-network hostname, while
/// the local router usually has, from handing out the DHCP lease.
pub async fn reverse_lookup(ip: IpAddr, nameserver: Option<IpAddr>) -> Option<String> {
    let builder = match nameserver {
        Some(ns) => {
            let config =
                ResolverConfig::from_parts(None, vec![], vec![NameServerConfig::udp_and_tcp(ns)]);
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        }
        None => TokioResolver::builder(TokioRuntimeProvider::default()).ok()?,
    };
    let resolver = builder.build().ok()?;

    let lookup = tokio::time::timeout(Duration::from_secs(2), resolver.reverse_lookup(ip))
        .await
        .ok()?
        .ok()?;

    lookup
        .answers()
        .iter()
        .find_map(|record| match &record.data {
            hickory_resolver::proto::rr::RData::PTR(name) => {
                Some(name.to_string().trim_end_matches('.').to_string())
            }
            _ => None,
        })
}
