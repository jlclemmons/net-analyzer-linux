//! DNS lookups via hickory-resolver (same crate/version as whitecloud).

use std::net::IpAddr;
use std::time::{Duration, Instant};

use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{RData, RecordType as ProtoRecordType};
use hickory_resolver::TokioResolver;

use crate::IpVersion;

#[derive(Debug, Clone)]
pub struct DnsLookup {
    pub query: String,
    pub addresses: Vec<IpAddr>,
    pub elapsed: Duration,
}

/// The record types worth offering in a diagnostics tool. `Address` is the
/// default and means "whatever this name resolves to for the selected IP
/// family" — the question people actually have — rather than forcing a
/// choice between A and AAAA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecordType {
    #[default]
    Address,
    Mx,
    Txt,
    Ns,
    Cname,
    Soa,
    /// Reverse lookup. Takes an IP address rather than a name.
    Ptr,
}

impl RecordType {
    pub const ALL: [RecordType; 7] = [
        RecordType::Address,
        RecordType::Mx,
        RecordType::Txt,
        RecordType::Ns,
        RecordType::Cname,
        RecordType::Soa,
        RecordType::Ptr,
    ];

    pub fn from_index(index: u32) -> Self {
        Self::ALL.get(index as usize).copied().unwrap_or_default()
    }

    pub fn label(&self) -> &'static str {
        match self {
            RecordType::Address => "A / AAAA",
            RecordType::Mx => "MX",
            RecordType::Txt => "TXT",
            RecordType::Ns => "NS",
            RecordType::Cname => "CNAME",
            RecordType::Soa => "SOA",
            RecordType::Ptr => "PTR (reverse)",
        }
    }

    /// What the query field should ask for. PTR is the odd one out: it takes
    /// an address, and typing a hostname into it is the obvious mistake.
    pub fn placeholder(&self) -> &'static str {
        match self {
            RecordType::Ptr => "IP address",
            _ => "Domain name",
        }
    }

    fn proto(&self) -> ProtoRecordType {
        match self {
            // Never reached: Address and Ptr take their own code paths.
            RecordType::Address => ProtoRecordType::A,
            RecordType::Mx => ProtoRecordType::MX,
            RecordType::Txt => ProtoRecordType::TXT,
            RecordType::Ns => ProtoRecordType::NS,
            RecordType::Cname => ProtoRecordType::CNAME,
            RecordType::Soa => ProtoRecordType::SOA,
            RecordType::Ptr => ProtoRecordType::PTR,
        }
    }
}

/// The result of a non-address lookup, kept as rendered strings: there's no
/// useful common type across MX/TXT/SOA/…, and the UI only ever displays
/// them.
#[derive(Debug, Clone)]
pub struct RecordLookup {
    pub query: String,
    pub record_type: RecordType,
    pub records: Vec<String>,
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

/// Looks up any supported record type. `Address` and `Ptr` delegate to the
/// resolver's own specialised paths — `Ptr` in particular needs the address
/// turned into an `in-addr.arpa`/`ip6.arpa` name, which the resolver does
/// itself and this shouldn't reimplement.
pub async fn lookup_type(
    query: &str,
    record_type: RecordType,
    family: IpVersion,
) -> anyhow::Result<RecordLookup> {
    if record_type == RecordType::Address {
        let result = lookup(query, family).await?;
        return Ok(RecordLookup {
            query: result.query,
            record_type,
            records: result.addresses.iter().map(|a| a.to_string()).collect(),
            elapsed: result.elapsed,
        });
    }

    let resolver = TokioResolver::builder(TokioRuntimeProvider::default())?.build()?;
    let start = Instant::now();

    let response = if record_type == RecordType::Ptr {
        let ip: IpAddr = query
            .parse()
            .map_err(|_| anyhow::anyhow!("PTR lookups need an IP address, not a name"))?;
        resolver.reverse_lookup(ip).await
    } else {
        resolver.lookup(query, record_type.proto()).await
    };

    // "This name exists but has no records of that type" is a perfectly good
    // answer to the question asked — an apex name with no CNAME, say — so it
    // reports as an empty result rather than an error.
    let records = match response {
        Ok(lookup) => lookup.answers().iter().filter_map(render_record).collect(),
        Err(e) if e.is_no_records_found() => Vec::new(),
        Err(e) => return Err(e.into()),
    };

    Ok(RecordLookup {
        query: query.to_string(),
        record_type,
        records,
        elapsed: start.elapsed(),
    })
}

/// Renders one record's data the way `dig` would present it. Records of a
/// type other than the one asked for (CNAMEs the resolver followed on the
/// way, for instance) are kept — seeing the chain is useful, and hiding it
/// would make a CNAME'd name look like it has no records at all.
fn render_record(record: &hickory_resolver::proto::rr::Record) -> Option<String> {
    Some(match &record.data {
        RData::A(a) => a.to_string(),
        RData::AAAA(aaaa) => aaaa.to_string(),
        RData::MX(mx) => format!("{} {}", mx.preference, trim_root(&mx.exchange.to_string())),
        RData::TXT(txt) => txt.to_string(),
        RData::NS(ns) => trim_root(&ns.to_string()),
        RData::CNAME(cname) => format!("CNAME {}", trim_root(&cname.to_string())),
        RData::PTR(ptr) => trim_root(&ptr.to_string()),
        RData::SOA(soa) => format!(
            "{} {} serial {} refresh {} retry {} expire {} minimum {}",
            trim_root(&soa.mname.to_string()),
            trim_root(&soa.rname.to_string()),
            soa.serial,
            soa.refresh,
            soa.retry,
            soa.expire,
            soa.minimum,
        ),
        other => other.to_string(),
    })
}

/// DNS names arrive fully qualified with a trailing dot; nobody wants to read
/// that in a UI.
fn trim_root(name: &str) -> String {
    name.trim_end_matches('.').to_string()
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
