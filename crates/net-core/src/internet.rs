//! "Is the internet actually working, and what does it see?"
//!
//! Three probes that together turn a vague "no internet" into a specific
//! answer: what address the far end sees us as (per family), whether the
//! network is synthesising IPv6 answers for IPv4-only destinations, and
//! whether something is intercepting plain HTTP.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::{dns, IpVersion};

/// Cloudflare's trace endpoint echoes the client address back. Reusing the
/// same host the speed test already talks to keeps the set of third parties
/// this tool contacts as small as possible.
const TRACE_HOST: &str = "speed.cloudflare.com";
const TRACE_URL: &str = "https://speed.cloudflare.com/cdn-cgi/trace";

/// Deliberately plain HTTP: a captive portal has nothing to intercept on an
/// HTTPS connection (it can't forge the certificate), so an HTTPS probe would
/// report a timeout rather than identifying the portal.
const PORTAL_URL: &str = "http://cp.cloudflare.com/generate_204";

/// RFC 7050's well-known name, whose A records are fixed. Asking for its
/// *AAAA* is the trick: a network running DNS64 will invent one, and the
/// address it invents contains the NAT64 prefix.
const NAT64_PROBE: &str = "ipv4only.arpa";
const WELL_KNOWN_V4: [Ipv4Addr; 2] = [Ipv4Addr::new(192, 0, 0, 170), Ipv4Addr::new(192, 0, 0, 171)];

/// RFC 6052 permits exactly these prefix lengths for an embedded IPv4
/// address, each placing the four octets differently.
const PREFIX_LENGTHS: [u8; 6] = [32, 40, 48, 56, 64, 96];

const PROBE_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone)]
pub struct InternetStatus {
    /// The address the far end sees, per family. `Err` means that family
    /// couldn't reach the internet at all — which is information, not a
    /// failure of the probe.
    pub public_v4: Result<IpAddr, String>,
    pub public_v6: Result<IpAddr, String>,
    pub nat64: Option<Nat64>,
    pub portal: PortalStatus,
}

impl InternetStatus {
    /// True when IPv6 works, IPv4 has no native path, and the network is
    /// synthesising IPv6 for IPv4 destinations — i.e. an IPv6-only bearer
    /// with NAT64, which is what any IPv4 traffic on such a network is being
    /// translated through.
    ///
    /// `native_v4` has to come from the caller's view of the routing table:
    /// `public_v4` succeeding says only that IPv4 reached the internet
    /// somehow, and on exactly the networks this describes it reaches it
    /// through a CLAT.
    pub fn is_ipv6_only_with_nat64(&self, native_v4: bool) -> bool {
        self.public_v6.is_ok() && !native_v4 && self.nat64.is_some()
    }
}

/// A NAT64 prefix discovered per RFC 7050.
#[derive(Debug, Clone)]
pub struct Nat64 {
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,
    /// The synthesised address the prefix was recovered from, kept because
    /// it's the raw evidence for the conclusion.
    pub synthesized: Ipv6Addr,
}

impl Nat64 {
    /// True for the RFC 6052 well-known prefix, as opposed to one the
    /// operator picked out of its own address space.
    pub fn is_well_known(&self) -> bool {
        self.prefix_len == 96 && self.prefix.segments()[..2] == [0x0064, 0xff9b]
    }
}

#[derive(Debug, Clone)]
pub enum PortalStatus {
    /// Got the expected empty 204: nothing is intercepting.
    Online,
    /// Something answered, but not with the 204 we asked for.
    Intercepted {
        status: u16,
        location: Option<String>,
    },
    Unreachable(String),
}

pub async fn fetch() -> anyhow::Result<InternetStatus> {
    // All four probes at once: they're independent, and run serially the
    // slowest path (two HTTP round trips plus a DNS lookup) would make the
    // page feel broken on a bad connection.
    let (public_v4, public_v6, nat64, portal) = tokio::join!(
        public_address(IpVersion::V4),
        public_address(IpVersion::V6),
        discover_nat64(),
        check_portal(),
    );

    Ok(InternetStatus {
        public_v4,
        public_v6,
        nat64,
        portal,
    })
}

/// Asks Cloudflare what address it sees, over a connection pinned to
/// `family`. The pinning is why the host is resolved by hand first: without
/// it the client would use whichever family happens to win, and the answer
/// wouldn't say anything about the family we asked about.
pub async fn public_address(family: IpVersion) -> Result<IpAddr, String> {
    let addr = dns::resolve_one(TRACE_HOST, family)
        .await
        .map_err(|e| format!("no {family} route to {TRACE_HOST}: {e}"))?;

    let client = reqwest::Client::builder()
        .timeout(PROBE_TIMEOUT)
        .resolve(TRACE_HOST, SocketAddr::new(addr, 443))
        .build()
        .map_err(|e| e.to_string())?;

    let body = client
        .get(TRACE_URL)
        .send()
        .await
        .map_err(|e| trim_reqwest_error(&e.to_string()))?
        .error_for_status()
        .map_err(|e| trim_reqwest_error(&e.to_string()))?
        .text()
        .await
        .map_err(|e| trim_reqwest_error(&e.to_string()))?;

    parse_trace_ip(&body).ok_or_else(|| "no address in trace response".to_string())
}

/// The trace endpoint returns `key=value` lines; only `ip` matters here.
fn parse_trace_ip(body: &str) -> Option<IpAddr> {
    body.lines()
        .find_map(|line| line.strip_prefix("ip="))
        .and_then(|value| value.trim().parse().ok())
}

/// RFC 7050 NAT64 prefix discovery. `None` means no DNS64 on this network,
/// which is the normal case on a dual-stack or IPv4-only link.
pub async fn discover_nat64() -> Option<Nat64> {
    let lookup = dns::lookup(NAT64_PROBE, IpVersion::V6).await.ok()?;

    lookup.addresses.into_iter().find_map(|addr| match addr {
        IpAddr::V6(v6) => extract_nat64(v6),
        IpAddr::V4(_) => None,
    })
}

/// Recovers the prefix by finding which RFC 6052 layout puts one of the
/// well-known IPv4 addresses where this synthesised address actually has it.
fn extract_nat64(synthesized: Ipv6Addr) -> Option<Nat64> {
    for prefix_len in PREFIX_LENGTHS {
        let embedded = embedded_ipv4(&synthesized, prefix_len);
        if WELL_KNOWN_V4.iter().any(|known| known.octets() == embedded) {
            return Some(Nat64 {
                prefix: truncate(&synthesized, prefix_len),
                prefix_len,
                synthesized,
            });
        }
    }
    None
}

/// Pulls out the four IPv4 octets for a given prefix length. Octet 8 is
/// skipped for every length below 96 — RFC 6052 reserves it, and it is not
/// part of the embedded address.
fn embedded_ipv4(addr: &Ipv6Addr, prefix_len: u8) -> [u8; 4] {
    let o = addr.octets();
    match prefix_len {
        32 => [o[4], o[5], o[6], o[7]],
        40 => [o[5], o[6], o[7], o[9]],
        48 => [o[6], o[7], o[9], o[10]],
        56 => [o[7], o[9], o[10], o[11]],
        64 => [o[9], o[10], o[11], o[12]],
        _ => [o[12], o[13], o[14], o[15]],
    }
}

/// Clears every bit below `prefix_len`, leaving the prefix itself.
fn truncate(addr: &Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    let mut octets = addr.octets();
    for (i, octet) in octets.iter_mut().enumerate() {
        let bit = (i as u8) * 8;
        if bit >= prefix_len {
            *octet = 0;
        } else if bit + 8 > prefix_len {
            *octet &= !0u8 << (bit + 8 - prefix_len);
        }
    }
    Ipv6Addr::from(octets)
}

/// Fetches a URL whose only correct answer is an empty 204. Redirects are
/// deliberately *not* followed: the redirect itself is the portal, and
/// following it would just report whatever the splash page returns.
pub async fn check_portal() -> PortalStatus {
    let client = match reqwest::Client::builder()
        .timeout(PROBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(client) => client,
        Err(e) => return PortalStatus::Unreachable(e.to_string()),
    };

    match client.get(PORTAL_URL).send().await {
        Ok(response) if response.status() == reqwest::StatusCode::NO_CONTENT => {
            PortalStatus::Online
        }
        Ok(response) => PortalStatus::Intercepted {
            status: response.status().as_u16(),
            location: response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
        },
        Err(e) => PortalStatus::Unreachable(trim_reqwest_error(&e.to_string())),
    }
}

/// reqwest appends the full URL to most of its messages, which is noise in a
/// label that already says which probe failed.
fn trim_reqwest_error(message: &str) -> String {
    message
        .split(" for url (")
        .next()
        .unwrap_or(message)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_address_out_of_a_trace_body() {
        let body = "fl=123abc\nh=speed.cloudflare.com\nip=203.0.113.7\nts=1784754633\n";
        assert_eq!(
            parse_trace_ip(body),
            Some("203.0.113.7".parse::<IpAddr>().unwrap())
        );
        assert_eq!(parse_trace_ip("fl=123abc\nh=example\n"), None);
    }

    /// The RFC 6052 well-known prefix, which is what most NAT64 deployments
    /// (including T-Mobile's) actually use.
    #[test]
    fn recovers_the_well_known_prefix() {
        // Both literals are exactly what Google's public DNS64 resolver
        // returns for ipv4only.arpa: 192.0.0.170 and .171 embedded.
        for literal in ["64:ff9b::c000:aa", "64:ff9b::c000:ab"] {
            let synthesized: Ipv6Addr = literal.parse().unwrap();
            let nat64 = extract_nat64(synthesized).expect("should be recognised");
            assert_eq!(nat64.prefix_len, 96);
            assert_eq!(nat64.prefix, "64:ff9b::".parse::<Ipv6Addr>().unwrap());
            assert!(nat64.is_well_known());
        }
    }

    /// An operator-chosen prefix must be recovered just as well, and must not
    /// be reported as the well-known one.
    #[test]
    fn recovers_an_operator_specific_prefix() {
        let synthesized: Ipv6Addr = "2001:db8:122:344::192.0.0.171".parse().unwrap();
        let nat64 = extract_nat64(synthesized).expect("should be recognised");
        assert_eq!(nat64.prefix_len, 96);
        assert_eq!(
            nat64.prefix,
            "2001:db8:122:344::".parse::<Ipv6Addr>().unwrap()
        );
        assert!(!nat64.is_well_known());
    }

    /// RFC 6052's own example for a /64, where the embedded octets straddle
    /// the reserved octet 8.
    #[test]
    fn recovers_a_shorter_prefix_across_the_reserved_octet() {
        // 2001:db8:122:344::/64 with 192.0.0.170 (c0 00 00 aa) at octets
        // 9..12, i.e. straight after the reserved octet 8.
        let synthesized: Ipv6Addr = "2001:db8:122:344:c0:0:aa00:0".parse().unwrap();
        let nat64 = extract_nat64(synthesized).expect("should be recognised");
        assert_eq!(nat64.prefix_len, 64);
        assert_eq!(
            nat64.prefix,
            "2001:db8:122:344::".parse::<Ipv6Addr>().unwrap()
        );
    }

    /// A plain AAAA that merely happens to exist is not a NAT64 answer.
    #[test]
    fn ignores_an_address_with_no_embedded_well_known_ipv4() {
        let ordinary: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert!(extract_nat64(ordinary).is_none());
    }

    #[test]
    fn truncates_to_the_prefix() {
        let addr: Ipv6Addr = "64:ff9b::c000:aa".parse().unwrap();
        assert_eq!(
            truncate(&addr, 96),
            "64:ff9b::".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            truncate(&addr, 32),
            "64:ff9b::".parse::<Ipv6Addr>().unwrap()
        );
    }
}
