pub mod cellular;
pub mod dns;
pub mod iface;
pub mod internet;
pub mod lan;
pub mod ping;
pub mod portscan;
pub mod speedtest;
pub mod traceroute;
pub mod vendor;
pub mod wifi;

use std::fmt;
use std::net::IpAddr;

/// Normalises an address string to its RFC 5952 canonical form: lowercase
/// hex, with the longest run of zero groups compressed.
///
/// Our sources disagree about formatting — oFono hands back
/// `FD00:976A:0000:0000:0000:0000:0000:0009` while NetworkManager and `ip`
/// use lowercase — so every address is put through here on the way in, and
/// the UI never has to care where a given string came from.
///
/// Anything that isn't an IP address (a hostname, a `*` from traceroute) is
/// returned untouched.
pub fn canonical_ip(text: &str) -> String {
    match text.parse::<IpAddr>() {
        Ok(addr) => addr.to_string(),
        Err(_) => text.to_string(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IpVersion {
    #[default]
    V4,
    V6,
}

impl IpVersion {
    pub fn matches(&self, ip: &IpAddr) -> bool {
        match self {
            IpVersion::V4 => ip.is_ipv4(),
            IpVersion::V6 => ip.is_ipv6(),
        }
    }
}

impl fmt::Display for IpVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            IpVersion::V4 => "IPv4",
            IpVersion::V6 => "IPv6",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::canonical_ip;

    /// oFono's actual output for the FLX1s' cellular DNS servers: uppercase
    /// and fully expanded.
    #[test]
    fn lowercases_and_compresses_ofono_style_addresses() {
        assert_eq!(
            canonical_ip("FD00:976A:0000:0000:0000:0000:0000:0009"),
            "fd00:976a::9"
        );
        assert_eq!(
            canonical_ip("2001:0DB8:9B62:65D6:5541:97CE:5256:3BC7"),
            "2001:db8:9b62:65d6:5541:97ce:5256:3bc7"
        );
    }

    #[test]
    fn leaves_already_canonical_addresses_alone() {
        assert_eq!(canonical_ip("fd00:976a::9"), "fd00:976a::9");
        assert_eq!(canonical_ip("192.168.1.1"), "192.168.1.1");
    }

    /// Hostnames and traceroute's `*` must survive untouched — this runs over
    /// every address-shaped string, not just ones known to be addresses.
    #[test]
    fn passes_through_non_addresses() {
        assert_eq!(canonical_ip("Example.COM"), "Example.COM");
        assert_eq!(canonical_ip("*"), "*");
        assert_eq!(canonical_ip(""), "");
    }
}
