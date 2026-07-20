//! MAC OUI → vendor name lookup, using an embedded, offline copy of
//! Wireshark's `manuf` database. It's more current and more complete than a
//! raw IEEE OUI dump — it also captures name changes/rebrands and the
//! sub-divided blocks IEEE registrants hand out to smaller manufacturers —
//! which is what "Wireshark resolves this vendor but a plain IEEE snapshot
//! doesn't" usually comes down to. Embedded at compile time, so lookups
//! still work without a network connection.
//!
//! To refresh: re-download `https://www.wireshark.org/download/automated/data/manuf`
//! over `assets/manuf.txt`. Per that file's own header, it's regenerated
//! weekly — don't fetch it more often than that.

use std::sync::OnceLock;

use rangemap::RangeInclusiveMap;

const MANUF_TXT: &str = include_str!("../assets/manuf.txt");

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Vendor {
    Known(String),
    /// The U/L bit is set, so this address was never globally assigned —
    /// routers commonly synthesize addresses like this per-SSID for
    /// guest/IoT networks and (on WiFi 7) MLO virtual links. There's no
    /// vendor to find here; this isn't a lookup failure.
    LocallyAdministered,
    /// A real, globally-administered OUI that just isn't in our offline
    /// snapshot of the manuf database — a genuine data gap, distinct from
    /// `LocallyAdministered`.
    Unknown,
}

impl Vendor {
    pub fn label(&self) -> &str {
        match self {
            Vendor::Known(name) => name,
            Vendor::LocallyAdministered => "locally administered",
            Vendor::Unknown => "unknown",
        }
    }
}

static DB: OnceLock<RangeInclusiveMap<u64, String>> = OnceLock::new();

fn db() -> &'static RangeInclusiveMap<u64, String> {
    DB.get_or_init(parse_manuf)
}

fn parse_manuf() -> RangeInclusiveMap<u64, String> {
    let mut map = RangeInclusiveMap::new();

    for line in MANUF_TXT.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let mut fields = line.split('\t').map(str::trim);
        let (Some(oui_field), Some(short_name), Some(long_name)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let name = if long_name.is_empty() {
            short_name
        } else {
            long_name
        };
        if name.is_empty() {
            continue;
        }

        if let Some((start, end)) = parse_oui_range(oui_field) {
            map.insert(start..=end, name.to_string());
        }
    }

    map
}

/// Parses a `manuf` OUI field — e.g. `58:04:4F` (an implicit /24) or
/// `00:1B:C5:00:00/36` (an explicit sub-block, with just enough octets
/// shown to cover the mask) — into an inclusive range over the full 48-bit
/// address space.
fn parse_oui_range(field: &str) -> Option<(u64, u64)> {
    let (addr, mask) = match field.split_once('/') {
        Some((addr, mask)) => (addr, mask.parse::<u32>().ok()?),
        None => (field, 24),
    };
    if mask == 0 || mask > 48 {
        return None;
    }

    let mut value: u64 = 0;
    let mut octets: u32 = 0;
    for part in addr.split(':') {
        value = (value << 8) | u64::from(u8::from_str_radix(part, 16).ok()?);
        octets += 1;
    }
    if octets == 0 || octets > 6 {
        return None;
    }

    let shown_bits = octets * 8;
    let start = value << (48 - shown_bits);
    let end = start | ((1u64 << (48 - mask)) - 1);
    Some((start, end))
}

/// Resolves a MAC address (e.g. a WiFi BSSID) to its vendor.
pub fn lookup(mac: &str) -> Vendor {
    if is_locally_administered(mac) {
        return Vendor::LocallyAdministered;
    }

    let Some(value) = mac_to_u64(mac) else {
        return Vendor::Unknown;
    };
    match db().get(&value) {
        Some(name) => Vendor::Known(name.clone()),
        None => Vendor::Unknown,
    }
}

fn mac_to_u64(mac: &str) -> Option<u64> {
    let mut value: u64 = 0;
    let mut octets = 0;
    for part in mac.split(':') {
        value = (value << 8) | u64::from(u8::from_str_radix(part, 16).ok()?);
        octets += 1;
    }
    (octets == 6).then_some(value)
}

/// Checks the U/L (universal/local) bit — the second-least-significant bit
/// of the first octet — which marks an address as locally administered
/// rather than assigned from a manufacturer's registered OUI block.
fn is_locally_administered(mac: &str) -> bool {
    mac.split(':')
        .next()
        .and_then(|octet| u8::from_str_radix(octet, 16).ok())
        .is_some_and(|b| b & 0x02 != 0)
}
