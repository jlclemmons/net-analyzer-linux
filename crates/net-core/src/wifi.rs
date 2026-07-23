//! WiFi state via the NetworkManager D-Bus API (system bus).

use std::collections::HashMap;
use std::time::Duration;

use zbus::proxy;
use zbus::zvariant::OwnedObjectPath;
use zbus::Connection;

const NM_DEVICE_TYPE_WIFI: u32 = 2;

/// How long to give an actively-requested scan to complete before reading
/// results. NetworkManager's own scan cache otherwise only fills in over
/// several refreshes, off its own background timer.
const SCAN_SETTLE_TIME: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct WifiInfo {
    pub connected_ssid: Option<String>,
    /// One entry per SSID, each carrying every band/radio it was seen
    /// broadcasting on — routers with multi-band or mesh radios otherwise
    /// show up as several unrelated-looking scan hits for the same network.
    pub networks: Vec<WifiNetwork>,
}

#[derive(Debug, Clone)]
pub struct WifiNetwork {
    pub ssid: String,
    pub security: String,
    pub bands: Vec<Band>,
}

#[derive(Debug, Clone)]
pub struct Band {
    pub bssid: String,
    pub frequency: u32,
    pub strength: u8,
    pub vendor: crate::vendor::Vendor,
}

impl Band {
    /// Buckets a channel frequency into its Wi-Fi band rather than showing
    /// the raw (and less meaningful to most people) MHz figure.
    pub fn label(&self) -> String {
        match self.frequency {
            2400..=2500 => "2.4 GHz".to_string(),
            5000..=5895 => "5 GHz".to_string(),
            5925..=7125 => "6 GHz".to_string(),
            f => format!("{f} MHz"),
        }
    }

    /// Converts the channel's center frequency to its Wi-Fi channel number,
    /// per the standard IEEE 802.11 channel plans for each band. `None` for
    /// a frequency outside all three plans.
    pub fn channel(&self) -> Option<u32> {
        let f = self.frequency;
        if f == 2484 {
            Some(14)
        } else if (2412..=2472).contains(&f) {
            Some((f - 2407) / 5)
        } else if (5000..=5895).contains(&f) {
            Some((f - 5000) / 5)
        } else if (5950..=7125).contains(&f) {
            Some((f - 5950) / 5)
        } else {
            None
        }
    }
}

struct ScanHit {
    ssid: String,
    bssid: String,
    strength: u8,
    frequency: u32,
    security: String,
}

#[proxy(
    interface = "org.freedesktop.NetworkManager",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager"
)]
trait NetworkManager {
    fn get_devices(&self) -> zbus::Result<Vec<OwnedObjectPath>>;
}

#[proxy(
    interface = "org.freedesktop.NetworkManager.Device",
    default_service = "org.freedesktop.NetworkManager"
)]
trait Device {
    #[zbus(property, name = "DeviceType")]
    fn device_type(&self) -> zbus::Result<u32>;
}

#[proxy(
    interface = "org.freedesktop.NetworkManager.Device.Wireless",
    default_service = "org.freedesktop.NetworkManager"
)]
trait Wireless {
    fn get_access_points(&self) -> zbus::Result<Vec<OwnedObjectPath>>;

    fn request_scan(&self, options: HashMap<&str, zbus::zvariant::Value<'_>>) -> zbus::Result<()>;

    #[zbus(property, name = "ActiveAccessPoint")]
    fn active_access_point(&self) -> zbus::Result<OwnedObjectPath>;
}

#[proxy(
    interface = "org.freedesktop.NetworkManager.AccessPoint",
    default_service = "org.freedesktop.NetworkManager"
)]
trait AccessPointDbus {
    #[zbus(property, name = "Ssid")]
    fn ssid(&self) -> zbus::Result<Vec<u8>>;

    #[zbus(property, name = "HwAddress")]
    fn hw_address(&self) -> zbus::Result<String>;

    #[zbus(property, name = "Strength")]
    fn strength(&self) -> zbus::Result<u8>;

    #[zbus(property, name = "Frequency")]
    fn frequency(&self) -> zbus::Result<u32>;

    #[zbus(property, name = "WpaFlags")]
    fn wpa_flags(&self) -> zbus::Result<u32>;

    #[zbus(property, name = "RsnFlags")]
    fn rsn_flags(&self) -> zbus::Result<u32>;
}

pub async fn fetch() -> anyhow::Result<WifiInfo> {
    let conn = Connection::system().await?;
    let nm = NetworkManagerProxy::new(&conn).await?;
    let devices = nm.get_devices().await?;

    let mut wireless_devices = Vec::new();
    for path in devices {
        let device = DeviceProxy::builder(&conn)
            .path(path.clone())?
            .build()
            .await?;
        if device.device_type().await.unwrap_or(0) != NM_DEVICE_TYPE_WIFI {
            continue;
        }

        wireless_devices.push(
            WirelessProxy::builder(&conn)
                .path(path.clone())?
                .build()
                .await?,
        );
    }

    // Kick an active scan on every WiFi radio rather than just reading
    // whatever NetworkManager already had cached — otherwise results only
    // fill in gradually across several refreshes, off NM's own background
    // scan timer. It rate-limits repeat requests (errors if called too soon
    // after a previous scan); that's fine, we just fall back to the cache.
    for wireless in &wireless_devices {
        let _ = wireless.request_scan(HashMap::new()).await;
    }
    if !wireless_devices.is_empty() {
        tokio::time::sleep(SCAN_SETTLE_TIME).await;
    }

    let mut hits = Vec::new();
    let mut seen_bssids = std::collections::HashSet::new();
    let mut connected_ssid = None;

    // Phones commonly expose several NetworkManager "wifi" devices backed
    // by the *same* physical radio (wlan0 for the station link, plus
    // AP/P2P-mode virtual interfaces like ap0/wlan1) — each one reports the
    // same scan results, so naively concatenating hits from every device
    // double- or triple-counts every physical access point. A BSSID
    // uniquely identifies the physical radio on the AP side, so dedupe on
    // that regardless of which local device happened to report it.
    for wireless in &wireless_devices {
        if let Ok(active) = wireless.active_access_point().await {
            if active.as_str() != "/" {
                if let Ok(hit) = read_access_point(&conn, &active).await {
                    connected_ssid = Some(hit.ssid.clone());
                }
            }
        }

        for ap_path in wireless.get_access_points().await.unwrap_or_default() {
            if let Ok(hit) = read_access_point(&conn, &ap_path).await {
                if seen_bssids.insert(hit.bssid.clone()) {
                    hits.push(hit);
                }
            }
        }
    }

    Ok(WifiInfo {
        connected_ssid,
        networks: group_by_ssid(hits),
    })
}

/// Groups raw per-radio scan hits by SSID. Hidden networks (empty SSID) are
/// deliberately left ungrouped-by-identity — they'd otherwise get merged
/// together under one fake "(hidden)" entry even if they're different
/// physical networks, which would be actively misleading.
fn group_by_ssid(hits: Vec<ScanHit>) -> Vec<WifiNetwork> {
    let mut order: Vec<String> = Vec::new();
    let mut by_ssid: HashMap<String, WifiNetwork> = HashMap::new();
    let mut hidden: Vec<WifiNetwork> = Vec::new();

    for hit in hits {
        let band = Band {
            vendor: crate::vendor::lookup(&hit.bssid),
            bssid: hit.bssid.clone(),
            frequency: hit.frequency,
            strength: hit.strength,
        };

        if hit.ssid.is_empty() {
            hidden.push(WifiNetwork {
                ssid: String::new(),
                security: hit.security,
                bands: vec![band],
            });
            continue;
        }

        by_ssid
            .entry(hit.ssid.clone())
            .or_insert_with(|| {
                order.push(hit.ssid.clone());
                WifiNetwork {
                    ssid: hit.ssid,
                    security: hit.security,
                    bands: Vec::new(),
                }
            })
            .bands
            .push(band);
    }

    let mut networks: Vec<WifiNetwork> = order
        .into_iter()
        .filter_map(|ssid| by_ssid.remove(&ssid))
        .chain(hidden)
        .collect();

    for network in &mut networks {
        network.bands.sort_by(|a, b| b.strength.cmp(&a.strength));
    }
    networks.sort_by_key(|n| std::cmp::Reverse(n.bands.first().map(|b| b.strength).unwrap_or(0)));

    networks
}

async fn read_access_point(conn: &Connection, path: &OwnedObjectPath) -> anyhow::Result<ScanHit> {
    let ap = AccessPointDbusProxy::builder(conn)
        .path(path.clone())?
        .build()
        .await?;

    let ssid_bytes = ap.ssid().await.unwrap_or_default();
    let ssid = String::from_utf8_lossy(&ssid_bytes).into_owned();
    let bssid = ap.hw_address().await.unwrap_or_default();
    let strength = ap.strength().await.unwrap_or(0);
    let frequency = ap.frequency().await.unwrap_or(0);
    let wpa = ap.wpa_flags().await.unwrap_or(0);
    let rsn = ap.rsn_flags().await.unwrap_or(0);

    let security = if rsn != 0 {
        "WPA2/WPA3".to_string()
    } else if wpa != 0 {
        "WPA".to_string()
    } else {
        "Open".to_string()
    };

    Ok(ScanHit {
        ssid,
        bssid,
        strength,
        frequency,
        security,
    })
}
