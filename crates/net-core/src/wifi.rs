//! WiFi state via the NetworkManager D-Bus API (system bus).

use zbus::proxy;
use zbus::zvariant::OwnedObjectPath;
use zbus::Connection;

const NM_DEVICE_TYPE_WIFI: u32 = 2;

#[derive(Debug, Clone)]
pub struct WifiInfo {
    pub connected_ssid: Option<String>,
    pub access_points: Vec<AccessPoint>,
}

#[derive(Debug, Clone)]
pub struct AccessPoint {
    pub ssid: String,
    pub strength: u8,
    pub frequency: u32,
    pub security: String,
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

    let mut access_points = Vec::new();
    let mut connected_ssid = None;

    for path in devices {
        let device = DeviceProxy::builder(&conn)
            .path(path.clone())?
            .build()
            .await?;
        if device.device_type().await.unwrap_or(0) != NM_DEVICE_TYPE_WIFI {
            continue;
        }

        let wireless = WirelessProxy::builder(&conn)
            .path(path.clone())?
            .build()
            .await?;

        if let Ok(active) = wireless.active_access_point().await {
            if active.as_str() != "/" {
                if let Ok(ap) = read_access_point(&conn, &active).await {
                    connected_ssid = Some(ap.ssid.clone());
                }
            }
        }

        for ap_path in wireless.get_access_points().await.unwrap_or_default() {
            if let Ok(ap) = read_access_point(&conn, &ap_path).await {
                access_points.push(ap);
            }
        }
    }

    access_points.sort_by(|a, b| b.strength.cmp(&a.strength));
    access_points.dedup_by(|a, b| a.ssid == b.ssid);

    Ok(WifiInfo {
        connected_ssid,
        access_points,
    })
}

async fn read_access_point(
    conn: &Connection,
    path: &OwnedObjectPath,
) -> anyhow::Result<AccessPoint> {
    let ap = AccessPointDbusProxy::builder(conn)
        .path(path.clone())?
        .build()
        .await?;

    let ssid_bytes = ap.ssid().await.unwrap_or_default();
    let ssid = String::from_utf8_lossy(&ssid_bytes).into_owned();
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

    Ok(AccessPoint {
        ssid,
        strength,
        frequency,
        security,
    })
}
