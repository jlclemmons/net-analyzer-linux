//! Cellular modem/network state via oFono's D-Bus API (system bus).

use std::collections::HashMap;

use zbus::proxy;
use zbus::zvariant::{OwnedObjectPath, OwnedValue};
use zbus::Connection;

#[derive(Debug, Clone, Default)]
pub struct CellularInfo {
    pub modem: Option<String>,
    pub network: Option<CellularNetwork>,
}

#[derive(Debug, Clone)]
pub struct CellularNetwork {
    pub status: String,
    pub operator: String,
    pub technology: String,
    pub strength: u8,
}

#[proxy(
    interface = "org.ofono.Manager",
    default_service = "org.ofono",
    default_path = "/"
)]
trait Manager {
    fn get_modems(&self) -> zbus::Result<Vec<(OwnedObjectPath, HashMap<String, OwnedValue>)>>;
}

#[proxy(interface = "org.ofono.NetworkRegistration", default_service = "org.ofono")]
trait NetworkRegistration {
    fn get_properties(&self) -> zbus::Result<HashMap<String, OwnedValue>>;
}

pub async fn fetch() -> anyhow::Result<CellularInfo> {
    let conn = Connection::system().await?;
    let manager = ManagerProxy::new(&conn).await?;
    let modems = manager.get_modems().await?;

    let Some((path, props)) = modems.into_iter().next() else {
        return Ok(CellularInfo::default());
    };

    let modem = Some(prop_string(&props, "Name")).filter(|s| !s.is_empty());

    let netreg = NetworkRegistrationProxy::builder(&conn)
        .path(path)?
        .build()
        .await?;

    let network = match netreg.get_properties().await {
        Ok(props) => Some(CellularNetwork {
            status: prop_string(&props, "Status"),
            operator: prop_string(&props, "Name"),
            technology: prop_string(&props, "Technology"),
            strength: prop_u8(&props, "Strength"),
        }),
        Err(_) => None,
    };

    Ok(CellularInfo { modem, network })
}

fn prop_string(props: &HashMap<String, OwnedValue>, key: &str) -> String {
    props
        .get(key)
        .and_then(|v| String::try_from(v.clone()).ok())
        .unwrap_or_default()
}

fn prop_u8(props: &HashMap<String, OwnedValue>, key: &str) -> u8 {
    props
        .get(key)
        .and_then(|v| u8::try_from(v.clone()).ok())
        .unwrap_or(0)
}
