//! Cellular modem/network state via oFono's D-Bus API (system bus).
//!
//! oFono splits a modem's state across a dozen-odd interfaces, and which of
//! them exist varies by hardware and by current state (a modem with no SIM
//! has no `SimManager`, one that isn't attached has no usable
//! `ConnectionManager`). Rather than querying each one blindly and treating
//! the resulting errors as failures, this reads the modem's own `Interfaces`
//! property and only asks for what it advertises. Every section is therefore
//! `Option`al and a missing one is a normal outcome, not an error.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use zbus::proxy;
use zbus::zvariant::{OwnedObjectPath, OwnedValue};
use zbus::Connection;

#[derive(Debug, Clone, Default)]
pub struct CellularInfo {
    pub modem: Option<Modem>,
    pub network: Option<CellularNetwork>,
    pub sim: Option<SimInfo>,
    pub connection: Option<ConnectionInfo>,
    pub radio: Option<RadioInfo>,
    pub ims: Option<ImsInfo>,
    pub network_time: Option<NetworkTime>,
    pub contexts: Vec<Context>,
}

#[derive(Debug, Clone, Default)]
pub struct Modem {
    /// oFono's `Name`, which is frequently empty on binder/RIL modems.
    pub name: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    /// Firmware/baseband revision, e.g. `MOLY.NR15.R3.MP.V189`.
    pub revision: Option<String>,
    /// When that firmware was built, e.g. `2025/11/06 19:44`. oFono drops
    /// this; it comes from `AT+CGMR` and so is only available on a modem
    /// exposing FuriLabs' AT interface. Kept verbatim — the format is the
    /// modem's own and varies by vendor.
    pub firmware_date: Option<String>,
    /// IMEI.
    pub serial: Option<String>,
    pub software_version: Option<String>,
    pub online: bool,
    pub powered: bool,
    /// oFono's object path, e.g. `/ril_0`.
    pub path: String,
    /// The host SoC, as `vendor,model` from the device tree — only populated
    /// for RIL/binder modems, where the modem *is* a subsystem of the SoC and
    /// so this genuinely identifies it. Left `None` for anything attached
    /// externally (a USB dongle), where the host's SoC says nothing about the
    /// modem.
    pub platform: Option<String>,
}

impl Modem {
    /// Best available human-readable name for the modem.
    ///
    /// RIL/binder modems leave `Name`, `Model` and `Manufacturer` all empty —
    /// MediaTek's firmware answers the AT identity commands with the literal
    /// placeholders `MTK1`/`MTK2` — so the SoC model is used instead. The
    /// firmware revision is deliberately *not* a fallback: a version string
    /// makes a poor title, and it's shown as its own field regardless.
    pub fn display_name(&self) -> Option<&str> {
        [&self.name, &self.model, &self.manufacturer]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .find(|s| !s.is_empty())
            .or_else(|| self.platform_model())
    }

    /// Just the model half of [`Self::platform`] — `MT6877` out of
    /// `mediatek,MT6877`.
    pub fn platform_model(&self) -> Option<&str> {
        self.platform
            .as_deref()
            .and_then(|p| p.split_once(',').map(|(_, model)| model))
            .filter(|model| !model.is_empty())
    }

    /// The vendor half — `mediatek` out of `mediatek,MT6877`.
    pub fn platform_vendor(&self) -> Option<&str> {
        self.platform
            .as_deref()
            .and_then(|p| p.split_once(',').map(|(vendor, _)| vendor))
            .filter(|vendor| !vendor.is_empty())
    }
}

/// Firmware identity cannot change while the modem is up, and each query is a
/// real AT round-trip to the modem rather than a daemon property read. With
/// the page auto-refreshing every few seconds, asking every time would mean
/// continuously talking to the modem for a value that never changes — so it's
/// asked once per modem and reused.
///
/// Failures are cached too: the query is already gated on the interface
/// existing, so a failure means the modem didn't answer, and retrying that
/// every few seconds is precisely what shouldn't happen. Restarting the app
/// re-asks.
static FIRMWARE_DATE_CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();

/// Asks the modem when its firmware was built.
///
/// Wrapped in its own timeout: this is the one call here that goes out to the
/// modem rather than reading daemon state, and a wedged modem must not stall
/// the whole Cellular page. Any failure is `None` — the date is a nicety, and
/// nothing else on the page depends on it.
async fn firmware_build_date(conn: &Connection, path: &OwnedObjectPath) -> Option<String> {
    let cache = FIRMWARE_DATE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = path.to_string();

    if let Ok(cached) = cache.lock() {
        if let Some(date) = cached.get(&key) {
            return date.clone();
        }
    }

    let date = query_firmware_build_date(conn, path).await;

    if let Ok(mut cached) = cache.lock() {
        cached.insert(key, date.clone());
    }
    date
}

async fn query_firmware_build_date(conn: &Connection, path: &OwnedObjectPath) -> Option<String> {
    let proxy = FuriLabsAtProxy::builder(conn)
        .path(path.clone())
        .ok()?
        .build()
        .await
        .ok()?;

    let response = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        proxy.send_command("AT+CGMR"),
    )
    .await
    .ok()?
    .ok()?;

    parse_cgmr_date(&response)
}

/// Pulls the build date out of an `AT+CGMR` reply.
///
/// The reply looks like `\r\n+CGMR: MOLY.NR15.R3.MP.V189, 2025/11/06 19:44\r\nOK\r\n`,
/// though the `+CGMR:` prefix is optional (bare `ATI`-style replies omit it)
/// and plenty of modems return a revision with no date at all — hence
/// `Option`. Only the part after the first comma is taken; the revision
/// itself already comes from oFono.
fn parse_cgmr_date(response: &str) -> Option<String> {
    let line = response
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && *line != "OK")?;

    let payload = line.strip_prefix("+CGMR:").unwrap_or(line);
    let (_, date) = payload.split_once(',')?;

    let date = date.trim();
    (!date.is_empty()).then(|| date.to_string())
}

/// Reads the SoC's `vendor,model` from the device tree.
///
/// A device tree's `compatible` is a NUL-separated list ordered most-specific
/// first — `furilabs,flx1s` then `mediatek,MT6877` — so the *last* entry is
/// the SoC rather than the board. Absent on x86, which is the desired
/// outcome: there is no SoC-integrated modem to describe there.
fn soc_compatible() -> Option<String> {
    static SOC: OnceLock<Option<String>> = OnceLock::new();
    SOC.get_or_init(|| {
        let raw = std::fs::read_to_string("/proc/device-tree/compatible").ok()?;
        raw.split('\0')
            .rfind(|entry| !entry.trim().is_empty())
            .map(|entry| entry.trim().to_string())
    })
    .clone()
}

#[derive(Debug, Clone)]
pub struct CellularNetwork {
    pub status: String,
    pub operator: String,
    pub technology: String,
    pub strength: u8,
    /// Registration mode: `auto`, `auto-only` or `manual`.
    pub mode: Option<String>,
    /// MCC/MNC of the network currently serving us — not necessarily the
    /// SIM's home network, see [`CellularInfo::is_roaming`].
    pub mcc: Option<String>,
    pub mnc: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SimInfo {
    pub present: bool,
    /// ICCID — sensitive, don't display unmasked by default.
    pub iccid: Option<String>,
    /// IMSI — sensitive, don't display unmasked by default.
    pub imsi: Option<String>,
    /// The subscriber's own number(s), as programmed onto the SIM. Often
    /// empty; carriers are inconsistent about writing this field.
    pub numbers: Vec<String>,
    /// MCC/MNC of the SIM's *home* network.
    pub mcc: Option<String>,
    pub mnc: Option<String>,
    /// `none` when the SIM is unlocked, otherwise the pin type required.
    pub pin_required: Option<String>,
    pub locked_pins: Vec<String>,
    pub card_slot_count: Option<u32>,
    pub active_card_slot: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    /// Attached to the packet-switched network (i.e. data is possible).
    pub attached: bool,
    pub roaming_allowed: bool,
    pub powered: bool,
    pub suspended: bool,
}

#[derive(Debug, Clone)]
pub struct RadioInfo {
    pub preference: Option<String>,
    pub available: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ImsInfo {
    pub registered: bool,
    pub registration: Option<String>,
    /// IMS voice capability — i.e. VoLTE/VoNR.
    pub voice_capable: bool,
    /// SMS-over-IMS capability.
    pub sms_capable: bool,
}

/// The last NITZ (network identity and time zone) update the operator sent.
///
/// Networks push these rarely — hours or days apart — so [`Self::utc`] is a
/// *historical* snapshot, not the current time, and displaying it raw shows a
/// timestamp that can be a day stale. [`Self::current_utc`] advances it by the
/// time elapsed since it arrived, which is what a clock display wants.
#[derive(Debug, Clone)]
pub struct NetworkTime {
    /// Seconds since the Unix epoch, as reported by the network *at the
    /// moment the update was received*.
    pub utc: Option<i64>,
    /// Offset from UTC in seconds.
    pub timezone: Option<i32>,
    /// Daylight-saving adjustment in hours.
    pub dst: Option<u32>,
    /// Value of the monotonic clock when oFono received the update.
    pub received: Option<i64>,
    /// How long ago the update arrived, in seconds. Derived by comparing
    /// [`Self::received`] against the monotonic clock at fetch time — the
    /// monotonic clock is used deliberately, since the whole point is to stay
    /// correct even when the system's wall clock is wrong.
    pub age_secs: Option<i64>,
}

impl NetworkTime {
    /// The network's clock *now*: the reported stamp advanced by however long
    /// ago it was reported.
    pub fn current_utc(&self) -> Option<i64> {
        Some(self.utc? + self.age_secs?)
    }
}

/// One packet-data context (an APN definition plus, when active, the
/// addressing the network actually handed out for it).
#[derive(Debug, Clone)]
pub struct Context {
    pub name: String,
    /// `internet`, `mms`, `ims`, …
    pub kind: String,
    pub apn: String,
    pub protocol: String,
    pub active: bool,
    pub auth_method: Option<String>,
    pub username: Option<String>,
    /// MMSC URL — only meaningful on an `mms` context.
    pub message_center: Option<String>,
    pub message_proxy: Option<String>,
    pub ipv4: Option<ContextSettings>,
    pub ipv6: Option<ContextSettings>,
}

#[derive(Debug, Clone, Default)]
pub struct ContextSettings {
    /// Kernel interface the context is bound to, e.g. `ccmni1`.
    pub interface: Option<String>,
    pub method: Option<String>,
    pub address: Option<String>,
    pub netmask: Option<String>,
    pub prefix_length: Option<u8>,
    pub gateway: Option<String>,
    pub dns: Vec<String>,
}

impl ContextSettings {
    fn is_empty(&self) -> bool {
        self.interface.is_none() && self.address.is_none() && self.dns.is_empty()
    }
}

impl CellularInfo {
    /// True when the serving network's MCC/MNC differs from the SIM's home
    /// MCC/MNC. This is deliberately independent of oFono's `Status` field:
    /// on an MVNO the modem registers on a partner network and still reports
    /// `registered` rather than `roaming`, so the PLMN comparison is the only
    /// thing that reveals whose towers you're actually on. `None` when either
    /// side's PLMN is unknown.
    pub fn is_roaming(&self) -> Option<bool> {
        let net = self.network.as_ref()?;
        let sim = self.sim.as_ref()?;
        let (net_mcc, net_mnc) = (net.mcc.as_ref()?, net.mnc.as_ref()?);
        let (sim_mcc, sim_mnc) = (sim.mcc.as_ref()?, sim.mnc.as_ref()?);
        Some(net_mcc != sim_mcc || net_mnc != sim_mnc)
    }
}

#[proxy(
    interface = "org.ofono.Manager",
    default_service = "org.ofono",
    default_path = "/"
)]
trait Manager {
    fn get_modems(&self) -> zbus::Result<Vec<(OwnedObjectPath, HashMap<String, OwnedValue>)>>;
}

#[proxy(
    interface = "org.ofono.NetworkRegistration",
    default_service = "org.ofono"
)]
trait NetworkRegistration {
    fn get_properties(&self) -> zbus::Result<HashMap<String, OwnedValue>>;
}

#[proxy(interface = "org.ofono.SimManager", default_service = "org.ofono")]
trait SimManager {
    fn get_properties(&self) -> zbus::Result<HashMap<String, OwnedValue>>;
}

#[proxy(
    interface = "org.ofono.ConnectionManager",
    default_service = "org.ofono"
)]
trait ConnectionManager {
    fn get_properties(&self) -> zbus::Result<HashMap<String, OwnedValue>>;
    fn get_contexts(&self) -> zbus::Result<Vec<(OwnedObjectPath, HashMap<String, OwnedValue>)>>;
}

#[proxy(interface = "org.ofono.RadioSettings", default_service = "org.ofono")]
trait RadioSettings {
    fn get_properties(&self) -> zbus::Result<HashMap<String, OwnedValue>>;
}

#[proxy(
    interface = "org.ofono.IpMultimediaSystem",
    default_service = "org.ofono"
)]
trait IpMultimediaSystem {
    fn get_properties(&self) -> zbus::Result<HashMap<String, OwnedValue>>;
}

/// FuriLabs' extension for issuing raw AT commands. Not part of upstream
/// oFono, so everything using it must be gated on the modem advertising it.
#[proxy(interface = "org.ofono.FuriLabs.AT", default_service = "org.ofono")]
trait FuriLabsAt {
    fn send_command(&self, command: &str) -> zbus::Result<String>;
}

#[proxy(interface = "org.ofono.NetworkTime", default_service = "org.ofono")]
trait NetworkTimeIface {
    fn get_network_time(&self) -> zbus::Result<HashMap<String, OwnedValue>>;
}

pub async fn fetch() -> anyhow::Result<CellularInfo> {
    let conn = Connection::system().await?;

    // No oFono service — no modem hardware, or the daemon just isn't
    // running — is a completely normal outcome on a device with no
    // cellular radio, not a failure. Treat it the same as "found zero
    // modems" instead of surfacing a raw D-Bus error to the UI.
    let Ok(manager) = ManagerProxy::new(&conn).await else {
        return Ok(CellularInfo::default());
    };
    let Ok(modems) = manager.get_modems().await else {
        return Ok(CellularInfo::default());
    };

    let Some((path, props)) = modems.into_iter().next() else {
        return Ok(CellularInfo::default());
    };

    let interfaces = prop_strings(&props, "Interfaces");
    let has = |iface: &str| interfaces.iter().any(|i| i == iface);

    let firmware_date = if has("org.ofono.FuriLabs.AT") {
        firmware_build_date(&conn, &path).await
    } else {
        None
    };

    let modem = Some(Modem {
        name: opt_string(&props, "Name"),
        manufacturer: opt_string(&props, "Manufacturer"),
        model: opt_string(&props, "Model"),
        revision: opt_string(&props, "Revision"),
        firmware_date,
        serial: opt_string(&props, "Serial"),
        software_version: opt_string(&props, "SoftwareVersionNumber"),
        online: prop_bool(&props, "Online"),
        powered: prop_bool(&props, "Powered"),
        path: path.to_string(),
        // Gated on the RIL/binder path: for an externally attached modem the
        // host's SoC would be a misleading thing to label it with.
        platform: path
            .as_str()
            .starts_with("/ril")
            .then(soc_compatible)
            .flatten(),
    });

    let mut info = CellularInfo {
        modem,
        ..Default::default()
    };

    if has("org.ofono.NetworkRegistration") {
        if let Ok(proxy) = NetworkRegistrationProxy::builder(&conn)
            .path(path.clone())?
            .build()
            .await
        {
            if let Ok(props) = proxy.get_properties().await {
                info.network = Some(CellularNetwork {
                    status: prop_string(&props, "Status"),
                    operator: prop_string(&props, "Name"),
                    technology: prop_string(&props, "Technology"),
                    strength: prop_u8(&props, "Strength"),
                    mode: opt_string(&props, "Mode"),
                    mcc: opt_string(&props, "MobileCountryCode"),
                    mnc: opt_string(&props, "MobileNetworkCode"),
                });
            }
        }
    }

    if has("org.ofono.SimManager") {
        if let Ok(proxy) = SimManagerProxy::builder(&conn)
            .path(path.clone())?
            .build()
            .await
        {
            if let Ok(props) = proxy.get_properties().await {
                info.sim = Some(SimInfo {
                    present: prop_bool(&props, "Present"),
                    iccid: opt_string(&props, "CardIdentifier"),
                    imsi: opt_string(&props, "SubscriberIdentity"),
                    numbers: prop_strings(&props, "SubscriberNumbers"),
                    mcc: opt_string(&props, "MobileCountryCode"),
                    mnc: opt_string(&props, "MobileNetworkCode"),
                    pin_required: opt_string(&props, "PinRequired"),
                    locked_pins: prop_strings(&props, "LockedPins"),
                    card_slot_count: opt_u32(&props, "CardSlotCount"),
                    active_card_slot: opt_u32(&props, "ActiveCardSlot"),
                });
            }
        }
    }

    if has("org.ofono.ConnectionManager") {
        if let Ok(proxy) = ConnectionManagerProxy::builder(&conn)
            .path(path.clone())?
            .build()
            .await
        {
            if let Ok(props) = proxy.get_properties().await {
                info.connection = Some(ConnectionInfo {
                    attached: prop_bool(&props, "Attached"),
                    roaming_allowed: prop_bool(&props, "RoamingAllowed"),
                    powered: prop_bool(&props, "Powered"),
                    suspended: prop_bool(&props, "Suspended"),
                });
            }
            if let Ok(contexts) = proxy.get_contexts().await {
                info.contexts = contexts
                    .into_iter()
                    .map(|(_, props)| parse_context(&props))
                    .collect();
            }
        }
    }

    if has("org.ofono.RadioSettings") {
        if let Ok(proxy) = RadioSettingsProxy::builder(&conn)
            .path(path.clone())?
            .build()
            .await
        {
            if let Ok(props) = proxy.get_properties().await {
                info.radio = Some(RadioInfo {
                    preference: opt_string(&props, "TechnologyPreference"),
                    available: prop_strings(&props, "AvailableTechnologies"),
                });
            }
        }
    }

    if has("org.ofono.IpMultimediaSystem") {
        if let Ok(proxy) = IpMultimediaSystemProxy::builder(&conn)
            .path(path.clone())?
            .build()
            .await
        {
            if let Ok(props) = proxy.get_properties().await {
                info.ims = Some(ImsInfo {
                    registered: prop_bool(&props, "Registered"),
                    registration: opt_string(&props, "Registration"),
                    voice_capable: prop_bool(&props, "VoiceCapable"),
                    sms_capable: prop_bool(&props, "SmsCapable"),
                });
            }
        }
    }

    if has("org.ofono.NetworkTime") {
        if let Ok(proxy) = NetworkTimeIfaceProxy::builder(&conn)
            .path(path)?
            .build()
            .await
        {
            // Unlike the others this is a plain method call, not a property
            // read: it fails outright until the network has actually pushed
            // a time update, which may never happen.
            if let Ok(props) = proxy.get_network_time().await {
                let received = opt_i64(&props, "Received");
                let age_secs = match (received, monotonic_secs().await) {
                    (Some(received), Some(now)) => Some((now - received).max(0)),
                    _ => None,
                };
                info.network_time = Some(NetworkTime {
                    utc: opt_i64(&props, "UTC"),
                    timezone: opt_i32(&props, "Timezone"),
                    dst: opt_u32(&props, "DST"),
                    received,
                    age_secs,
                });
            }
        }
    }

    Ok(info)
}

/// Seconds since boot, i.e. the same clock oFono stamps `Received` with.
async fn monotonic_secs() -> Option<i64> {
    let uptime = tokio::fs::read_to_string("/proc/uptime").await.ok()?;
    let secs: f64 = uptime.split_whitespace().next()?.parse().ok()?;
    Some(secs as i64)
}

fn parse_context(props: &HashMap<String, OwnedValue>) -> Context {
    Context {
        name: prop_string(props, "Name"),
        kind: prop_string(props, "Type"),
        apn: prop_string(props, "AccessPointName"),
        protocol: prop_string(props, "Protocol"),
        active: prop_bool(props, "Active"),
        auth_method: opt_string(props, "AuthenticationMethod"),
        username: opt_string(props, "Username"),
        message_center: opt_string(props, "MessageCenter"),
        message_proxy: opt_string(props, "MessageProxy"),
        ipv4: parse_settings(props, "Settings"),
        ipv6: parse_settings(props, "IPv6.Settings"),
    }
}

/// oFono nests a context's live addressing in a sub-dict that is present but
/// *empty* while the context is down, so an empty result is mapped to `None`
/// rather than a settings block full of blanks.
fn parse_settings(props: &HashMap<String, OwnedValue>, key: &str) -> Option<ContextSettings> {
    let nested: HashMap<String, OwnedValue> = props
        .get(key)
        .and_then(|v| HashMap::try_from(v.clone()).ok())?;

    // oFono reports IPv6 in uppercase and fully expanded; canonicalise so the
    // UI shows the same form as every other page.
    let settings = ContextSettings {
        interface: opt_string(&nested, "Interface"),
        method: opt_string(&nested, "Method"),
        address: opt_string(&nested, "Address").map(|a| crate::canonical_ip(&a)),
        netmask: opt_string(&nested, "Netmask").map(|m| crate::canonical_ip(&m)),
        prefix_length: nested
            .get("PrefixLength")
            .and_then(|v| u8::try_from(v.clone()).ok()),
        gateway: opt_string(&nested, "Gateway")
            .filter(|g| g != "::" && g != "0.0.0.0")
            .map(|g| crate::canonical_ip(&g)),
        dns: prop_strings(&nested, "DomainNameServers")
            .iter()
            .map(|d| crate::canonical_ip(d))
            .collect(),
    };

    (!settings.is_empty()).then_some(settings)
}

fn prop_string(props: &HashMap<String, OwnedValue>, key: &str) -> String {
    props
        .get(key)
        .and_then(|v| String::try_from(v.clone()).ok())
        .unwrap_or_default()
}

/// Like [`prop_string`], but folds oFono's very common "property present but
/// empty" case into `None` so callers don't have to check twice.
fn opt_string(props: &HashMap<String, OwnedValue>, key: &str) -> Option<String> {
    Some(prop_string(props, key)).filter(|s| !s.is_empty())
}

fn prop_strings(props: &HashMap<String, OwnedValue>, key: &str) -> Vec<String> {
    props
        .get(key)
        .and_then(|v| Vec::<String>::try_from(v.clone()).ok())
        .unwrap_or_default()
}

fn prop_bool(props: &HashMap<String, OwnedValue>, key: &str) -> bool {
    props
        .get(key)
        .and_then(|v| bool::try_from(v.clone()).ok())
        .unwrap_or(false)
}

fn prop_u8(props: &HashMap<String, OwnedValue>, key: &str) -> u8 {
    props
        .get(key)
        .and_then(|v| u8::try_from(v.clone()).ok())
        .unwrap_or(0)
}

fn opt_u32(props: &HashMap<String, OwnedValue>, key: &str) -> Option<u32> {
    props.get(key).and_then(|v| u32::try_from(v.clone()).ok())
}

fn opt_i32(props: &HashMap<String, OwnedValue>, key: &str) -> Option<i32> {
    props.get(key).and_then(|v| i32::try_from(v.clone()).ok())
}

fn opt_i64(props: &HashMap<String, OwnedValue>, key: &str) -> Option<i64> {
    props.get(key).and_then(|v| i64::try_from(v.clone()).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ril_modem(platform: Option<&str>) -> Modem {
        Modem {
            revision: Some("MOLY.NR15.R3.MP.V189".into()),
            path: "/ril_0".into(),
            platform: platform.map(str::to_string),
            ..Default::default()
        }
    }

    /// The FLX1s case: oFono supplies no name/model/manufacturer at all, so
    /// the SoC names the modem. Crucially the firmware revision must NOT be
    /// used as the title.
    #[test]
    fn names_a_ril_modem_after_its_soc() {
        let modem = ril_modem(Some("mediatek,MT6877"));
        assert_eq!(modem.display_name(), Some("MT6877"));
        assert_eq!(modem.platform_vendor(), Some("mediatek"));
    }

    /// A modem that identifies itself properly keeps its own name.
    #[test]
    fn prefers_the_modems_own_identity() {
        let mut modem = ril_modem(Some("mediatek,MT6877"));
        modem.model = Some("EM7455".into());
        assert_eq!(modem.display_name(), Some("EM7455"));
    }

    /// With no SoC to fall back on (x86, or an external modem), there is no
    /// title rather than a firmware string standing in for one.
    #[test]
    fn declines_to_title_a_modem_with_its_firmware() {
        assert_eq!(ril_modem(None).display_name(), None);
    }

    /// The FLX1s' actual AT+CGMR reply, carriage returns and all.
    #[test]
    fn extracts_the_firmware_build_date() {
        let reply = "\r\n+CGMR: MOLY.NR15.R3.MP.V189, 2025/11/06 19:44\r\nOK\r\n";
        assert_eq!(parse_cgmr_date(reply).as_deref(), Some("2025/11/06 19:44"));
    }

    /// Plenty of modems answer with a bare revision and no date, and some
    /// omit the `+CGMR:` prefix entirely. Neither may produce a bogus date.
    #[test]
    fn tolerates_replies_without_a_date() {
        assert_eq!(parse_cgmr_date("\r\n+CGMR: MOLY.NR15.R3\r\nOK\r\n"), None);
        assert_eq!(parse_cgmr_date("\r\nOK\r\n"), None);
        assert_eq!(parse_cgmr_date(""), None);
        assert_eq!(
            parse_cgmr_date("\r\nEC25EFAR06A11M4G, 2020/01/09\r\nOK\r\n").as_deref(),
            Some("2020/01/09")
        );
    }

    /// A trailing comma with nothing after it is not a date.
    #[test]
    fn rejects_an_empty_date_field() {
        assert_eq!(parse_cgmr_date("\r\n+CGMR: MOLY.NR15,   \r\nOK\r\n"), None);
    }

    /// The device tree lists board before SoC, and NUL-terminates the last
    /// entry — so a naive split leaves a trailing empty element.
    #[test]
    fn takes_the_soc_not_the_board_from_compatible() {
        let raw = "furilabs,flx1s\0mediatek,MT6877\0";
        let last = raw.split('\0').rfind(|e| !e.trim().is_empty()).unwrap();
        assert_eq!(last, "mediatek,MT6877");
    }
}
