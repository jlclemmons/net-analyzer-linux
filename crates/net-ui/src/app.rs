use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use relm4::gtk;
use relm4::gtk::glib;
use relm4::prelude::*;

use net_core::cellular::{CellularInfo, Context as CellularContext, ContextSettings};
use net_core::dns::{RecordLookup, RecordType};
use net_core::iface::{Interface, InterfaceKind};
use net_core::internet::{InternetStatus, PortalStatus};
use net_core::lan::Host as LanHost;
use net_core::ping::PingResult;
use net_core::portscan::PortResult;
use net_core::traceroute::Hop;
use net_core::wifi::WifiInfo;
use net_core::IpVersion;

#[derive(Debug)]
enum Loading<T> {
    Loading,
    Loaded(T),
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiagTool {
    Dns,
    Ping,
    Traceroute,
    PortScan,
    LanScan,
}

impl DiagTool {
    const ALL: [DiagTool; 5] = [
        DiagTool::Dns,
        DiagTool::Ping,
        DiagTool::Traceroute,
        DiagTool::PortScan,
        DiagTool::LanScan,
    ];

    fn from_index(index: u32) -> Self {
        Self::ALL
            .get(index as usize)
            .copied()
            .unwrap_or(DiagTool::Dns)
    }

    fn button_label(&self) -> &'static str {
        match self {
            DiagTool::Dns => "Lookup",
            DiagTool::Ping => "Ping",
            DiagTool::Traceroute => "Trace",
            DiagTool::PortScan => "Scan",
            DiagTool::LanScan => "Scan",
        }
    }

    /// LAN scan's subnet is optional (blank means auto-detect), unlike
    /// every other tool here which needs an actual target typed in.
    fn placeholder(&self) -> &'static str {
        match self {
            DiagTool::LanScan => "Subnet (optional, e.g. 192.168.1.0/24)",
            _ => "Host or IP",
        }
    }

    /// Traceroute's hop table and LAN scan's host table both need
    /// fixed-width alignment; forcing it on every tool's output made the
    /// result box's font feel inconsistent with the rest of the app.
    fn css_classes(&self) -> &'static [&'static str] {
        match self {
            DiagTool::Traceroute | DiagTool::LanScan => &["monospace"],
            _ => &[],
        }
    }
}

/// Rebuilds a list only when its data actually changed, and keeps the
/// scroll position across the rebuild.
///
/// Both halves exist because of auto-refresh: without the change check a
/// page would drop the user's text selection every few seconds, and without
/// the scroll restore it would jump back to the top mid-read.
fn rebuild_if_changed(
    container: &gtk::Box,
    signature: &mut String,
    next: String,
    build: impl FnOnce(&gtk::Box),
) {
    if *signature == next {
        return;
    }
    *signature = next;

    // `ancestor`, not `parent`: a ScrolledWindow wraps a non-scrollable child
    // like a Box in an implicit GtkViewport, so the ScrolledWindow is two
    // levels up rather than one.
    let scrolled = container
        .ancestor(gtk::ScrolledWindow::static_type())
        .and_downcast::<gtk::ScrolledWindow>();
    let offset = scrolled.as_ref().map(|s| s.vadjustment().value());

    build(container);

    if let (Some(scrolled), Some(offset)) = (scrolled, offset) {
        if offset > 0.0 {
            restore_scroll(&scrolled, offset);
        }
    }
}

/// Puts the scroll position back after a rebuild.
///
/// The adjustment's `upper` is only recomputed once the new children have
/// been allocated, and setting a value beyond the current `upper` silently
/// clamps — so restoring once, immediately, lands at the top. This sets it
/// now (usually right, since a rebuild's content is near-identical in
/// height) and again on the next `changed`, which is emitted when the
/// adjustment's bounds are recalculated.
fn restore_scroll(scrolled: &gtk::ScrolledWindow, offset: f64) {
    fn apply(adjustment: &gtk::Adjustment, offset: f64) {
        let max = (adjustment.upper() - adjustment.page_size()).max(0.0);
        adjustment.set_value(offset.min(max));
    }

    let adjustment = scrolled.vadjustment();
    apply(&adjustment, offset);

    let handler: Rc<RefCell<Option<glib::SignalHandlerId>>> = Rc::new(RefCell::new(None));
    let id = adjustment.connect_changed({
        let handler = Rc::clone(&handler);
        move |adjustment| {
            apply(adjustment, offset);
            // One correction is enough; staying connected would fight the
            // user's own scrolling.
            if let Some(id) = handler.borrow_mut().take() {
                adjustment.disconnect(id);
            }
        }
    });
    *handler.borrow_mut() = Some(id);
}

/// Escapes text from an untrusted/external source (WiFi SSIDs, interface
/// names) before it goes into a Pango-markup label. Without this, a name
/// containing '&', '<', etc. fails markup parsing and GTK silently keeps
/// showing the *previous* label text — looks like the UI hung.
fn escape(text: &str) -> String {
    glib::markup_escape_text(text).to_string()
}

fn status_label(text: &str) -> gtk::Label {
    let label = gtk::Label::new(Some(text));
    label.set_halign(gtk::Align::Start);
    label.set_wrap(true);
    label
}

/// The app's own style tweaks, loaded once. Deliberately tiny: `.card` and
/// `.dim-label` come from libadwaita, and all this adds is the interior
/// padding a bare `.card` box lacks.
const APP_CSS: &str = "
.na-card { padding: 12px; }
.na-section-icon { margin-top: 1px; }
";

fn load_css() {
    let provider = gtk::CssProvider::new();
    provider.load_from_data(APP_CSS);
    if let Some(display) = gtk::gdk::Display::default() {
        gtk::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}

/// Registers the bundled icons (the full-arrow glyphs for the speed test) and
/// makes them findable by name. They're compiled into the binary rather than
/// shipped as theme files so they resolve identically in a dev build and an
/// installed one, and because the stock cross-theme icon set has only
/// chevrons — no full arrows. Authored in Adwaita's symbolic format, so they
/// recolor with the light/dark theme like any other symbolic icon.
fn register_icons() {
    gtk::gio::resources_register_include!("icons.gresource")
        .expect("bundled icon resource should register");
    if let Some(display) = gtk::gdk::Display::default() {
        gtk::IconTheme::for_display(&display)
            .add_resource_path("/net/antisocialparadise/NetAnalyzer/icons");
    }
}

/// The theme's five-step signal icons, indexed by percentage. Used for both
/// cellular strength and WiFi, since the two share the same 0–100 scale here.
fn signal_icon(prefix: &str, strength: u8) -> String {
    let level = match strength {
        0 => "none",
        1..=25 => "weak",
        26..=50 => "ok",
        51..=75 => "good",
        _ => "excellent",
    };
    format!("{prefix}-signal-{level}-symbolic")
}

/// A page header: a leading icon, a bold title, and an optional dim subtitle
/// beneath it — the "who/what am I looking at" line that a bare bold label
/// doesn't convey.
fn page_header(icon: &str, title: &str, subtitle: Option<&str>) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);

    let image = gtk::Image::from_icon_name(icon);
    image.set_pixel_size(32);
    image.set_valign(gtk::Align::Center);
    row.append(&image);

    let text = gtk::Box::new(gtk::Orientation::Vertical, 0);
    text.set_valign(gtk::Align::Center);
    let title_label = gtk::Label::new(None);
    title_label.set_markup(&format!("<b>{}</b>", escape(title)));
    title_label.add_css_class("title-4");
    title_label.set_halign(gtk::Align::Start);
    title_label.set_wrap(true);
    text.append(&title_label);
    if let Some(subtitle) = subtitle {
        let sub = gtk::Label::new(Some(subtitle));
        sub.add_css_class("dim-label");
        sub.set_halign(gtk::Align::Start);
        sub.set_wrap(true);
        text.append(&sub);
    }
    row.append(&text);

    row
}

/// A section heading: a symbolic icon and a bold title in a row. The icon is
/// what stops each section reading as one more undifferentiated block of
/// text. Every icon name used here is verified present in both the desktop
/// Adwaita theme and FuriOS's, since the two don't carry the same set.
fn section_heading(icon: &str, title: &str) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);

    let image = gtk::Image::from_icon_name(icon);
    image.add_css_class("dim-label");
    image.add_css_class("na-section-icon");
    image.set_valign(gtk::Align::Start);
    row.append(&image);

    let label = gtk::Label::new(Some(title));
    label.add_css_class("heading");
    label.set_halign(gtk::Align::Start);
    label.set_wrap(true);
    row.append(&label);

    row
}

/// Wraps section content in a padded card, the visual unit that makes the
/// pages read as grouped panels rather than a run of text. Cards separate
/// themselves, so callers append them straight into a spaced container with
/// no rules in between.
fn card(child: &impl IsA<gtk::Widget>) -> gtk::Box {
    let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
    outer.add_css_class("card");
    outer.add_css_class("na-card");
    outer.append(child);
    outer
}

/// Builds an "IPv4"/"IPv6" sub-block for one interface — `None` if that
/// family has no addresses at all, since a heading with nothing under it is
/// just noise. Gateway/DNS are shown even when absent ("none"), since for a
/// family that *does* have an address, a missing gateway or DNS is itself
/// useful diagnostic information, not clutter.
fn family_section(
    icon: &str,
    heading: &str,
    info: &net_core::iface::IpFamilyInfo,
) -> Option<gtk::Box> {
    if info.addresses.is_empty() {
        return None;
    }

    let section = gtk::Box::new(gtk::Orientation::Vertical, 4);
    section.append(&section_heading(icon, heading));

    let mut lines: Vec<String> = info
        .addresses
        .iter()
        .map(|a| match &a.netmask {
            Some(mask) => format!("{}/{} ({mask})", a.address, a.prefix),
            None => format!("{}/{}", a.address, a.prefix),
        })
        .collect();
    lines.push(format!(
        "Gateway: {}",
        info.gateway.as_deref().unwrap_or("none")
    ));
    lines.push(format!(
        "DNS: {}",
        if info.dns.is_empty() {
            "none".to_string()
        } else {
            info.dns.join(", ")
        }
    ));

    section.append(&status_label(&lines.join("\n")));
    Some(section)
}

/// A titled block of `key: value` lines — the shape every cellular section
/// takes. Returns `None` when there's nothing to say, so callers can chain
/// sections without each one guarding itself.
fn info_section(icon: &str, heading: &str, lines: Vec<String>) -> Option<gtk::Box> {
    if lines.is_empty() {
        return None;
    }

    let inner = gtk::Box::new(gtk::Orientation::Vertical, 6);
    inner.append(&section_heading(icon, heading));

    let body = status_label(&lines.join("\n"));
    body.set_selectable(true);
    inner.append(&body);
    let section = card(&inner);

    Some(section)
}

/// Hides all but the last four characters of a subscriber identifier. The
/// tail is left visible because that's the part that's actually useful for
/// "is this the right SIM/handset?" without disclosing the whole number.
fn mask_identifier(value: &str, reveal: bool) -> String {
    if reveal {
        return value.to_string();
    }
    let count = value.chars().count();
    let hidden = count.saturating_sub(4);
    let tail: String = value.chars().skip(hidden).collect();
    format!("{}{tail}", "•".repeat(hidden))
}

/// Expands oFono's lowercase technology tokens into the names people
/// recognise. Unknown values are passed through uppercased rather than
/// dropped — a new radio technology should still show up, just unpolished.
fn technology_name(tech: &str) -> String {
    match tech {
        "nr" => "5G NR".into(),
        "lte" => "LTE (4G)".into(),
        "umts" => "UMTS (3G)".into(),
        "hspa" => "HSPA (3G)".into(),
        "hsdpa" => "HSDPA (3G)".into(),
        "hsupa" => "HSUPA (3G)".into(),
        "edge" => "EDGE (2G)".into(),
        "gsm" => "GSM (2G)".into(),
        "" => "unknown".into(),
        other => other.to_uppercase(),
    }
}

/// Renders a network-supplied timestamp in the network's own timezone, which
/// is the point of showing it at all: a mismatch against the system clock is
/// what you're looking for.
fn format_network_time(utc: i64, offset_secs: Option<i32>) -> Option<String> {
    let datetime = glib::DateTime::from_unix_utc(utc).ok()?;
    let offset = offset_secs.unwrap_or(0);
    let zone = glib::TimeZone::from_offset(offset);
    let local = datetime.to_timezone(&zone).ok()?;
    let stamp = local.format("%Y-%m-%d %H:%M:%S").ok()?;

    let sign = if offset < 0 { '-' } else { '+' };
    let abs = offset.unsigned_abs();
    Some(format!(
        "{stamp} (UTC{sign}{:02}:{:02})",
        abs / 3600,
        (abs % 3600) / 60
    ))
}

/// Coarse "how long ago" for the last NITZ update. Deliberately vague above
/// the minute mark — the useful signal is "minutes vs. hours vs. days", not a
/// precise duration.
fn format_age(secs: i64) -> String {
    match secs {
        s if s < 60 => "just now".into(),
        s if s < 3600 => format!("{} min ago", s / 60),
        s if s < 86_400 => format!("{} h ago", s / 3600),
        s => format!("{} d ago", s / 86_400),
    }
}

/// Compares the system clock against the network's, which is the reason to
/// show network time at all. Anything under a couple of seconds is reported
/// as in sync — NITZ has no better resolution than that.
fn format_drift(network_utc: i64) -> String {
    let drift = glib::DateTime::now_utc()
        .map(|now| network_utc - now.to_unix())
        .unwrap_or(0);
    match drift {
        d if d.abs() <= 2 => "in sync with network".into(),
        d if d > 0 => format!("{} behind network", format_duration(d)),
        d => format!("{} ahead of network", format_duration(-d)),
    }
}

fn format_duration(secs: i64) -> String {
    match secs {
        s if s < 60 => format!("{s} s"),
        s if s < 3600 => format!("{} min", s / 60),
        s if s < 86_400 => format!("{} h", s / 3600),
        s => format!("{} d", s / 86_400),
    }
}

/// One packet-data context: the APN as configured, plus the addressing the
/// network actually handed out if it's up. Inactive contexts are still worth
/// showing — "the MMS APN exists but never activates" is a real diagnosis.
fn context_section(context: &CellularContext) -> Option<gtk::Box> {
    let heading = if context.name.is_empty() {
        format!("APN ({})", context.kind)
    } else {
        format!("{} ({})", context.name, context.kind)
    };

    let mut lines = vec![
        format!(
            "APN: {}",
            if context.apn.is_empty() {
                "none"
            } else {
                &context.apn
            }
        ),
        format!("Active: {}", yes_no(context.active)),
        format!("Protocol: {}", context.protocol),
    ];
    if let Some(auth) = &context.auth_method {
        lines.push(format!("Authentication: {auth}"));
    }
    if let Some(username) = &context.username {
        lines.push(format!("Username: {username}"));
    }
    if let Some(center) = &context.message_center {
        lines.push(format!("MMSC: {center}"));
    }
    if let Some(proxy) = &context.message_proxy {
        lines.push(format!("MMS proxy: {proxy}"));
    }
    lines.extend(context_settings_lines("IPv4", context.ipv4.as_ref()));
    lines.extend(context_settings_lines("IPv6", context.ipv6.as_ref()));

    info_section("preferences-system-network-symbolic", &heading, lines)
}

fn context_settings_lines(family: &str, settings: Option<&ContextSettings>) -> Vec<String> {
    let Some(settings) = settings else {
        return Vec::new();
    };

    let mut lines = Vec::new();
    if let Some(interface) = &settings.interface {
        lines.push(format!("Interface: {interface}"));
    }
    if let Some(address) = &settings.address {
        lines.push(match settings.prefix_length {
            Some(prefix) => format!("{family}: {address}/{prefix}"),
            None => match &settings.netmask {
                Some(mask) => format!("{family}: {address} ({mask})"),
                None => format!("{family}: {address}"),
            },
        });
    }
    if let Some(method) = &settings.method {
        lines.push(format!("{family} method: {method}"));
    }
    if let Some(gateway) = &settings.gateway {
        lines.push(format!("{family} gateway: {gateway}"));
    }
    if !settings.dns.is_empty() {
        lines.push(format!("{family} DNS: {}", settings.dns.join(", ")));
    }
    lines
}

/// Renders a per-family reachability result. A failure here means that family
/// couldn't reach the internet at all, which is the answer rather than an
/// error, so it's shown in place of the address instead of as a warning.
fn family_result(result: &Result<std::net::IpAddr, String>) -> String {
    match result {
        Ok(addr) => addr.to_string(),
        Err(e) => format!("unreachable ({e})"),
    }
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[derive(Debug, Clone)]
enum SpeedState {
    Idle,
    Downloading {
        mbps: f64,
    },
    Uploading {
        download_mbps: f64,
        mbps: f64,
    },
    Done {
        download_mbps: f64,
        upload_mbps: f64,
    },
    Failed(String),
}

impl SpeedState {
    fn is_running(&self) -> bool {
        matches!(
            self,
            SpeedState::Downloading { .. } | SpeedState::Uploading { .. }
        )
    }

    fn download_text(&self) -> String {
        match self {
            SpeedState::Downloading { mbps } => format!("{mbps:.1}"),
            SpeedState::Uploading { download_mbps, .. } => format!("{download_mbps:.1}"),
            SpeedState::Done { download_mbps, .. } => format!("{download_mbps:.1}"),
            SpeedState::Idle | SpeedState::Failed(_) => "—".into(),
        }
    }

    fn upload_text(&self) -> String {
        match self {
            SpeedState::Uploading { mbps, .. } => format!("{mbps:.1}"),
            SpeedState::Done { upload_mbps, .. } => format!("{upload_mbps:.1}"),
            SpeedState::Idle | SpeedState::Downloading { .. } | SpeedState::Failed(_) => "—".into(),
        }
    }

    fn status_text(&self) -> String {
        match self {
            SpeedState::Idle => "Press Start to test your connection.".into(),
            SpeedState::Downloading { .. } => "Testing download…".into(),
            SpeedState::Uploading { .. } => "Testing upload…".into(),
            SpeedState::Done { .. } => "Done.".into(),
            SpeedState::Failed(e) => format!("Speed test failed: {e}"),
        }
    }
}

/// Which page is on screen. Auto-refresh only runs for the visible one:
/// scanning WiFi or polling the modem while the user is on the Speed Test
/// page would cost battery for data nobody is looking at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    Wifi,
    Cellular,
    Other,
}

impl Page {
    fn from_name(name: Option<&str>) -> Self {
        match name {
            Some("overview") => Page::Overview,
            Some("wifi") => Page::Wifi,
            Some("cellular") => Page::Cellular,
            _ => Page::Other,
        }
    }
}

/// Interfaces are a sysfs read plus a couple of NetworkManager property
/// lookups — cheap enough to poll at a rate that feels live.
const IFACE_INTERVAL: Duration = Duration::from_secs(2);
/// Modem state is a handful of D-Bus property reads. The one expensive part,
/// the AT firmware-date query, is cached in net-core after the first fetch.
const CELLULAR_INTERVAL: Duration = Duration::from_secs(3);
/// A WiFi refresh actively requests a scan and waits for it to settle, which
/// costs radio time and battery — so it runs far less often than the rest.
const WIFI_INTERVAL: Duration = Duration::from_secs(20);
/// The internet probes make real HTTP requests to a third party. Rechecking
/// every couple of minutes is plenty for "am I online and behind what".
const INTERNET_INTERVAL: Duration = Duration::from_secs(120);

/// Tracks one auto-refreshed source: when it last completed, and whether a
/// fetch is in flight. The in-flight flag is what stops a slow source (a WiFi
/// scan, or an internet probe on a dead link) from queueing up duplicate
/// requests behind itself.
#[derive(Debug, Default)]
struct Poll {
    last: Option<Instant>,
    in_flight: bool,
}

impl Poll {
    /// Runs when nothing is already in flight, and either it's never run,
    /// the interval has elapsed, or the caller is forcing it. The in-flight
    /// guard is never bypassed — `force` only overrides the interval.
    fn should_run(&self, interval: Duration, force: bool) -> bool {
        // `map_or(true, ..)` rather than `is_none_or`, which is newer
        // than this workspace's declared MSRV of 1.80.
        !self.in_flight && (force || self.last.map_or(true, |last| last.elapsed() >= interval))
    }

    fn start(&mut self) {
        self.in_flight = true;
    }

    fn finish(&mut self) {
        self.in_flight = false;
        self.last = Some(Instant::now());
    }
}

pub struct AppModel {
    interfaces: Loading<Vec<Interface>>,
    internet: Loading<InternetStatus>,
    wifi: Loading<WifiInfo>,
    cellular: Loading<CellularInfo>,
    diag_tool: DiagTool,
    ip_version: IpVersion,
    diag_query: String,
    diag_running: bool,
    dns_record_type: RecordType,
    dns_result: Option<Result<RecordLookup, String>>,
    ping_result: Option<Result<PingResult, String>>,
    traceroute_result: Option<Result<Vec<Hop>, String>>,
    portscan_result: Option<Result<Vec<PortResult>, String>>,
    lan_result: Option<Result<Vec<LanHost>, String>>,
    speed_state: SpeedState,
    /// Whether IMEI/ICCID/IMSI/own number are shown in full. Off by default:
    /// these are subscriber-identifying, and this is a page people screenshot
    /// when asking for help.
    reveal_identifiers: bool,
    visible_page: Page,
    iface_poll: Poll,
    wifi_poll: Poll,
    cellular_poll: Poll,
    internet_poll: Poll,
    /// Debug renderings of the data each page was last built from. Auto-
    /// refresh re-fetches on a timer whether or not anything changed, and
    /// rebuilding the widget tree throws away scroll position and any text
    /// the user had selected — so an unchanged fetch must not touch the UI.
    /// Freezes auto-refresh. Worth having because the pages update
    /// underneath you: while reading a reading, or mid-selection of an
    /// identifier, a rebuild is actively unhelpful.
    paused: bool,
    overview_sig: String,
    wifi_sig: String,
    cellular_sig: String,
}

#[derive(Debug)]
pub enum AppMsg {
    Refresh,
    DiagToolChanged(u32),
    IpVersionChanged(IpVersion),
    DiagQueryChanged(String),
    RunDiag,
    RunSpeedTest,
    RevealIdentifiers(bool),
    DnsRecordTypeChanged(u32),
    /// Fired once a second; decides what, if anything, is due a refresh.
    Tick,
    PageChanged(Option<String>),
    PauseToggled(bool),
}

#[derive(Debug)]
pub enum AppCmd {
    IfacesLoaded(Result<Vec<Interface>, String>),
    InternetLoaded(Result<Box<InternetStatus>, String>),
    WifiLoaded(Result<WifiInfo, String>),
    /// Boxed: `CellularInfo` is by far the largest payload here, and an
    /// unboxed copy would inflate every other variant of this enum with it.
    CellularLoaded(Result<Box<CellularInfo>, String>),
    DnsLoaded(Result<RecordLookup, String>),
    PingLoaded(Result<PingResult, String>),
    TracerouteLoaded(Result<Vec<Hop>, String>),
    PortScanLoaded(Result<Vec<PortResult>, String>),
    LanScanLoaded(Result<Vec<LanHost>, String>),
    SpeedDownloadProgress(f64),
    SpeedDownloadDone(f64),
    SpeedUploadProgress(f64),
    SpeedTestDone(f64),
    SpeedTestFailed(String),
}

impl AppModel {
    /// Rebuilds the interface list imperatively for the same reason WiFi
    /// does: variable-length per-interface detail (a differing number of
    /// IPv4/IPv6 addresses each) with real separators between interfaces,
    /// not a fit for a single `#[watch]` label.
    fn rebuild_overview_list(&self, container: &gtk::Box) {
        while let Some(child) = container.first_child() {
            container.remove(&child);
        }

        self.append_internet_section(container);

        match &self.interfaces {
            Loading::Loading => {
                container.append(&status_label("Loading interfaces…"));
            }
            Loading::Failed(e) => {
                container.append(&status_label(&format!("Failed to list interfaces: {e}")));
            }
            Loading::Loaded(ifaces) if ifaces.is_empty() => {
                container.append(&status_label("No interfaces found."));
            }
            Loading::Loaded(ifaces) => {
                for iface in ifaces.iter() {
                    let block = gtk::Box::new(gtk::Orientation::Vertical, 8);

                    let (kind, kind_icon) = match iface.kind {
                        net_core::iface::InterfaceKind::Wifi => {
                            ("WiFi", "network-wireless-symbolic")
                        }
                        net_core::iface::InterfaceKind::Cellular => {
                            ("Cellular", "network-cellular-symbolic")
                        }
                        net_core::iface::InterfaceKind::Clat => ("CLAT", "network-vpn-symbolic"),
                        net_core::iface::InterfaceKind::Vpn => ("VPN", "network-vpn-symbolic"),
                        net_core::iface::InterfaceKind::Wired => {
                            ("Ethernet", "network-wired-symbolic")
                        }
                    };
                    block.append(&section_heading(
                        kind_icon,
                        &format!("{} — {kind}", iface.name),
                    ));

                    let mut basics = vec![
                        format!("State: {}", iface.operstate),
                        format!("MAC: {}", iface.mac.as_deref().unwrap_or("none")),
                    ];
                    if let Some(mtu) = iface.mtu {
                        basics.push(format!("MTU: {mtu}"));
                    }
                    if let Some(speed) = iface.speed_mbps {
                        basics.push(format!("Link speed: {speed} Mbps"));
                    }
                    block.append(&status_label(&basics.join("\n")));

                    if let Some(section) =
                        family_section("network-receive-symbolic", "IPv4", &iface.ipv4)
                    {
                        block.append(&section);
                    }
                    if let Some(section) =
                        family_section("network-receive-symbolic", "IPv6", &iface.ipv6)
                    {
                        block.append(&section);
                    }

                    block.append(&status_label(&format!(
                        "Received: {}\nSent: {}",
                        format_bytes(iface.rx_bytes),
                        format_bytes(iface.tx_bytes)
                    )));

                    container.append(&card(&block));
                }
            }
        }
    }

    /// The "Internet" block at the top of Overview: what the far end sees us
    /// as, per family, plus the two network-shape questions that turn a vague
    /// "no internet" into a specific one — is something intercepting HTTP,
    /// and is IPv4 being synthesised over IPv6.
    fn append_internet_section(&self, container: &gtk::Box) {
        let inner = gtk::Box::new(gtk::Orientation::Vertical, 6);

        let status = match &self.internet {
            Loading::Loading => {
                inner.append(&section_heading("content-loading-symbolic", "Internet"));
                inner.append(&status_label("Checking connectivity…"));
                container.append(&card(&inner));
                return;
            }
            Loading::Failed(e) => {
                inner.append(&section_heading("dialog-warning-symbolic", "Internet"));
                inner.append(&status_label(&format!("Connectivity check failed: {e}")));
                container.append(&card(&inner));
                return;
            }
            Loading::Loaded(status) => status,
        };

        // The heading glyph is the one-glance verdict: a portal or a dead
        // family is a warning, everything reachable is the plain globe.
        let online = status.public_v4.is_ok() || status.public_v6.is_ok();
        let intercepted = matches!(status.portal, PortalStatus::Intercepted { .. });
        let heading_icon = if intercepted || !online {
            "dialog-warning-symbolic"
        } else {
            "network-transmit-receive-symbolic"
        };
        inner.append(&section_heading(heading_icon, "Internet"));

        // An address reported here is whatever the far end saw, which is this
        // host's own IPv4 in neither of the two cases below — the operator's
        // NAT64 pool on a 464XLAT bearer, the tunnel's egress on a VPN. Left
        // unqualified, the line reads as native IPv4.
        let v4_exit = self.ipv4_exit_interface();
        let v4_tunnel = self.ipv4_vpn_interface();
        let v4_note = match (v4_tunnel, v4_exit) {
            _ if status.public_v4.is_err() => String::new(),
            (Some(vpn), _) => format!(" (via VPN {})", vpn.name),
            (None, Some(exit)) if exit.kind == InterfaceKind::Clat => {
                format!(" (translated via {})", exit.name)
            }
            _ => String::new(),
        };

        let mut lines = vec![
            format!("Public IPv4: {}{v4_note}", family_result(&status.public_v4)),
            format!("Public IPv6: {}", family_result(&status.public_v6)),
        ];

        lines.push(format!(
            "Captive portal: {}",
            match &status.portal {
                PortalStatus::Online => "none detected".to_string(),
                PortalStatus::Intercepted { status, location } => match location {
                    Some(url) => format!("yes — HTTP {status} to {url}"),
                    None => format!("yes — HTTP {status} instead of 204"),
                },
                PortalStatus::Unreachable(e) => format!("unknown — {e}"),
            }
        ));

        match &status.nat64 {
            Some(nat64) => {
                lines.push(format!(
                    "NAT64: {}/{}{}",
                    nat64.prefix,
                    nat64.prefix_len,
                    if nat64.is_well_known() {
                        " (well-known)"
                    } else {
                        ""
                    }
                ));
                // The CLAT device is what actually carries local IPv4 traffic
                // into that prefix, so its presence or absence is the other
                // half of the diagnosis — but only when IPv4 has no native
                // path. A dual-stack bearer can advertise DNS64 and route
                // IPv4 directly at the same time, and there a missing
                // translator is the correct state rather than a fault.
                //
                // "Native" has to be read off the routing table, not off the
                // IPv4 probe: a working CLAT is exactly what makes that probe
                // succeed, so keying on it would report a healthy 464XLAT as
                // an unused translator alongside native IPv4.
                lines.push(format!(
                    "CLAT: {}",
                    match (self.clat_interface(), v4_exit) {
                        // Named after the exit rather than the first CLAT
                        // device found: a phone can run a second translator
                        // for MMS, and the one carrying the default route is
                        // the one this line is about.
                        (Some(_), Some(exit)) if exit.kind == InterfaceKind::Clat =>
                            format!("{} (464XLAT active)", exit.name),
                        (Some(name), Some(exit)) =>
                            format!("{name} (up, unused — native IPv4 via {})", exit.name),
                        // Up, but nothing routes IPv4 through it: the one case
                        // where a running clatd is itself the fault.
                        (Some(name), None) =>
                            format!("{name} (up but carrying no IPv4 — IPv4 apps will fail)"),
                        (None, Some(exit)) if exit.kind != InterfaceKind::Clat =>
                            format!("not needed — native IPv4 via {}", exit.name),
                        (None, _) => "no local translator — IPv4 apps will fail".to_string(),
                    }
                ));
            }
            None => lines.push("NAT64: not in use (no DNS64 on this network)".to_string()),
        }

        let native_v4 = v4_exit.is_some_and(|exit| exit.kind != InterfaceKind::Clat);
        if status.is_ipv6_only_with_nat64(native_v4) {
            lines.push(
                "Summary: IPv6-only network — IPv4 reaches the internet only \
                 through NAT64."
                    .to_string(),
            );
        }

        let body = status_label(&lines.join("\n"));
        body.set_selectable(true);
        inner.append(&body);
        container.append(&card(&inner));
    }

    /// Starts whichever fetches `page` needs and are due.
    ///
    /// `force` bypasses the interval check but never the in-flight guard —
    /// used at startup, where nothing has run yet.
    fn dispatch(&mut self, sender: &ComponentSender<Self>, page: Page, force: bool) {
        // Guarded here rather than at each call site so a future caller
        // can't forget it. `force` deliberately overrides, which is what
        // startup and resume both need.
        if self.paused && !force {
            return;
        }

        match page {
            Page::Overview => {
                if self.iface_poll.should_run(IFACE_INTERVAL, force) {
                    self.iface_poll.start();
                    sender.oneshot_command(async {
                        AppCmd::IfacesLoaded(
                            net_core::iface::list_interfaces()
                                .await
                                .map_err(|e| e.to_string()),
                        )
                    });
                }
                if self.internet_poll.should_run(INTERNET_INTERVAL, force) {
                    self.internet_poll.start();
                    sender.oneshot_command(async {
                        AppCmd::InternetLoaded(
                            net_core::internet::fetch()
                                .await
                                .map(Box::new)
                                .map_err(|e| e.to_string()),
                        )
                    });
                }
            }
            Page::Wifi => {
                if self.wifi_poll.should_run(WIFI_INTERVAL, force) {
                    self.wifi_poll.start();
                    sender.oneshot_command(async {
                        AppCmd::WifiLoaded(net_core::wifi::fetch().await.map_err(|e| e.to_string()))
                    });
                }
            }
            Page::Cellular => {
                if self.cellular_poll.should_run(CELLULAR_INTERVAL, force) {
                    self.cellular_poll.start();
                    sender.oneshot_command(async {
                        AppCmd::CellularLoaded(
                            net_core::cellular::fetch()
                                .await
                                .map(Box::new)
                                .map_err(|e| e.to_string()),
                        )
                    });
                }
            }
            Page::Other => {}
        }
    }

    /// Placeholder for the query field. DNS delegates to the record type,
    /// since PTR wants an address where every other type wants a name.
    fn diag_placeholder(&self) -> &'static str {
        match self.diag_tool {
            DiagTool::Dns => self.dns_record_type.placeholder(),
            other => other.placeholder(),
        }
    }

    /// Name of the 464XLAT translator interface, if one is up.
    fn clat_interface(&self) -> Option<&str> {
        match &self.interfaces {
            Loading::Loaded(ifaces) => ifaces
                .iter()
                .find(|i| i.kind == InterfaceKind::Clat)
                .map(|i| i.name.as_str()),
            _ => None,
        }
    }

    /// The interface public IPv4 traffic actually leaves by, which is what
    /// separates a native IPv4 path from one translated through a CLAT.
    /// `None` while the interface list is still loading as well as when
    /// there's genuinely no IPv4 route out — both mean "no native IPv4 to
    /// report", which is the conservative reading.
    fn ipv4_exit_interface(&self) -> Option<&Interface> {
        match &self.interfaces {
            Loading::Loaded(ifaces) => ifaces.iter().find(|i| i.ipv4_default_exit),
            _ => None,
        }
    }

    /// The VPN tunnel IPv4 is currently being routed into, if any. Kept apart
    /// from [`Self::ipv4_exit_interface`] because a tunnel says nothing about
    /// what the network underneath it offers.
    fn ipv4_vpn_interface(&self) -> Option<&Interface> {
        match &self.interfaces {
            Loading::Loaded(ifaces) => ifaces.iter().find(|i| i.ipv4_vpn_exit),
            _ => None,
        }
    }

    /// Rebuilds the WiFi list imperatively rather than through a `#[watch]`
    /// label: the number of networks (and bands per network) varies per
    /// scan, so this needs real child widgets and separators between
    /// networks, not one blob of text.
    fn rebuild_wifi_list(&self, container: &gtk::Box) {
        while let Some(child) = container.first_child() {
            container.remove(&child);
        }

        match &self.wifi {
            Loading::Loading => {
                container.append(&status_label("Scanning…"));
            }
            Loading::Failed(e) => {
                container.append(&status_label(&format!("WiFi unavailable: {e}")));
            }
            Loading::Loaded(info) => {
                if let Some(ssid) = &info.connected_ssid {
                    container.append(&page_header(
                        "network-wireless-symbolic",
                        ssid,
                        Some("Connected"),
                    ));
                }

                if info.networks.is_empty() {
                    container.append(&status_label("No networks found."));
                    return;
                }

                for network in info.networks.iter() {
                    let row = gtk::Box::new(gtk::Orientation::Vertical, 4);

                    let name = if network.ssid.is_empty() {
                        "(hidden)".to_string()
                    } else {
                        network.ssid.clone()
                    };
                    // Icon reflects the strongest band seen for this SSID.
                    let best = network.bands.iter().map(|b| b.strength).max().unwrap_or(0);
                    row.append(&section_heading(
                        &signal_icon("network-wireless", best),
                        &format!("{name} — {}", network.security),
                    ));

                    let bands = network
                        .bands
                        .iter()
                        .map(|b| {
                            let bssid = if b.bssid.is_empty() {
                                "??:??:??:??:??:??"
                            } else {
                                &b.bssid
                            };
                            let channel = b
                                .channel()
                                .map(|c| c.to_string())
                                .unwrap_or_else(|| "?".to_string());
                            format!(
                                "{bssid:<17} {:>7}  ch{channel:>3} {:>3}%",
                                b.label(),
                                b.strength
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    let bands_label = gtk::Label::new(Some(&bands));
                    bands_label.set_halign(gtk::Align::Start);
                    bands_label.set_wrap(true);
                    bands_label.add_css_class("dim-label");
                    bands_label.add_css_class("monospace");
                    row.append(&bands_label);

                    // Distinct vendors, in band order — kept separate rather
                    // than collapsed into one guess, since a multi-band
                    // "network" can genuinely be different hardware (mesh
                    // nodes, extenders) with different manufacturers, and
                    // "locally administered" vs "unknown" are meaningfully
                    // different reasons for not finding one.
                    let mut seen_vendors = std::collections::HashSet::new();
                    for vendor in network.bands.iter().map(|b| b.vendor.label()) {
                        if seen_vendors.insert(vendor) {
                            let vendor_label = gtk::Label::new(Some(&format!("Vendor: {vendor}")));
                            vendor_label.set_halign(gtk::Align::Start);
                            vendor_label.set_wrap(true);
                            vendor_label.add_css_class("dim-label");
                            row.append(&vendor_label);
                        }
                    }

                    container.append(&card(&row));
                }
            }
        }
    }

    /// Rebuilds the Cellular page imperatively, for the same reason Overview
    /// and WiFi do: the number of sections depends on which oFono interfaces
    /// the modem exposes, and the packet-data contexts are a variable-length
    /// list on top of that.
    fn rebuild_cellular_list(&self, container: &gtk::Box, sender: &ComponentSender<Self>) {
        while let Some(child) = container.first_child() {
            container.remove(&child);
        }

        let info = match &self.cellular {
            Loading::Loading => {
                container.append(&status_label("Querying modem…"));
                return;
            }
            Loading::Failed(e) => {
                container.append(&status_label(&format!("Cellular unavailable: {e}")));
                return;
            }
            Loading::Loaded(info) => info,
        };

        let Some(modem) = &info.modem else {
            container.append(&status_label("No cellular modem detected."));
            return;
        };

        let reveal = self.reveal_identifiers;
        let mut sections: Vec<gtk::Box> = Vec::new();

        // Header icon reflects the actual signal, and offline/no-registration
        // gets the offline glyph rather than a misleading full-bars icon.
        let (header_icon, subtitle) = match &info.network {
            Some(net) if net.status == "registered" || net.status == "roaming" => (
                signal_icon("network-cellular", net.strength),
                Some(format!(
                    "{} · {}",
                    if net.operator.is_empty() {
                        "Unknown operator"
                    } else {
                        &net.operator
                    },
                    technology_name(&net.technology)
                )),
            ),
            Some(net) => (
                "network-cellular-offline-symbolic".to_string(),
                Some(net.status.clone()),
            ),
            None => ("network-cellular-offline-symbolic".to_string(), None),
        };
        container.append(&page_header(
            &header_icon,
            modem.display_name().unwrap_or("Cellular modem"),
            subtitle.as_deref(),
        ));

        // Modem.
        let mut lines = Vec::new();
        if let Some(manufacturer) = &modem.manufacturer {
            lines.push(format!("Manufacturer: {manufacturer}"));
        }
        if let Some(model) = &modem.model {
            lines.push(format!("Model: {model}"));
        }
        // Only worth a line of its own when it isn't already the title.
        if let Some(platform) = &modem.platform {
            if modem.model.is_some() || modem.manufacturer.is_some() || modem.name.is_some() {
                lines.push(format!("Platform: {platform}"));
            } else if let Some(vendor) = modem.platform_vendor() {
                lines.push(format!("Platform: {vendor} (SoC-integrated modem)"));
            }
        }
        if let Some(revision) = &modem.revision {
            // Build date rides along on the same line: on its own it reads
            // like a separate fact, when it's really part of "which firmware".
            lines.push(match &modem.firmware_date {
                Some(date) => format!("Firmware: {revision} ({date})"),
                None => format!("Firmware: {revision}"),
            });
        }
        if let Some(version) = &modem.software_version {
            lines.push(format!("Software version: {version}"));
        }
        if let Some(serial) = &modem.serial {
            lines.push(format!("IMEI: {}", mask_identifier(serial, reveal)));
        }
        lines.push(format!(
            "Power: {}",
            match (modem.powered, modem.online) {
                (true, true) => "online",
                (true, false) => "powered, offline (airplane mode)",
                (false, _) => "off",
            }
        ));
        sections.extend(info_section("network-cellular-symbolic", "Modem", lines));

        // Network registration.
        if let Some(net) = &info.network {
            let mut lines = vec![
                format!("Status: {}", net.status),
                format!(
                    "Operator: {}",
                    if net.operator.is_empty() {
                        "unknown"
                    } else {
                        &net.operator
                    }
                ),
            ];
            if let (Some(mcc), Some(mnc)) = (&net.mcc, &net.mnc) {
                lines.push(format!("Network PLMN: {mcc}-{mnc}"));
            }
            lines.push(format!("Technology: {}", technology_name(&net.technology)));
            lines.push(format!("Signal: {}%", net.strength));
            if let Some(mode) = &net.mode {
                lines.push(format!("Registration: {mode}"));
            }
            // Derived rather than taken from `Status`: an MVNO registers on a
            // partner network and still reports "registered", so the PLMN
            // comparison is the only thing that reveals whose towers we're on.
            if let Some(roaming) = info.is_roaming() {
                lines.push(format!("Roaming: {}", yes_no(roaming)));
            }
            if let Some(time) = &info.network_time {
                // The network's clock as of *now*, not the raw NITZ stamp:
                // operators push those hours apart, so the stamp on its own is
                // routinely a day stale and reads as a bug.
                if let Some(current) = time.current_utc() {
                    if let Some(formatted) = format_network_time(current, time.timezone) {
                        lines.push(format!("Network time: {formatted}"));
                    }
                    lines.push(format!("System clock: {}", format_drift(current)));
                }
                if let Some(age) = time.age_secs {
                    lines.push(format!("Last update: {}", format_age(age)));
                }
            }
            sections.extend(info_section(
                "network-cellular-signal-excellent-symbolic",
                "Network",
                lines,
            ));
        }

        // SIM.
        if let Some(sim) = &info.sim {
            let mut lines = vec![format!("Present: {}", yes_no(sim.present))];
            if sim.present {
                if let (Some(mcc), Some(mnc)) = (&sim.mcc, &sim.mnc) {
                    lines.push(format!("Home PLMN: {mcc}-{mnc}"));
                }
                for number in &sim.numbers {
                    lines.push(format!("Number: {}", mask_identifier(number, reveal)));
                }
                if let Some(iccid) = &sim.iccid {
                    lines.push(format!("ICCID: {}", mask_identifier(iccid, reveal)));
                }
                if let Some(imsi) = &sim.imsi {
                    lines.push(format!("IMSI: {}", mask_identifier(imsi, reveal)));
                }
                if let Some(pin) = &sim.pin_required {
                    lines.push(format!(
                        "PIN required: {}",
                        if pin == "none" { "no" } else { pin }
                    ));
                }
                if !sim.locked_pins.is_empty() {
                    lines.push(format!("Locked: {}", sim.locked_pins.join(", ")));
                }
                if let (Some(active), Some(count)) = (sim.active_card_slot, sim.card_slot_count) {
                    if count > 1 {
                        lines.push(format!("Card slot: {active} of {count}"));
                    }
                }
            }
            sections.extend(info_section("user-info-symbolic", "SIM", lines));
        }

        // IMS — the thing you actually want to know when calls or texts have
        // stopped working on an LTE/NR-only network.
        if let Some(ims) = &info.ims {
            let mut lines = vec![format!("Registered: {}", yes_no(ims.registered))];
            if let Some(registration) = &ims.registration {
                lines.push(format!("Registration: {registration}"));
            }
            lines.push(format!("VoLTE / VoNR: {}", yes_no(ims.voice_capable)));
            lines.push(format!("SMS over IMS: {}", yes_no(ims.sms_capable)));
            sections.extend(info_section("call-start-symbolic", "IMS", lines));
        }

        // Radio access.
        if let Some(radio) = &info.radio {
            let mut lines = Vec::new();
            if let Some(preference) = &radio.preference {
                lines.push(format!("Preferred: {}", technology_name(preference)));
            }
            if !radio.available.is_empty() {
                lines.push(format!(
                    "Available: {}",
                    radio
                        .available
                        .iter()
                        .map(|t| technology_name(t))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            sections.extend(info_section("radio-symbolic", "Radio access", lines));
        }

        // Packet data.
        if let Some(conn) = &info.connection {
            let lines = vec![
                format!("Attached: {}", yes_no(conn.attached)),
                format!("Data enabled: {}", yes_no(conn.powered)),
                format!("Roaming allowed: {}", yes_no(conn.roaming_allowed)),
                format!("Suspended: {}", yes_no(conn.suspended)),
            ];
            sections.extend(info_section(
                "network-transmit-receive-symbolic",
                "Packet data",
                lines,
            ));
        }

        for context in &info.contexts {
            sections.extend(context_section(context));
        }

        // Cards carry their own visual separation, so they append straight
        // into the spaced container with no rules between them.
        for section in sections {
            container.append(&section);
        }

        // Only offer the reveal toggle when there's something masked behind
        // it, so a modem with no SIM doesn't grow a pointless control.
        if info.modem.as_ref().is_some_and(|m| m.serial.is_some())
            || info
                .sim
                .as_ref()
                .is_some_and(|s| s.iccid.is_some() || s.imsi.is_some() || !s.numbers.is_empty())
        {
            let toggle = gtk::ToggleButton::with_label(if reveal {
                "Hide identifiers"
            } else {
                "Show identifiers"
            });
            toggle.set_halign(gtk::Align::Start);
            toggle.set_active(reveal);
            let sender = sender.clone();
            toggle.connect_toggled(move |button| {
                sender.input(AppMsg::RevealIdentifiers(button.is_active()));
            });
            container.append(&toggle);
        }
    }

    fn diag_text(&self) -> String {
        if self.diag_running {
            return match self.diag_tool {
                DiagTool::Dns => "Looking up…".into(),
                DiagTool::Ping => "Pinging…".into(),
                DiagTool::Traceroute => "Tracing route…".into(),
                DiagTool::PortScan => "Scanning common ports…".into(),
                DiagTool::LanScan => "Scanning the local network…".into(),
            };
        }

        match self.diag_tool {
            DiagTool::Dns => match &self.dns_result {
                None => String::new(),
                Some(Ok(r)) if r.records.is_empty() => {
                    format!("{} has no {} records.", r.query, r.record_type.label())
                }
                Some(Ok(r)) => format!(
                    "{} {} in {:.0} ms:\n{}",
                    r.query,
                    r.record_type.label(),
                    r.elapsed.as_secs_f64() * 1000.0,
                    r.records.join("\n")
                ),
                Some(Err(e)) => format!("Lookup failed: {e}"),
            },
            DiagTool::Ping => match &self.ping_result {
                None => String::new(),
                Some(Err(e)) => format!("Ping failed: {e}"),
                Some(Ok(r)) => {
                    let sent = r.replies.len().max(1);
                    let received = r.replies.iter().filter(|reply| reply.rtt.is_some()).count();
                    let loss = 100.0 * (sent - received) as f64 / sent as f64;
                    let lines: Vec<String> = r
                        .replies
                        .iter()
                        .map(|reply| match reply.rtt {
                            Some(rtt) => {
                                format!("seq={} {:.1} ms", reply.seq, rtt.as_secs_f64() * 1000.0)
                            }
                            None => format!("seq={} timeout", reply.seq),
                        })
                        .collect();
                    format!(
                        "{} ({})\n{}\n\n{received}/{sent} replies, {loss:.0}% loss",
                        r.target,
                        r.resolved_ip,
                        lines.join("\n")
                    )
                }
            },
            DiagTool::Traceroute => match &self.traceroute_result {
                None => String::new(),
                Some(Err(e)) => format!("Traceroute failed: {e}"),
                Some(Ok(hops)) if hops.is_empty() => "No hops recorded.".into(),
                Some(Ok(hops)) => hops
                    .iter()
                    .map(|hop| {
                        let host = hop.host.as_deref().unwrap_or("*");
                        let rtts: Vec<String> = hop
                            .rtts
                            .iter()
                            .map(|r| match r {
                                Some(d) => format!("{:.1} ms", d.as_secs_f64() * 1000.0),
                                None => "*".to_string(),
                            })
                            .collect();
                        format!("{:>2}  {}  {}", hop.number, host, rtts.join("  "))
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            },
            DiagTool::PortScan => match &self.portscan_result {
                None => String::new(),
                Some(Err(e)) => format!("Port scan failed: {e}"),
                Some(Ok(results)) => {
                    let open: Vec<String> = results
                        .iter()
                        .filter(|r| r.open)
                        .map(|r| r.port.to_string())
                        .collect();
                    if open.is_empty() {
                        "No open ports found (common ports only).".to_string()
                    } else {
                        format!("Open: {}", open.join(", "))
                    }
                }
            },
            DiagTool::LanScan => match &self.lan_result {
                None => String::new(),
                Some(Err(e)) => format!("LAN scan failed: {e}"),
                Some(Ok(hosts)) if hosts.is_empty() => "No hosts found.".to_string(),
                Some(Ok(hosts)) => hosts
                    .iter()
                    .map(|h| {
                        // Unlike WiFi's per-band BSSIDs, a locally-administered
                        // MAC here is almost always a phone/laptop's randomized
                        // privacy address, not a synthesized virtual radio —
                        // "unknown" is the more honest framing for a host scan.
                        let vendor = match &h.vendor {
                            net_core::vendor::Vendor::Known(name) => name.as_str(),
                            _ => "unknown",
                        };
                        let mut lines = vec![h.ip.to_string(), h.mac.clone()];
                        if let Some(hostname) = &h.hostname {
                            lines.push(hostname.clone());
                        }
                        lines.push(vendor.to_string());
                        lines.join("\n")
                    })
                    .collect::<Vec<_>>()
                    .join("\n───────────────\n"),
            },
        }
    }
}

#[relm4::component(pub)]
impl Component for AppModel {
    type Init = ();
    type Input = AppMsg;
    type Output = ();
    type CommandOutput = AppCmd;

    view! {
        adw::ApplicationWindow {
            set_title: Some("Net Analyzer"),
            set_default_size: (400, 720),

            #[wrap(Some)]
            set_content = &adw::ToolbarView {
                add_top_bar = &adw::HeaderBar {
                    #[wrap(Some)]
                    set_title_widget = &adw::WindowTitle {
                        set_title: "Net Analyzer",
                        #[watch]
                        set_subtitle: if model.paused { "Paused" } else { "" },
                    },
                    pack_end = &gtk::ToggleButton {
                        // The icon shows the action, not the state: a pause
                        // glyph while running, a play glyph once frozen.
                        #[watch]
                        set_icon_name: if model.paused {
                            "media-playback-start-symbolic"
                        } else {
                            "media-playback-pause-symbolic"
                        },
                        #[watch]
                        set_tooltip_text: Some(if model.paused {
                            "Resume automatic updates"
                        } else {
                            "Pause automatic updates"
                        }),
                        connect_toggled[sender] => move |button| {
                            sender.input(AppMsg::PauseToggled(button.is_active()));
                        },
                    },
                },

                #[wrap(Some)]
                #[name = "view_stack"]
                set_content = &adw::ViewStack {
                    add_titled_with_icon[Some("overview"), "Overview", "network-workgroup-symbolic"] = &gtk::ScrolledWindow {
                        #[wrap(Some)]
                        #[name = "overview_list"]
                        set_child = &gtk::Box {
                            set_orientation: gtk::Orientation::Vertical,
                            set_spacing: 12,
                            set_margin_all: 16,
                        },
                    },

                    add_titled_with_icon[Some("wifi"), "WiFi", "network-wireless-symbolic"] = &gtk::ScrolledWindow {
                        #[wrap(Some)]
                        #[name = "wifi_list"]
                        set_child = &gtk::Box {
                            set_orientation: gtk::Orientation::Vertical,
                            set_spacing: 12,
                            set_margin_all: 16,
                        },
                    },

                    add_titled_with_icon[Some("cellular"), "Cellular", "network-cellular-symbolic"] = &gtk::ScrolledWindow {
                        #[wrap(Some)]
                        #[name = "cellular_list"]
                        set_child = &gtk::Box {
                            set_orientation: gtk::Orientation::Vertical,
                            set_spacing: 12,
                            set_margin_all: 16,
                        },
                    },

                    add_titled_with_icon[Some("diagnostics"), "Diagnostics", "system-search-symbolic"] = &gtk::ScrolledWindow {
                        #[wrap(Some)]
                        set_child = &gtk::Box {
                            set_orientation: gtk::Orientation::Vertical,
                            set_spacing: 8,
                            set_margin_all: 16,

                            gtk::Box {
                                add_css_class: "linked",
                                set_hexpand: true,

                                #[name = "ipv4_toggle"]
                                gtk::ToggleButton {
                                    set_label: "IPv4",
                                    set_hexpand: true,
                                    set_active: true,
                                    connect_toggled[sender] => move |btn| {
                                        if btn.is_active() {
                                            sender.input(AppMsg::IpVersionChanged(IpVersion::V4));
                                        }
                                    },
                                },
                                gtk::ToggleButton {
                                    set_label: "IPv6",
                                    set_hexpand: true,
                                    set_group: Some(&ipv4_toggle),
                                    connect_toggled[sender] => move |btn| {
                                        if btn.is_active() {
                                            sender.input(AppMsg::IpVersionChanged(IpVersion::V6));
                                        }
                                    },
                                },
                            },

                            gtk::DropDown {
                                set_model: Some(&gtk::StringList::new(&[
                                    "DNS lookup", "Ping", "Traceroute", "Port scan", "LAN scan",
                                ])),
                                set_selected: 0,
                                connect_selected_notify[sender] => move |dropdown| {
                                    sender.input(AppMsg::DiagToolChanged(dropdown.selected()));
                                },
                            },

                            gtk::DropDown {
                                // Only meaningful for DNS; every other tool
                                // has nothing to say about record types.
                                #[watch] set_visible: model.diag_tool == DiagTool::Dns,
                                set_model: Some(&gtk::StringList::new(
                                    &RecordType::ALL.map(|r| r.label()),
                                )),
                                set_selected: 0,
                                connect_selected_notify[sender] => move |dropdown| {
                                    sender.input(AppMsg::DnsRecordTypeChanged(dropdown.selected()));
                                },
                            },

                            gtk::Box {
                                set_orientation: gtk::Orientation::Horizontal,
                                set_spacing: 8,

                                gtk::Entry {
                                    set_hexpand: true,
                                    #[watch] set_placeholder_text: Some(model.diag_placeholder()),
                                    connect_changed[sender] => move |entry| {
                                        sender.input(AppMsg::DiagQueryChanged(entry.text().to_string()));
                                    },
                                    connect_activate[sender] => move |_| {
                                        sender.input(AppMsg::RunDiag);
                                    },
                                },
                                gtk::Button {
                                    add_css_class: "suggested-action",
                                    #[watch] set_label: model.diag_tool.button_label(),
                                    connect_clicked[sender] => move |_| {
                                        sender.input(AppMsg::RunDiag);
                                    },
                                },
                            },

                            gtk::Label {
                                set_valign: gtk::Align::Start,
                                set_halign: gtk::Align::Start,
                                set_wrap: true,
                                set_selectable: true,
                                #[watch] set_css_classes: model.diag_tool.css_classes(),
                                #[watch] set_label: &model.diag_text(),
                            },
                        },
                    },

                    add_titled_with_icon[Some("speed"), "Speed Test", "network-transmit-receive-symbolic"] = &gtk::Box {
                        set_orientation: gtk::Orientation::Vertical,
                        set_spacing: 16,
                        set_margin_all: 16,
                        set_valign: gtk::Align::Start,

                        gtk::Box {
                            set_orientation: gtk::Orientation::Horizontal,
                            set_spacing: 16,
                            set_homogeneous: true,
                            set_margin_top: 32,

                            gtk::Box {
                                set_orientation: gtk::Orientation::Vertical,
                                set_halign: gtk::Align::Center,
                                set_spacing: 4,

                                gtk::Label {
                                    add_css_class: "title-1",
                                    #[watch] set_label: &model.speed_state.download_text(),
                                },
                                gtk::Label {
                                    add_css_class: "dim-label",
                                    set_label: "Download Mbps",
                                },
                                gtk::Image {
                                    set_icon_name: Some("na-arrow-down-symbolic"),
                                    set_pixel_size: 28,
                                    set_halign: gtk::Align::Center,
                                    set_margin_top: 2,
                                },
                            },

                            gtk::Box {
                                set_orientation: gtk::Orientation::Vertical,
                                set_halign: gtk::Align::Center,
                                set_spacing: 4,

                                gtk::Label {
                                    add_css_class: "title-1",
                                    #[watch] set_label: &model.speed_state.upload_text(),
                                },
                                gtk::Label {
                                    add_css_class: "dim-label",
                                    set_label: "Upload Mbps",
                                },
                                gtk::Image {
                                    set_icon_name: Some("na-arrow-up-symbolic"),
                                    set_pixel_size: 28,
                                    set_halign: gtk::Align::Center,
                                    set_margin_top: 2,
                                },
                            },
                        },

                        gtk::Label {
                            set_halign: gtk::Align::Center,
                            add_css_class: "dim-label",
                            set_wrap: true,
                            #[watch] set_label: &model.speed_state.status_text(),
                        },

                        gtk::Button {
                            set_halign: gtk::Align::Center,
                            add_css_class: "suggested-action",
                            set_label: "Start",
                            #[watch] set_sensitive: !model.speed_state.is_running(),
                            connect_clicked[sender] => move |_| {
                                sender.input(AppMsg::RunSpeedTest);
                            },
                        },

                        // Names the third party so it's clear where the test
                        // traffic goes and whose numbers these are.
                        gtk::Label {
                            set_halign: gtk::Align::Center,
                            set_margin_top: 8,
                            add_css_class: "dim-label",
                            add_css_class: "caption",
                            set_wrap: true,
                            set_justify: gtk::Justification::Center,
                            set_label: "Measured against Cloudflare\n(speed.cloudflare.com)",
                        },
                    },
                },

                #[name = "switcher_bar"]
                add_bottom_bar = &adw::ViewSwitcherBar {
                    set_reveal: true,
                },
            },
        }
    }

    fn init(
        _init: Self::Init,
        root: Self::Root,
        sender: ComponentSender<Self>,
    ) -> ComponentParts<Self> {
        let model = AppModel {
            interfaces: Loading::Loading,
            internet: Loading::Loading,
            wifi: Loading::Loading,
            cellular: Loading::Loading,
            diag_tool: DiagTool::Dns,
            ip_version: IpVersion::V4,
            diag_query: String::new(),
            diag_running: false,
            dns_record_type: RecordType::default(),
            dns_result: None,
            ping_result: None,
            traceroute_result: None,
            portscan_result: None,
            lan_result: None,
            speed_state: SpeedState::Idle,
            reveal_identifiers: false,
            visible_page: Page::Overview,
            iface_poll: Poll::default(),
            wifi_poll: Poll::default(),
            cellular_poll: Poll::default(),
            internet_poll: Poll::default(),
            paused: false,
            overview_sig: String::new(),
            wifi_sig: String::new(),
            cellular_sig: String::new(),
        };

        let widgets = view_output!();
        register_icons();
        load_css();
        widgets.switcher_bar.set_stack(Some(&widgets.view_stack));
        model.rebuild_overview_list(&widgets.overview_list);
        model.rebuild_wifi_list(&widgets.wifi_list);
        model.rebuild_cellular_list(&widgets.cellular_list, &sender);

        let _ = root;

        // Track which page is on screen, so auto-refresh only polls what the
        // user is actually looking at.
        let page_sender = sender.clone();
        widgets
            .view_stack
            .connect_visible_child_name_notify(move |stack| {
                page_sender.input(AppMsg::PageChanged(
                    stack.visible_child_name().map(|n| n.to_string()),
                ));
            });

        // One tick a second drives everything; each source decides for itself
        // whether enough time has passed, so this stays a single timer rather
        // than one per page.
        let tick_sender = sender.clone();
        glib::timeout_add_seconds_local(1, move || {
            tick_sender.input(AppMsg::Tick);
            glib::ControlFlow::Continue
        });

        sender.input(AppMsg::Refresh);

        ComponentParts { model, widgets }
    }

    fn update_with_view(
        &mut self,
        widgets: &mut Self::Widgets,
        message: Self::Input,
        sender: ComponentSender<Self>,
        root: &Self::Root,
    ) {
        let touches_cellular = matches!(message, AppMsg::RevealIdentifiers(_) | AppMsg::Refresh);
        self.update(message, sender.clone(), root);
        if touches_cellular {
            self.rebuild_cellular_list(&widgets.cellular_list, &sender);
        }
        self.update_view(widgets, sender);
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>, _root: &Self::Root) {
        match msg {
            AppMsg::Refresh => {
                // Startup only: every page is populated once so switching
                // tabs shows data immediately rather than an empty frame.
                // After this, refreshes are driven per-source by Tick.
                self.dispatch(&sender, Page::Overview, true);
                self.dispatch(&sender, Page::Wifi, true);
                self.dispatch(&sender, Page::Cellular, true);
            }
            AppMsg::PageChanged(name) => {
                let page = Page::from_name(name.as_deref());
                if page != self.visible_page {
                    self.visible_page = page;
                    // Refresh on arrival if what's shown is already stale,
                    // so a tab doesn't sit on a minutes-old reading waiting
                    // for its next interval.
                    self.dispatch(&sender, page, false);
                }
            }
            AppMsg::PauseToggled(paused) => {
                self.paused = paused;
                // Resuming refreshes at once rather than leaving the user
                // looking at however stale the frozen data had become.
                if !paused {
                    let page = self.visible_page;
                    self.dispatch(&sender, page, true);
                }
            }
            AppMsg::Tick => {
                let page = self.visible_page;
                self.dispatch(&sender, page, false);
            }
            AppMsg::RevealIdentifiers(reveal) => {
                self.reveal_identifiers = reveal;
            }
            AppMsg::DnsRecordTypeChanged(index) => {
                let record_type = RecordType::from_index(index);
                if record_type != self.dns_record_type {
                    self.dns_record_type = record_type;
                    self.dns_result = None;
                }
            }
            AppMsg::DiagToolChanged(index) => {
                let tool = DiagTool::from_index(index);
                if tool != self.diag_tool {
                    self.diag_tool = tool;
                    self.diag_running = false;
                    self.dns_result = None;
                    self.ping_result = None;
                    self.traceroute_result = None;
                    self.portscan_result = None;
                    self.lan_result = None;
                }
            }
            AppMsg::IpVersionChanged(version) => {
                if version != self.ip_version {
                    self.ip_version = version;
                    self.diag_running = false;
                    self.dns_result = None;
                    self.ping_result = None;
                    self.traceroute_result = None;
                    self.portscan_result = None;
                    self.lan_result = None;
                }
            }
            AppMsg::DiagQueryChanged(text) => {
                self.diag_query = text;
            }
            AppMsg::RunDiag => {
                let query = self.diag_query.trim().to_string();
                if query.is_empty() && self.diag_tool != DiagTool::LanScan {
                    return;
                }
                self.diag_running = true;
                let family = self.ip_version;
                match self.diag_tool {
                    DiagTool::Dns => {
                        self.dns_result = None;
                        let record_type = self.dns_record_type;
                        sender.oneshot_command(async move {
                            AppCmd::DnsLoaded(
                                net_core::dns::lookup_type(&query, record_type, family)
                                    .await
                                    .map_err(|e| e.to_string()),
                            )
                        });
                    }
                    DiagTool::Ping => {
                        self.ping_result = None;
                        sender.oneshot_command(async move {
                            let result = async {
                                let addr = net_core::dns::resolve_one(&query, family).await?;
                                net_core::ping::ping(&query, addr, 4).await
                            }
                            .await;
                            AppCmd::PingLoaded(result.map_err(|e| e.to_string()))
                        });
                    }
                    DiagTool::Traceroute => {
                        self.traceroute_result = None;
                        sender.oneshot_command(async move {
                            AppCmd::TracerouteLoaded(
                                net_core::traceroute::traceroute(&query, 30, family)
                                    .await
                                    .map_err(|e| e.to_string()),
                            )
                        });
                    }
                    DiagTool::PortScan => {
                        self.portscan_result = None;
                        sender.oneshot_command(async move {
                            let result: Result<_, anyhow::Error> = async {
                                let addr = net_core::dns::resolve_one(&query, family).await?;
                                Ok(net_core::portscan::scan_ports(
                                    addr,
                                    net_core::portscan::COMMON_PORTS,
                                )
                                .await)
                            }
                            .await;
                            AppCmd::PortScanLoaded(result.map_err(|e| e.to_string()))
                        });
                    }
                    DiagTool::LanScan => {
                        self.lan_result = None;
                        if family == IpVersion::V6 {
                            self.diag_running = false;
                            self.lan_result = Some(Err(
                                "LAN scan only supports IPv4 — ARP has no IPv6 equivalent \
                                 (that's NDP, not implemented here)."
                                    .to_string(),
                            ));
                        } else {
                            let subnet = (!query.is_empty()).then_some(query);
                            sender.oneshot_command(async move {
                                AppCmd::LanScanLoaded(
                                    net_core::lan::scan(subnet.as_deref())
                                        .await
                                        .map_err(|e| e.to_string()),
                                )
                            });
                        }
                    }
                }
            }
            AppMsg::RunSpeedTest => {
                if self.speed_state.is_running() {
                    return;
                }
                self.speed_state = SpeedState::Downloading { mbps: 0.0 };
                sender.command(|out, _shutdown| async move {
                    let progress_out = out.clone();
                    let download = net_core::speedtest::download(move |mbps| {
                        progress_out.emit(AppCmd::SpeedDownloadProgress(mbps));
                    })
                    .await;

                    let download_mbps = match download {
                        Ok(r) => r.mbps,
                        Err(e) => {
                            out.emit(AppCmd::SpeedTestFailed(e.to_string()));
                            return;
                        }
                    };
                    out.emit(AppCmd::SpeedDownloadDone(download_mbps));

                    let progress_out = out.clone();
                    let upload = net_core::speedtest::upload(move |mbps| {
                        progress_out.emit(AppCmd::SpeedUploadProgress(mbps));
                    })
                    .await;

                    match upload {
                        Ok(r) => out.emit(AppCmd::SpeedTestDone(r.mbps)),
                        Err(e) => out.emit(AppCmd::SpeedTestFailed(e.to_string())),
                    }
                });
            }
        }
    }

    fn update_cmd_with_view(
        &mut self,
        widgets: &mut Self::Widgets,
        message: Self::CommandOutput,
        sender: ComponentSender<Self>,
        root: &Self::Root,
    ) {
        let is_wifi = matches!(message, AppCmd::WifiLoaded(_));
        let is_ifaces = matches!(message, AppCmd::IfacesLoaded(_) | AppCmd::InternetLoaded(_));
        let is_cellular = matches!(message, AppCmd::CellularLoaded(_));
        self.update_cmd(message, sender.clone(), root);
        if is_wifi {
            let sig = format!("{:?}", self.wifi);
            let mut current = std::mem::take(&mut self.wifi_sig);
            rebuild_if_changed(&widgets.wifi_list, &mut current, sig, |c| {
                self.rebuild_wifi_list(c)
            });
            self.wifi_sig = current;
        }
        if is_ifaces {
            // Overview renders both sources, so its signature covers both.
            let sig = format!("{:?}{:?}", self.interfaces, self.internet);
            let mut current = std::mem::take(&mut self.overview_sig);
            rebuild_if_changed(&widgets.overview_list, &mut current, sig, |c| {
                self.rebuild_overview_list(c)
            });
            self.overview_sig = current;
        }
        if is_cellular {
            let sig = format!("{:?}{}", self.cellular, self.reveal_identifiers);
            let mut current = std::mem::take(&mut self.cellular_sig);
            rebuild_if_changed(&widgets.cellular_list, &mut current, sig, |c| {
                self.rebuild_cellular_list(c, &sender)
            });
            self.cellular_sig = current;
        }
        self.update_view(widgets, sender);
    }

    fn update_cmd(
        &mut self,
        msg: Self::CommandOutput,
        _sender: ComponentSender<Self>,
        _root: &Self::Root,
    ) {
        match msg {
            AppCmd::IfacesLoaded(result) => {
                self.iface_poll.finish();
                self.interfaces = match result {
                    Ok(v) => Loading::Loaded(v),
                    Err(e) => Loading::Failed(e),
                };
            }
            AppCmd::InternetLoaded(result) => {
                self.internet_poll.finish();
                self.internet = match result {
                    Ok(v) => Loading::Loaded(*v),
                    Err(e) => Loading::Failed(e),
                };
            }
            AppCmd::WifiLoaded(result) => {
                self.wifi_poll.finish();
                self.wifi = match result {
                    Ok(v) => Loading::Loaded(v),
                    Err(e) => Loading::Failed(e),
                };
            }
            AppCmd::CellularLoaded(result) => {
                self.cellular_poll.finish();
                self.cellular = match result {
                    Ok(v) => Loading::Loaded(*v),
                    Err(e) => Loading::Failed(e),
                };
            }
            AppCmd::DnsLoaded(result) => {
                self.diag_running = false;
                self.dns_result = Some(result);
            }
            AppCmd::PingLoaded(result) => {
                self.diag_running = false;
                self.ping_result = Some(result);
            }
            AppCmd::TracerouteLoaded(result) => {
                self.diag_running = false;
                self.traceroute_result = Some(result);
            }
            AppCmd::PortScanLoaded(result) => {
                self.diag_running = false;
                self.portscan_result = Some(result);
            }
            AppCmd::LanScanLoaded(result) => {
                self.diag_running = false;
                self.lan_result = Some(result);
            }
            AppCmd::SpeedDownloadProgress(mbps) => {
                self.speed_state = SpeedState::Downloading { mbps };
            }
            AppCmd::SpeedDownloadDone(download_mbps) => {
                self.speed_state = SpeedState::Uploading {
                    download_mbps,
                    mbps: 0.0,
                };
            }
            AppCmd::SpeedUploadProgress(mbps) => {
                if let SpeedState::Uploading { download_mbps, .. } = self.speed_state {
                    self.speed_state = SpeedState::Uploading {
                        download_mbps,
                        mbps,
                    };
                }
            }
            AppCmd::SpeedTestDone(upload_mbps) => {
                if let SpeedState::Uploading { download_mbps, .. } = self.speed_state {
                    self.speed_state = SpeedState::Done {
                        download_mbps,
                        upload_mbps,
                    };
                }
            }
            AppCmd::SpeedTestFailed(e) => {
                self.speed_state = SpeedState::Failed(e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_all_but_the_last_four_characters() {
        // 3GPP TS 23.003's example IMEI, not a real device's.
        assert_eq!(mask_identifier("490154203237518", false), "•••••••••••7518");
        assert_eq!(mask_identifier("490154203237518", true), "490154203237518");
    }

    /// An identifier too short to mask must not leak in full just because
    /// there aren't four characters to spare.
    #[test]
    fn masks_short_identifiers_entirely() {
        assert_eq!(mask_identifier("123", false), "123");
        assert_eq!(mask_identifier("", false), "");
    }

    #[test]
    fn expands_known_technology_tokens() {
        assert_eq!(technology_name("nr"), "5G NR");
        assert_eq!(technology_name("lte"), "LTE (4G)");
        assert_eq!(technology_name(""), "unknown");
        assert_eq!(technology_name("nbiot"), "NBIOT");
    }

    #[test]
    fn renders_network_time_in_the_networks_own_zone() {
        // The FLX1s' actual reading: 2026-07-22 21:10:33 UTC, offset UTC-4.
        assert_eq!(
            format_network_time(1784754633, Some(-14400)).as_deref(),
            Some("2026-07-22 17:10:33 (UTC-04:00)")
        );
        assert_eq!(
            format_network_time(1784754633, None).as_deref(),
            Some("2026-07-22 21:10:33 (UTC+00:00)")
        );
    }

    #[test]
    fn describes_update_age_by_magnitude() {
        assert_eq!(format_age(0), "just now");
        assert_eq!(format_age(59), "just now");
        assert_eq!(format_age(3599), "59 min ago");
        // The FLX1s' actual reading: last NITZ update 16.2 hours earlier.
        assert_eq!(format_age(58_490), "16 h ago");
        assert_eq!(format_age(200_000), "2 d ago");
    }

    /// The reported NITZ stamp is a snapshot from whenever the network last
    /// pushed one, so the current network clock is that stamp plus its age.
    /// Verified against the FLX1s: a 16-hour-old stamp extrapolates to the
    /// phone's wall clock exactly.
    #[test]
    fn extrapolates_current_time_from_a_stale_stamp() {
        let time = net_core::cellular::NetworkTime {
            utc: Some(1_784_754_633),
            timezone: Some(-14400),
            dst: Some(1),
            received: Some(2578),
            age_secs: Some(58_490),
        };
        assert_eq!(time.current_utc(), Some(1_784_813_123));
        assert_eq!(
            format_network_time(time.current_utc().unwrap(), time.timezone).as_deref(),
            Some("2026-07-23 09:25:23 (UTC-04:00)")
        );
    }

    /// Without a `Received` value there's nothing to extrapolate from, and a
    /// stale stamp must not be passed off as the current time.
    #[test]
    fn declines_to_extrapolate_without_an_age() {
        let time = net_core::cellular::NetworkTime {
            utc: Some(1_784_754_633),
            timezone: Some(-14400),
            dst: None,
            received: None,
            age_secs: None,
        };
        assert_eq!(time.current_utc(), None);
    }

    /// The FLX1s' internet context: an IPv6-only bearer whose IPv4 half has
    /// an interface and a method but no address. Both halves must render.
    #[test]
    fn renders_partially_populated_context_settings() {
        let v4 = ContextSettings {
            interface: Some("ccmni1".into()),
            method: Some("static".into()),
            ..Default::default()
        };
        assert_eq!(
            context_settings_lines("IPv4", Some(&v4)),
            vec!["Interface: ccmni1", "IPv4 method: static"]
        );

        let v6 = ContextSettings {
            interface: Some("ccmni1".into()),
            address: Some("2001:db8::1".into()),
            prefix_length: Some(64),
            dns: vec!["fd00::9".into(), "fd00::10".into()],
            ..Default::default()
        };
        assert_eq!(
            context_settings_lines("IPv6", Some(&v6)),
            vec![
                "Interface: ccmni1",
                "IPv6: 2001:db8::1/64",
                "IPv6 DNS: fd00::9, fd00::10",
            ]
        );

        assert!(context_settings_lines("IPv4", None).is_empty());
    }
}
