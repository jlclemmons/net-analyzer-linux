use adw::prelude::*;
use relm4::gtk;
use relm4::gtk::glib;
use relm4::prelude::*;

use net_core::cellular::CellularInfo;
use net_core::dns::DnsLookup;
use net_core::iface::Interface;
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
}

impl DiagTool {
    const ALL: [DiagTool; 4] = [
        DiagTool::Dns,
        DiagTool::Ping,
        DiagTool::Traceroute,
        DiagTool::PortScan,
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
        }
    }

    /// Only traceroute's hop table needs fixed-width alignment; forcing it
    /// on every tool's output made the result box's font feel inconsistent
    /// with the rest of the app.
    fn css_classes(&self) -> &'static [&'static str] {
        match self {
            DiagTool::Traceroute => &["monospace"],
            _ => &[],
        }
    }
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
    Downloading { mbps: f64 },
    Uploading { download_mbps: f64, mbps: f64 },
    Done { download_mbps: f64, upload_mbps: f64 },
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

pub struct AppModel {
    interfaces: Loading<Vec<Interface>>,
    wifi: Loading<WifiInfo>,
    cellular: Loading<CellularInfo>,
    diag_tool: DiagTool,
    ip_version: IpVersion,
    diag_query: String,
    diag_running: bool,
    dns_result: Option<Result<DnsLookup, String>>,
    ping_result: Option<Result<PingResult, String>>,
    traceroute_result: Option<Result<Vec<Hop>, String>>,
    portscan_result: Option<Result<Vec<PortResult>, String>>,
    speed_state: SpeedState,
}

#[derive(Debug)]
pub enum AppMsg {
    Refresh,
    DiagToolChanged(u32),
    IpVersionChanged(IpVersion),
    DiagQueryChanged(String),
    RunDiag,
    RunSpeedTest,
}

#[derive(Debug)]
pub enum AppCmd {
    IfacesLoaded(Result<Vec<Interface>, String>),
    WifiLoaded(Result<WifiInfo, String>),
    CellularLoaded(Result<CellularInfo, String>),
    DnsLoaded(Result<DnsLookup, String>),
    PingLoaded(Result<PingResult, String>),
    TracerouteLoaded(Result<Vec<Hop>, String>),
    PortScanLoaded(Result<Vec<PortResult>, String>),
    SpeedDownloadProgress(f64),
    SpeedDownloadDone(f64),
    SpeedUploadProgress(f64),
    SpeedTestDone(f64),
    SpeedTestFailed(String),
}

impl AppModel {
    fn overview_text(&self) -> String {
        match &self.interfaces {
            Loading::Loading => "Loading interfaces…".into(),
            Loading::Failed(e) => format!("Failed to list interfaces: {e}"),
            Loading::Loaded(ifaces) if ifaces.is_empty() => "No interfaces found.".into(),
            Loading::Loaded(ifaces) => ifaces
                .iter()
                .map(|i| {
                    let kind = if i.is_wireless { "WiFi" } else { "Ethernet" };
                    let addrs = if i.addresses.is_empty() {
                        "none".to_string()
                    } else {
                        i.addresses.join(", ")
                    };

                    let mut lines = vec![
                        format!("<b>{}</b> — {kind}", escape(&i.name)),
                        format!("State: {}", i.operstate),
                        format!("MAC: {}", i.mac.as_deref().unwrap_or("none")),
                        format!("IP: {addrs}"),
                    ];
                    if let Some(mtu) = i.mtu {
                        lines.push(format!("MTU: {mtu}"));
                    }
                    if let Some(speed) = i.speed_mbps {
                        lines.push(format!("Link speed: {speed} Mbps"));
                    }
                    lines.push(format!("Received: {}", format_bytes(i.rx_bytes)));
                    lines.push(format!("Sent: {}", format_bytes(i.tx_bytes)));

                    lines.join("\n")
                })
                .collect::<Vec<_>>()
                .join("\n\n"),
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
                    let connected = gtk::Label::new(None);
                    connected.set_markup(&format!("Connected: <b>{}</b>", escape(ssid)));
                    connected.set_halign(gtk::Align::Start);
                    connected.set_wrap(true);
                    container.append(&connected);
                    container.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
                }

                if info.networks.is_empty() {
                    container.append(&status_label("No networks found."));
                    return;
                }

                for (i, network) in info.networks.iter().enumerate() {
                    if i > 0 {
                        container.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
                    }

                    let row = gtk::Box::new(gtk::Orientation::Vertical, 2);

                    let name = if network.ssid.is_empty() {
                        "(hidden)".to_string()
                    } else {
                        escape(&network.ssid)
                    };
                    let title = gtk::Label::new(None);
                    title.set_markup(&format!("<b>{name}</b> — {}", escape(&network.security)));
                    title.set_halign(gtk::Align::Start);
                    title.set_wrap(true);
                    row.append(&title);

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

                    container.append(&row);
                }
            }
        }
    }

    fn cellular_text(&self) -> String {
        match &self.cellular {
            Loading::Loading => "Querying modem…".into(),
            Loading::Failed(e) => format!("Cellular unavailable: {e}"),
            Loading::Loaded(info) => {
                let modem = info.modem.as_deref().unwrap_or("No modem found");
                match &info.network {
                    Some(net) => format!(
                        "Modem: {}\nOperator: {}\nStatus: {}\nTechnology: {}\nSignal: {}%",
                        modem, net.operator, net.status, net.technology, net.strength
                    ),
                    None => format!("Modem: {modem}\nNo network registration info."),
                }
            }
        }
    }

    fn diag_text(&self) -> String {
        if self.diag_running {
            return match self.diag_tool {
                DiagTool::Dns => "Looking up…".into(),
                DiagTool::Ping => "Pinging…".into(),
                DiagTool::Traceroute => "Tracing route…".into(),
                DiagTool::PortScan => "Scanning common ports…".into(),
            };
        }

        match self.diag_tool {
            DiagTool::Dns => match &self.dns_result {
                None => String::new(),
                Some(Ok(r)) => format!(
                    "{} resolved in {:.0} ms:\n{}",
                    r.query,
                    r.elapsed.as_secs_f64() * 1000.0,
                    r.addresses
                        .iter()
                        .map(|a| a.to_string())
                        .collect::<Vec<_>>()
                        .join("\n")
                ),
                Some(Err(e)) => format!("Lookup failed: {e}"),
            },
            DiagTool::Ping => match &self.ping_result {
                None => String::new(),
                Some(Err(e)) => format!("Ping failed: {e}"),
                Some(Ok(r)) => {
                    let sent = r.replies.len().max(1);
                    let received =
                        r.replies.iter().filter(|reply| reply.rtt.is_some()).count();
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
                    },
                    pack_end = &gtk::Button {
                        set_icon_name: "view-refresh-symbolic",
                        set_tooltip_text: Some("Refresh"),
                        connect_clicked[sender] => move |_| {
                            sender.input(AppMsg::Refresh);
                        },
                    },
                },

                #[wrap(Some)]
                #[name = "view_stack"]
                set_content = &adw::ViewStack {
                    add_titled_with_icon[Some("overview"), "Overview", "network-workgroup-symbolic"] = &gtk::ScrolledWindow {
                        #[wrap(Some)]
                        set_child = &gtk::Label {
                            set_margin_all: 16,
                            set_valign: gtk::Align::Start,
                            set_halign: gtk::Align::Start,
                            set_wrap: true,
                            set_use_markup: true,
                            set_selectable: true,
                            #[watch] set_label: &model.overview_text(),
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
                        set_child = &gtk::Label {
                            set_margin_all: 16,
                            set_valign: gtk::Align::Start,
                            set_halign: gtk::Align::Start,
                            set_wrap: true,
                            set_selectable: true,
                            #[watch] set_label: &model.cellular_text(),
                        },
                    },

                    add_titled_with_icon[Some("diagnostics"), "Diagnostics", "system-search-symbolic"] = &gtk::ScrolledWindow {
                        #[wrap(Some)]
                        set_child = &gtk::Box {
                            set_orientation: gtk::Orientation::Vertical,
                            set_spacing: 8,
                            set_margin_all: 16,

                            gtk::DropDown {
                                set_model: Some(&gtk::StringList::new(&[
                                    "DNS lookup", "Ping", "Traceroute", "Port scan",
                                ])),
                                set_selected: 0,
                                connect_selected_notify[sender] => move |dropdown| {
                                    sender.input(AppMsg::DiagToolChanged(dropdown.selected()));
                                },
                            },

                            gtk::Box {
                                add_css_class: "linked",
                                set_halign: gtk::Align::Start,

                                #[name = "ipv4_toggle"]
                                gtk::ToggleButton {
                                    set_label: "IPv4",
                                    set_active: true,
                                    connect_toggled[sender] => move |btn| {
                                        if btn.is_active() {
                                            sender.input(AppMsg::IpVersionChanged(IpVersion::V4));
                                        }
                                    },
                                },
                                gtk::ToggleButton {
                                    set_label: "IPv6",
                                    set_group: Some(&ipv4_toggle),
                                    connect_toggled[sender] => move |btn| {
                                        if btn.is_active() {
                                            sender.input(AppMsg::IpVersionChanged(IpVersion::V6));
                                        }
                                    },
                                },
                            },

                            gtk::Box {
                                set_orientation: gtk::Orientation::Horizontal,
                                set_spacing: 8,

                                gtk::Entry {
                                    set_hexpand: true,
                                    set_placeholder_text: Some("Host or IP"),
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
            wifi: Loading::Loading,
            cellular: Loading::Loading,
            diag_tool: DiagTool::Dns,
            ip_version: IpVersion::V4,
            diag_query: String::new(),
            diag_running: false,
            dns_result: None,
            ping_result: None,
            traceroute_result: None,
            portscan_result: None,
            speed_state: SpeedState::Idle,
        };

        let widgets = view_output!();
        widgets.switcher_bar.set_stack(Some(&widgets.view_stack));
        model.rebuild_wifi_list(&widgets.wifi_list);

        let _ = root;
        sender.input(AppMsg::Refresh);

        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>, _root: &Self::Root) {
        match msg {
            AppMsg::Refresh => {
                self.interfaces = Loading::Loading;
                self.wifi = Loading::Loading;
                self.cellular = Loading::Loading;

                sender.oneshot_command(async {
                    AppCmd::IfacesLoaded(
                        net_core::iface::list_interfaces().map_err(|e| e.to_string()),
                    )
                });
                sender.oneshot_command(async {
                    AppCmd::WifiLoaded(net_core::wifi::fetch().await.map_err(|e| e.to_string()))
                });
                sender.oneshot_command(async {
                    AppCmd::CellularLoaded(
                        net_core::cellular::fetch().await.map_err(|e| e.to_string()),
                    )
                });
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
                }
            }
            AppMsg::DiagQueryChanged(text) => {
                self.diag_query = text;
            }
            AppMsg::RunDiag => {
                let query = self.diag_query.trim().to_string();
                if query.is_empty() {
                    return;
                }
                self.diag_running = true;
                let family = self.ip_version;
                match self.diag_tool {
                    DiagTool::Dns => {
                        self.dns_result = None;
                        sender.oneshot_command(async move {
                            AppCmd::DnsLoaded(
                                net_core::dns::lookup(&query, family)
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
                }
            }
            AppMsg::RunSpeedTest => {
                if self.speed_state.is_running() {
                    return;
                }
                self.speed_state = SpeedState::Downloading { mbps: 0.0 };
                sender.command(|out, _shutdown| async move {
                    let download = net_core::speedtest::download(|mbps| {
                        out.emit(AppCmd::SpeedDownloadProgress(mbps));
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

                    let upload = net_core::speedtest::upload(|mbps| {
                        out.emit(AppCmd::SpeedUploadProgress(mbps));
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
        self.update_cmd(message, sender.clone(), root);
        if is_wifi {
            self.rebuild_wifi_list(&widgets.wifi_list);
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
                self.interfaces = match result {
                    Ok(v) => Loading::Loaded(v),
                    Err(e) => Loading::Failed(e),
                };
            }
            AppCmd::WifiLoaded(result) => {
                self.wifi = match result {
                    Ok(v) => Loading::Loaded(v),
                    Err(e) => Loading::Failed(e),
                };
            }
            AppCmd::CellularLoaded(result) => {
                self.cellular = match result {
                    Ok(v) => Loading::Loaded(v),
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
                    self.speed_state = SpeedState::Uploading { download_mbps, mbps };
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
