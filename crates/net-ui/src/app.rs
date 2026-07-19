use adw::prelude::*;
use relm4::gtk;
use relm4::prelude::*;

use net_core::cellular::CellularInfo;
use net_core::dns::DnsLookup;
use net_core::iface::Interface;
use net_core::wifi::WifiInfo;

#[derive(Debug)]
enum Loading<T> {
    Loading,
    Loaded(T),
    Failed(String),
}

pub struct AppModel {
    interfaces: Loading<Vec<Interface>>,
    wifi: Loading<WifiInfo>,
    cellular: Loading<CellularInfo>,
    dns_query: String,
    dns_result: Option<Result<DnsLookup, String>>,
}

#[derive(Debug)]
pub enum AppMsg {
    Refresh,
    DnsQueryChanged(String),
    RunDnsLookup,
}

#[derive(Debug)]
pub enum AppCmd {
    IfacesLoaded(Result<Vec<Interface>, String>),
    WifiLoaded(Result<WifiInfo, String>),
    CellularLoaded(Result<CellularInfo, String>),
    DnsLoaded(Result<DnsLookup, String>),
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
                    let addrs = if i.addresses.is_empty() {
                        "no addresses".to_string()
                    } else {
                        i.addresses.join(", ")
                    };
                    format!(
                        "<b>{}</b> — {}\n{}\n{}",
                        i.name,
                        i.operstate,
                        i.mac.as_deref().unwrap_or("no MAC"),
                        addrs
                    )
                })
                .collect::<Vec<_>>()
                .join("\n\n"),
        }
    }

    fn wifi_text(&self) -> String {
        match &self.wifi {
            Loading::Loading => "Scanning…".into(),
            Loading::Failed(e) => format!("WiFi unavailable: {e}"),
            Loading::Loaded(info) => {
                let connected = info
                    .connected_ssid
                    .as_deref()
                    .map(|s| format!("Connected: <b>{s}</b>\n\n"))
                    .unwrap_or_default();
                let scan = if info.access_points.is_empty() {
                    "No networks found.".to_string()
                } else {
                    info.access_points
                        .iter()
                        .map(|ap| {
                            let ssid = if ap.ssid.is_empty() {
                                "(hidden)"
                            } else {
                                ap.ssid.as_str()
                            };
                            format!(
                                "{ssid} — {}% · {} MHz · {}",
                                ap.strength, ap.frequency, ap.security
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                format!("{connected}{scan}")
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

    fn dns_text(&self) -> String {
        match &self.dns_result {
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
                        set_child = &gtk::Label {
                            set_margin_all: 16,
                            set_valign: gtk::Align::Start,
                            set_halign: gtk::Align::Start,
                            set_wrap: true,
                            set_use_markup: true,
                            set_selectable: true,
                            #[watch] set_label: &model.wifi_text(),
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

                    add_titled_with_icon[Some("diagnostics"), "Diagnostics", "system-search-symbolic"] = &gtk::Box {
                        set_orientation: gtk::Orientation::Vertical,
                        set_spacing: 8,
                        set_margin_all: 16,

                        gtk::Box {
                            set_orientation: gtk::Orientation::Horizontal,
                            set_spacing: 8,

                            gtk::Entry {
                                set_hexpand: true,
                                set_placeholder_text: Some("Hostname, e.g. example.com"),
                                connect_changed[sender] => move |entry| {
                                    sender.input(AppMsg::DnsQueryChanged(entry.text().to_string()));
                                },
                                connect_activate[sender] => move |_| {
                                    sender.input(AppMsg::RunDnsLookup);
                                },
                            },

                            gtk::Button {
                                set_label: "Lookup",
                                add_css_class: "suggested-action",
                                connect_clicked[sender] => move |_| {
                                    sender.input(AppMsg::RunDnsLookup);
                                },
                            },
                        },

                        gtk::Label {
                            set_valign: gtk::Align::Start,
                            set_halign: gtk::Align::Start,
                            set_wrap: true,
                            set_selectable: true,
                            #[watch] set_label: &model.dns_text(),
                        },

                        gtk::Label {
                            set_valign: gtk::Align::Start,
                            set_halign: gtk::Align::Start,
                            set_wrap: true,
                            add_css_class: "dim-label",
                            set_label: "Ping, traceroute, and port scan land in phase 2, once CAP_NET_RAW packaging is sorted.",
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
            dns_query: String::new(),
            dns_result: None,
        };

        let widgets = view_output!();
        widgets.switcher_bar.set_stack(Some(&widgets.view_stack));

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
            AppMsg::DnsQueryChanged(text) => {
                self.dns_query = text;
            }
            AppMsg::RunDnsLookup => {
                let query = self.dns_query.trim().to_string();
                if query.is_empty() {
                    return;
                }
                sender.oneshot_command(async move {
                    AppCmd::DnsLoaded(
                        net_core::dns::lookup(&query).await.map_err(|e| e.to_string()),
                    )
                });
            }
        }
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
                self.dns_result = Some(result);
            }
        }
    }
}
