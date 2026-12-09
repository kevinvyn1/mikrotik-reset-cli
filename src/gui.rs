use crate::discovery::{discover_detailed, FoundDevice};
use crate::local_config::{load_local_config, reset_local_config, save_local_config, LocalConfig};
use crate::routeros_api::RouterOsClient;
use crate::updater::{check_latest_release, current_version, download_and_apply_update, ReleaseInfo};
use eframe::egui::{self, Color32, RichText, Stroke};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

const BG: Color32 = Color32::from_rgb(20, 22, 26);
const CARD: Color32 = Color32::from_rgb(30, 33, 39);
const INPUT_BG: Color32 = Color32::from_rgb(24, 26, 31);
const BTN: Color32 = Color32::from_rgb(44, 48, 56);
const BTN_H: Color32 = Color32::from_rgb(58, 63, 73);
const BTN_A: Color32 = Color32::from_rgb(72, 78, 90);
const WHITE: Color32 = Color32::from_rgb(248, 250, 252);
const MUTED: Color32 = Color32::from_rgb(148, 156, 168);

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Quick,
    Custom,
    Scan,
}

#[derive(PartialEq, Clone, Copy)]
enum CustomTab {
    PortIp,
    Hotspot,
    Pass,
    DnsNat,
    Reset,
    Profil,
}

enum Msg {
    Log(String),
    Ports(Vec<(String, String, bool)>),
    Scan(Vec<FoundDevice>),
    UpdateAvailable(ReleaseInfo),
    UpdateProgress(usize, Option<usize>),
    UpdateError(String),
    Done,
}

struct App {
    tab: Tab,
    ctab: CustomTab,
    h: String,
    pt: String,
    tls: bool,
    u: String,
    pw: String,
    wan: String,
    lan_cidr: String,
    iface: String,
    dyn_ip: bool,
    static_cidr: String,
    static_gw: String,
    dhcp_srv: bool,
    hs_iface: String,
    hs_cidr: String,
    hs_dns: String,
    hs_u: String,
    hs_p: String,
    tu: String,
    np: String,
    dns_s: String,
    keep_u: bool,
    no_def: bool,
    cp: PathBuf,
    pr: String,
    ek: String,
    ports: Vec<(String, String, bool)>,
    devs: Vec<FoundDevice>,
    sel_dev: usize,
    rst_step: u8,
    rst_txt: String,
    logs: Vec<String>,
    busy: bool,
    upd_info: Option<ReleaseInfo>,
    upd_got: usize,
    upd_tot: Option<usize>,
    upd_err: Option<String>,
    upd_started: bool,
    rx: Receiver<Msg>,
    tx: Sender<Msg>,
}

impl App {
    fn new(cp: PathBuf, pr: String, ek: String) -> Self {
        let cfg = load_local_config(&cp, &pr, if ek.is_empty() { None } else { Some(&ek) })
            .unwrap_or_default();
        let tls = cfg.tls.unwrap_or(false);
        let pt = cfg.port.unwrap_or(if tls { 8729 } else { 8728 }).to_string();
        let (tx, rx) = mpsc::channel();
        Self {
            tab: Tab::Quick,
            ctab: CustomTab::PortIp,
            h: cfg.host.unwrap_or_else(|| "192.168.88.1".to_string()),
            pt,
            tls,
            u: cfg.user.unwrap_or_else(|| "admin".to_string()),
            pw: String::new(),
            wan: "ether1".to_string(),
            lan_cidr: "192.168.88.1/24".to_string(),
            iface: "ether1".to_string(),
            dyn_ip: true,
            static_cidr: "192.168.10.1/24".to_string(),
            static_gw: String::new(),
            dhcp_srv: true,
            hs_iface: "wlan1".to_string(),
            hs_cidr: "10.5.50.1/24".to_string(),
            hs_dns: "hotspot.local".to_string(),
            hs_u: "admin".to_string(),
            hs_p: "1234".to_string(),
            tu: "admin".to_string(),
            np: String::new(),
            dns_s: "8.8.8.8,1.1.1.1".to_string(),
            keep_u: true,
            no_def: false,
            cp,
            pr,
            ek,
            ports: Vec::new(),
            devs: Vec::new(),
            sel_dev: 0,
            rst_step: 0,
            rst_txt: String::new(),
            logs: vec![format!("v{} siap.", current_version())],
            busy: false,
            upd_info: None,
            upd_got: 0,
            upd_tot: None,
            upd_err: None,
            upd_started: false,
            rx,
            tx,
        }
    }

    fn log(&mut self, s: impl Into<String>) {
        self.logs.push(s.into());
        if self.logs.len() > 60 {
            self.logs.remove(0);
        }
    }

    fn port_num(&self) -> u16 {
        self.pt.trim().parse::<u16>().unwrap_or(if self.tls { 8729 } else { 8728 })
    }

    fn spawn(&mut self, ctx: &egui::Context, f: impl FnOnce(Sender<Msg>) + Send + 'static) {
        if self.busy {
            return;
        }
        self.busy = true;
        let tx = self.tx.clone();
        let c = ctx.clone();
        thread::spawn(move || {
            f(tx.clone());
            let _ = tx.send(Msg::Done);
            c.request_repaint();
        });
    }
}

pub fn run_gui(cp: &Path, pr: &str, ek: Option<&str>) -> Result<(), String> {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([740.0, 580.0])
            .with_min_inner_size([620.0, 480.0]),
        ..Default::default()
    };
    let cp = cp.to_path_buf();
    let pr = pr.to_string();
    let ek = ek.unwrap_or("").to_string();
    eframe::run_native(
        "MikroTik Control",
        opts,
        Box::new(move |cc| {
            setup_style(&cc.egui_ctx);
            let app = App::new(cp, pr, ek);
            let tx = app.tx.clone();
            let c = cc.egui_ctx.clone();
            thread::spawn(move || {
                if let Ok(Some(rel)) = check_latest_release() {
                    let _ = tx.send(Msg::UpdateAvailable(rel));
                    c.request_repaint();
                }
            });
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| format!("GUI error: {e}"))
}

fn setup_style(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.window_fill = BG;
    v.panel_fill = BG;
    v.extreme_bg_color = INPUT_BG;
    v.window_stroke = Stroke::NONE;
    v.widgets.noninteractive.bg_fill = CARD;
    v.widgets.noninteractive.bg_stroke = Stroke::NONE;
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, MUTED);
    v.widgets.inactive.bg_fill = BTN;
    v.widgets.inactive.bg_stroke = Stroke::NONE;
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, WHITE);
    v.widgets.hovered.bg_fill = BTN_H;
    v.widgets.hovered.bg_stroke = Stroke::NONE;
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, WHITE);
    v.widgets.active.bg_fill = BTN_A;
    v.widgets.active.bg_stroke = Stroke::NONE;
    v.widgets.active.fg_stroke = Stroke::new(1.0, WHITE);
    v.selection.bg_fill = BTN_A;
    v.selection.stroke = Stroke::NONE;
    ctx.set_visuals(v);

    let mut st = (*ctx.style()).clone();
    st.spacing.item_spacing = egui::vec2(8.0, 8.0);
    st.spacing.button_padding = egui::vec2(12.0, 7.0);
    ctx.set_style(st);
}

fn card() -> egui::Frame {
    egui::Frame::none()
        .fill(CARD)
        .rounding(8.0)
        .inner_margin(14.0)
}

fn nav_btn(ui: &mut egui::Ui, active: bool, lbl: &str) -> bool {
    let bg = if active { BTN_A } else { CARD };
    let tc = if active { WHITE } else { MUTED };
    let b = egui::Button::new(RichText::new(lbl).color(tc).size(13.5).strong())
        .fill(bg)
        .stroke(Stroke::NONE)
        .rounding(6.0);
    ui.add(b).clicked()
}

fn pri_btn(ui: &mut egui::Ui, lbl: &str, enabled: bool) -> bool {
    let b = egui::Button::new(RichText::new(lbl).color(WHITE).size(13.0).strong())
        .fill(BTN)
        .stroke(Stroke::NONE)
        .rounding(6.0);
    ui.add_enabled(enabled, b).clicked()
}

fn connect_api(h: &str, pt: u16, tls: bool, u: &str, pw: &str) -> Result<RouterOsClient, String> {
    let mut c = RouterOsClient::connect(h, pt, 10, tls, tls)
        .map_err(|e| format!("Koneksi gagal ke {h}:{pt}: {e}"))?;
    c.login(u, pw)?;
    Ok(c)
}

fn parse_cidr(cidr: &str) -> Result<(String, String, String), String> {
    let ip = cidr.split('/').next().unwrap_or("").trim();
    let p: Vec<&str> = ip.split('.').collect();
    if p.len() != 4 {
        return Err(format!("IP/CIDR tidak valid: {cidr}"));
    }
    let b = format!("{}.{}.{}", p[0], p[1], p[2]);
    Ok((ip.to_string(), format!("{b}.0/24"), format!("{b}.10-{b}.254")))
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(m) = self.rx.try_recv() {
            match m {
                Msg::Log(s) => self.log(s),
                Msg::Ports(ps) => self.ports = ps,
                Msg::Scan(ds) => {
                    self.devs = ds;
                    self.sel_dev = 0;
                    self.rst_step = 0;
                }
                Msg::UpdateAvailable(rel) => {
                    self.upd_info = Some(rel);
                    self.upd_err = None;
                }
                Msg::UpdateProgress(got, tot) => {
                    self.upd_got = got;
                    self.upd_tot = tot;
                }
                Msg::UpdateError(e) => {
                    self.upd_err = Some(e);
                    self.upd_started = false;
                }
                Msg::Done => self.busy = false,
            }
        }

        if let Some(rel) = self.upd_info.clone() {
            if !self.upd_started && self.upd_err.is_none() {
                self.upd_started = true;
                let tx = self.tx.clone();
                let c = ctx.clone();
                let rel_clone = rel.clone();
                thread::spawn(move || {
                    let res = download_and_apply_update(&rel_clone, |got, tot| {
                        let _ = tx.send(Msg::UpdateProgress(got, tot));
                        c.request_repaint();
                    });
                    if let Err(e) = res {
                        let _ = tx.send(Msg::UpdateError(e));
                        c.request_repaint();
                    }
                });
            }

            egui::CentralPanel::default()
                .frame(egui::Frame::none().fill(BG).inner_margin(28.0))
                .show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(90.0);
                        card().show(ui, |ui| {
                            ui.set_min_width(420.0);
                            ui.label(RichText::new("UPDATE WAJIB").size(20.0).strong().color(WHITE));
                            ui.label(
                                RichText::new(format!("Versi baru {} tersedia (saat ini v{})", rel.tag, current_version()))
                                    .size(13.0)
                                    .color(MUTED),
                            );
                            ui.add_space(14.0);
                            let mb_got = self.upd_got as f64 / 1_048_576.0;
                            if let Some(tot) = self.upd_tot {
                                let frac = (self.upd_got as f32 / tot.max(1) as f32).clamp(0.0, 1.0);
                                let mb_tot = tot as f64 / 1_048_576.0;
                                ui.add(
                                    egui::ProgressBar::new(frac)
                                        .fill(BTN_A)
                                        .text(RichText::new(format!("{mb_got:.2} / {mb_tot:.2} MB")).color(WHITE)),
                                );
                            } else {
                                ui.label(RichText::new(format!("Mengunduh... {mb_got:.2} MB")).color(WHITE));
                            }
                            ui.add_space(10.0);
                            if let Some(err) = &self.upd_err {
                                ui.label(RichText::new(format!("[ERR] {err}")).color(MUTED));
                                ui.add_space(8.0);
                                if pri_btn(ui, "Coba Lagi", true) {
                                    self.upd_err = None;
                                }
                            } else {
                                ui.label(RichText::new("Mengunduh & restart otomatis...").size(12.0).color(MUTED));
                            }
                        });
                    });
                });
            return;
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG).inner_margin(16.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("MIKROTIK CONTROL").size(19.0).strong().color(WHITE));
                        ui.label(RichText::new("RouterOS Tool").size(11.5).color(MUTED));
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if nav_btn(ui, false, "Exit") {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        if nav_btn(ui, self.tab == Tab::Scan, "Scan All") {
                            self.tab = Tab::Scan;
                        }
                        if nav_btn(ui, self.tab == Tab::Custom, "Custom Setup") {
                            self.tab = Tab::Custom;
                        }
                        if nav_btn(ui, self.tab == Tab::Quick, "Quick Setup") {
                            self.tab = Tab::Quick;
                        }
                    });
                });

                ui.add_space(10.0);

                card().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Host").color(MUTED).size(12.0));
                        ui.add(egui::TextEdit::singleline(&mut self.h).desired_width(120.0));
                        ui.label(RichText::new("Port").color(MUTED).size(12.0));
                        ui.add(egui::TextEdit::singleline(&mut self.pt).desired_width(50.0));
                        if ui.checkbox(&mut self.tls, RichText::new("TLS").color(WHITE).size(12.0)).changed() {
                            self.pt = if self.tls { "8729" } else { "8728" }.to_string();
                        }
                        ui.label(RichText::new("User").color(MUTED).size(12.0));
                        ui.add(egui::TextEdit::singleline(&mut self.u).desired_width(80.0));
                        ui.label(RichText::new("Pass").color(MUTED).size(12.0));
                        ui.add(egui::TextEdit::singleline(&mut self.pw).password(true).desired_width(95.0));
                    });
                });

                ui.add_space(10.0);

                match self.tab {
                    Tab::Quick => self.ui_quick(ui, ctx),
                    Tab::Custom => self.ui_custom(ui, ctx),
                    Tab::Scan => self.ui_scan(ui, ctx),
                }

                ui.add_space(10.0);

                card().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let st = if self.busy { "Memproses..." } else { "Log" };
                        ui.label(RichText::new(st).color(WHITE).size(12.0).strong());
                    });
                    egui::ScrollArea::vertical().max_height(110.0).stick_to_bottom(true).show(ui, |ui| {
                        for ln in &self.logs {
                            ui.label(RichText::new(ln).color(MUTED).size(11.5));
                        }
                    });
                });
            });
    }
}

impl App {
    fn ui_quick(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        card().show(ui, |ui| {
            ui.label(RichText::new("Quick Setup").size(15.0).strong().color(WHITE));
            ui.label(RichText::new("IP dinamis WAN & DHCP Server LAN otomatis").size(12.0).color(MUTED));
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Port WAN").color(MUTED));
                ui.add(egui::TextEdit::singleline(&mut self.wan).desired_width(90.0));
                ui.label(RichText::new("Gateway LAN").color(MUTED));
                ui.add(egui::TextEdit::singleline(&mut self.lan_cidr).desired_width(130.0));
            });
            ui.add_space(8.0);
            if pri_btn(ui, "Auto Setup & Internet", !self.busy) {
                let (h, pt, tls, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.u.clone(), self.pw.clone());
                let (wan, cidr) = (self.wan.clone(), self.lan_cidr.clone());
                self.spawn(ctx, move |tx| {
                    let _ = tx.send(Msg::Log(format!("Menghubungkan ke {h}:{pt}...")));
                    let mut c = match connect_api(&h, pt, tls, &u, &pw) {
                        Ok(x) => x,
                        Err(e) => {
                            let _ = tx.send(Msg::Log(format!("[ERR] {e}")));
                            return;
                        }
                    };
                    let (gw, net, rng) = match parse_cidr(&cidr) {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = tx.send(Msg::Log(format!("[ERR] {e}")));
                            return;
                        }
                    };
                    let ifs = c.list_interfaces().unwrap_or_default();
                    let lans: Vec<String> = ifs
                        .into_iter()
                        .filter(|(nm, tp, _)| (tp == "ether" || tp == "wlan") && nm != &wan)
                        .map(|(nm, _, _)| nm)
                        .collect();
                    let _ = c.set_dhcp_client(&wan, true);
                    if !lans.is_empty() {
                        let _ = c.setup_bridge_lan("bridge-lan", &lans);
                        let _ = c.set_static_ip("bridge-lan", &cidr, None);
                        let _ = c.setup_dhcp_server("bridge-lan", &gw, &net, &rng, "8.8.8.8,1.1.1.1");
                    }
                    if let Err(e) = c.setup_dns_nat(&wan, "8.8.8.8,1.1.1.1") {
                        let _ = tx.send(Msg::Log(format!("[ERR] {e}")));
                        return;
                    }
                    let ok = c.ping_test("8.8.8.8").unwrap_or(false);
                    let msg = if ok {
                        "[OK] Quick Setup selesai. Internet aktif."
                    } else {
                        "[OK] Quick Setup selesai. Cek kabel WAN."
                    };
                    let _ = tx.send(Msg::Log(msg.to_string()));
                });
            }
        });
    }

    fn ui_custom(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            for (t, lbl) in [
                (CustomTab::PortIp, "Port & IP"),
                (CustomTab::Hotspot, "Hotspot"),
                (CustomTab::Pass, "Password"),
                (CustomTab::DnsNat, "DNS & NAT"),
                (CustomTab::Reset, "Reset"),
                (CustomTab::Profil, "Profil"),
            ] {
                if nav_btn(ui, self.ctab == t, lbl) {
                    self.ctab = t;
                }
            }
        });
        ui.add_space(6.0);

        card().show(ui, |ui| match self.ctab {
            CustomTab::PortIp => {
                ui.horizontal(|ui| {
                    if pri_btn(ui, "Load Ports", !self.busy) {
                        let (h, pt, tls, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.u.clone(), self.pw.clone());
                        self.spawn(ctx, move |tx| match connect_api(&h, pt, tls, &u, &pw) {
                            Ok(mut c) => match c.list_interfaces() {
                                Ok(ps) => {
                                    let _ = tx.send(Msg::Log(format!("[OK] {} port ditemukan.", ps.len())));
                                    let _ = tx.send(Msg::Ports(ps));
                                }
                                Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); }
                            },
                            Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); }
                        });
                    }
                    ui.label(RichText::new("Port").color(MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.iface).desired_width(90.0));
                    ui.checkbox(&mut self.dyn_ip, RichText::new("Dinamis (DHCP)").color(WHITE));
                });
                if !self.ports.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        for (nm, _, rn) in &self.ports {
                            let tag = if *rn { format!("{nm} (UP)") } else { nm.clone() };
                            if nav_btn(ui, &self.iface == nm, &tag) {
                                self.iface = nm.clone();
                            }
                        }
                    });
                }
                if !self.dyn_ip {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("IP/CIDR").color(MUTED));
                        ui.add(egui::TextEdit::singleline(&mut self.static_cidr).desired_width(130.0));
                        ui.label(RichText::new("GW").color(MUTED));
                        ui.add(egui::TextEdit::singleline(&mut self.static_gw).desired_width(110.0));
                        ui.checkbox(&mut self.dhcp_srv, RichText::new("DHCP Server").color(WHITE));
                    });
                }
                if pri_btn(ui, "Terapkan Port", !self.busy) {
                    let (h, pt, tls, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.u.clone(), self.pw.clone());
                    let (iface, dyn_ip, cidr, gw, dhs) = (self.iface.clone(), self.dyn_ip, self.static_cidr.clone(), self.static_gw.clone(), self.dhcp_srv);
                    self.spawn(ctx, move |tx| {
                        let mut c = match connect_api(&h, pt, tls, &u, &pw) {
                            Ok(x) => x,
                            Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); return; }
                        };
                        let res = if dyn_ip {
                            c.set_dhcp_client(&iface, true)
                        } else {
                            let gwo = if gw.is_empty() { None } else { Some(gw.as_str()) };
                            c.set_static_ip(&iface, &cidr, gwo).and_then(|_| {
                                if dhs {
                                    let (g, nt, rg) = parse_cidr(&cidr)?;
                                    c.setup_dhcp_server(&iface, &g, &nt, &rg, "8.8.8.8,1.1.1.1")
                                } else {
                                    Ok(())
                                }
                            })
                        };
                        match res {
                            Ok(_) => { let _ = tx.send(Msg::Log(format!("[OK] {iface} dikonfigurasi."))); }
                            Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); }
                        }
                    });
                }
            }
            CustomTab::Hotspot => {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Port").color(MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.hs_iface).desired_width(80.0));
                    ui.label(RichText::new("IP/CIDR").color(MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.hs_cidr).desired_width(120.0));
                    ui.label(RichText::new("DNS").color(MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.hs_dns).desired_width(110.0));
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("User").color(MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.hs_u).desired_width(90.0));
                    ui.label(RichText::new("Pass").color(MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.hs_p).desired_width(90.0));
                    if pri_btn(ui, "Setup Hotspot", !self.busy) {
                        let (h, pt, tls, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.u.clone(), self.pw.clone());
                        let (hi, hc, hd, hu, hp) = (self.hs_iface.clone(), self.hs_cidr.clone(), self.hs_dns.clone(), self.hs_u.clone(), self.hs_p.clone());
                        self.spawn(ctx, move |tx| {
                            let mut c = match connect_api(&h, pt, tls, &u, &pw) {
                                Ok(x) => x,
                                Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); return; }
                            };
                            match parse_cidr(&hc).and_then(|(g, nt, rg)| c.setup_hotspot(&hi, &g, &nt, &rg, &hd, &hu, &hp)) {
                                Ok(_) => { let _ = tx.send(Msg::Log(format!("[OK] Hotspot aktif di {hi} ({hd})."))); }
                                Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); }
                            }
                        });
                    }
                });
            }
            CustomTab::Pass => {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Target User").color(MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.tu).desired_width(100.0));
                    ui.label(RichText::new("Password Baru").color(MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.np).password(true).desired_width(130.0));
                    if pri_btn(ui, "Ubah Password", !self.busy) {
                        let (h, pt, tls, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.u.clone(), self.pw.clone());
                        let (tu, np) = (self.tu.clone(), self.np.clone());
                        self.spawn(ctx, move |tx| {
                            let mut c = match connect_api(&h, pt, tls, &u, &pw) {
                                Ok(x) => x,
                                Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); return; }
                            };
                            match c.reset_user_password(&tu, &np) {
                                Ok(_) => { let _ = tx.send(Msg::Log(format!("[OK] Password '{tu}' diubah."))); }
                                Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); }
                            }
                        });
                    }
                });
            }
            CustomTab::DnsNat => {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Port WAN").color(MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.wan).desired_width(90.0));
                    ui.label(RichText::new("DNS").color(MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.dns_s).desired_width(140.0));
                    if pri_btn(ui, "Set DNS & NAT", !self.busy) {
                        let (h, pt, tls, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.u.clone(), self.pw.clone());
                        let (wan, dns) = (self.wan.clone(), self.dns_s.clone());
                        self.spawn(ctx, move |tx| {
                            let mut c = match connect_api(&h, pt, tls, &u, &pw) {
                                Ok(x) => x,
                                Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); return; }
                            };
                            match c.setup_dns_nat(&wan, &dns) {
                                Ok(_) => { let _ = tx.send(Msg::Log(format!("[OK] DNS & NAT aktif via {wan}."))); }
                                Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); }
                            }
                        });
                    }
                });
            }
            CustomTab::Reset => {
                ui.horizontal(|ui| {
                    ui.checkbox(&mut self.keep_u, RichText::new("Keep Users").color(WHITE));
                    ui.checkbox(&mut self.no_def, RichText::new("No Defaults").color(WHITE));
                    if pri_btn(ui, "Reset Config", !self.busy) {
                        let (h, pt, tls, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.u.clone(), self.pw.clone());
                        let (ku, nd) = (self.keep_u, self.no_def);
                        self.spawn(ctx, move |tx| {
                            let mut c = match connect_api(&h, pt, tls, &u, &pw) {
                                Ok(x) => x,
                                Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); return; }
                            };
                            match c.reset_configuration(nd, ku, false, None) {
                                Ok(_) => { let _ = tx.send(Msg::Log(format!("[OK] Reset dikirim ke {h}."))); }
                                Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); }
                            }
                        });
                    }
                });
            }
            CustomTab::Profil => {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Profil").color(MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.pr).desired_width(90.0));
                    ui.label(RichText::new("Key").color(MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.ek).password(true).desired_width(110.0));
                    if pri_btn(ui, "Simpan", true) {
                        let nc = LocalConfig {
                            host: Some(self.h.clone()),
                            port: Some(self.port_num()),
                            user: Some(self.u.clone()),
                            tls: Some(self.tls),
                        };
                        let ek = if self.ek.is_empty() { None } else { Some(self.ek.as_str()) };
                        match save_local_config(&self.cp, &self.pr, &nc, ek) {
                            Ok(_) => self.log(format!("[OK] Profil '{}' disimpan.", self.pr)),
                            Err(e) => self.log(format!("[ERR] {e}")),
                        }
                    }
                    if pri_btn(ui, "Hapus", true) {
                        match reset_local_config(&self.cp) {
                            Ok(true) => self.log("[OK] Profil dihapus."),
                            Ok(false) => self.log("Profil kosong."),
                            Err(e) => self.log(format!("[ERR] {e}")),
                        }
                    }
                });
            }
        });
    }

    fn ui_scan(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        card().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Scan All").size(15.0).strong().color(WHITE));
                if pri_btn(ui, "Scan Jaringan Lokal", !self.busy) {
                    let (h, pt, tls, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.u.clone(), self.pw.clone());
                    self.spawn(ctx, move |tx| {
                        let _ = tx.send(Msg::Log("Scanning semua port & switch...".to_string()));
                        let ds = discover_detailed(&h, pt, 10, tls, tls, &u, &pw);
                        let _ = tx.send(Msg::Log(format!("[OK] Ditemukan {} perangkat.", ds.len())));
                        let _ = tx.send(Msg::Scan(ds));
                    });
                }
            });

            if !self.devs.is_empty() {
                ui.add_space(6.0);
                egui::ScrollArea::vertical().max_height(110.0).show(ui, |ui| {
                    for (i, d) in self.devs.iter().enumerate() {
                        if ui.selectable_label(self.sel_dev == i, RichText::new(d.label()).color(WHITE)).clicked() {
                            self.sel_dev = i;
                        }
                    }
                });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if pri_btn(ui, "Reset Salah Satu", !self.busy) {
                        if let Some(d) = self.devs.get(self.sel_dev).cloned() {
                            let (pt, tls) = pick_port(&d, self.tls, self.port_num());
                            let (u, pw) = (self.u.clone(), self.pw.clone());
                            self.spawn(ctx, move |tx| {
                                match connect_api(&d.ip, pt, tls, &u, &pw).and_then(|mut c| c.reset_configuration(false, true, false, None)) {
                                    Ok(_) => { let _ = tx.send(Msg::Log(format!("[OK] Reset dikirim ke {}.", d.ip))); }
                                    Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {}: {e}", d.ip))); }
                                }
                            });
                        }
                    }
                    if pri_btn(ui, "Reset All (2x Konfirmasi)", !self.busy && self.rst_step == 0) {
                        self.rst_step = 1;
                        self.rst_txt.clear();
                    }
                });

                if self.rst_step == 1 {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("Konfirmasi [1/2]: Reset {} perangkat?", self.devs.len())).color(WHITE));
                        if pri_btn(ui, "Lanjut", true) {
                            self.rst_step = 2;
                        }
                        if pri_btn(ui, "Batal", true) {
                            self.rst_step = 0;
                        }
                    });
                } else if self.rst_step == 2 {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Konfirmasi [2/2]: Ketik RESET").color(WHITE));
                        ui.add(egui::TextEdit::singleline(&mut self.rst_txt).desired_width(90.0));
                        if pri_btn(ui, "Eksekusi", self.rst_txt.trim() == "RESET") {
                            let ds = self.devs.clone();
                            let (pt, tls, u, pw) = (self.port_num(), self.tls, self.u.clone(), self.pw.clone());
                            let cp = self.cp.clone();
                            self.rst_step = 0;
                            self.spawn(ctx, move |tx| {
                                for d in ds.iter().filter(|x| x.api || x.tls) {
                                    let (ep, et) = pick_port(d, tls, pt);
                                    match connect_api(&d.ip, ep, et, &u, &pw).and_then(|mut c| c.reset_configuration(false, false, false, None)) {
                                        Ok(_) => { let _ = tx.send(Msg::Log(format!("[OK] {}", d.ip))); }
                                        Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {}: {e}", d.ip))); }
                                    }
                                }
                                let _ = reset_local_config(&cp);
                                let _ = tx.send(Msg::Log("[OK] Reset All selesai.".to_string()));
                            });
                        }
                        if pri_btn(ui, "Batal", true) {
                            self.rst_step = 0;
                        }
                    });
                }
            }
        });
    }
}

fn pick_port(d: &FoundDevice, tls: bool, pt: u16) -> (u16, bool) {
    if d.api && !tls {
        (8728, false)
    } else if d.tls {
        (8729, true)
    } else {
        (pt, tls)
    }
}
