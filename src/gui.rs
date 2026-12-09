use crate::discovery::{discover_detailed, FoundDevice};
use crate::fx::{
    card, dropdown, nav_pill, play_sfx, pro_btn, pulse_dot, toast_bar, Sfx, BG, BTN, BTN_A,
    BTN_H, CARD, ELEV, MUTED, WHITE,
};
use crate::local_config::{load_local_config, reset_local_config, save_local_config, LocalConfig};
use crate::routeros_api::RouterOsClient;
use crate::updater::{check_latest_release, current_version, download_and_apply_update, ReleaseInfo};
use eframe::egui::{self, RichText, Stroke};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Instant;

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
    sfx: bool,
    h: String,
    pt: String,
    tls: bool,
    u: String,
    pw: String,
    wan: String,
    lan_cidr: String,
    iface: String,
    ip_mode: String,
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
    toast: String,
    toast_at: Instant,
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
            sfx: true,
            h: cfg.host.unwrap_or_else(|| "192.168.88.1".to_string()),
            pt,
            tls,
            u: cfg.user.unwrap_or_else(|| "admin".to_string()),
            pw: String::new(),
            wan: "ether1".to_string(),
            lan_cidr: "192.168.88.1/24".to_string(),
            iface: "ether1".to_string(),
            ip_mode: "Dinamis (DHCP)".to_string(),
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
            toast: String::new(),
            toast_at: Instant::now(),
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
        let msg = s.into();
        if msg.starts_with("[OK]") {
            play_sfx(self.sfx, Sfx::Ok);
            self.toast = msg.clone();
            self.toast_at = Instant::now();
        } else if msg.starts_with("[ERR]") {
            play_sfx(self.sfx, Sfx::Err);
            self.toast = msg.clone();
            self.toast_at = Instant::now();
        }
        self.logs.push(msg);
        if self.logs.len() > 60 {
            self.logs.remove(0);
        }
    }

    fn port_num(&self) -> u16 {
        self.pt.trim().parse::<u16>().unwrap_or(if self.tls { 8729 } else { 8728 })
    }

    fn port_list(&self) -> Vec<String> {
        if self.ports.is_empty() {
            vec![
                "ether1".into(),
                "ether2".into(),
                "ether3".into(),
                "ether4".into(),
                "ether5".into(),
                "wlan1".into(),
            ]
        } else {
            self.ports.iter().map(|(n, _, _)| n.clone()).collect()
        }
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
            .with_inner_size([780.0, 620.0])
            .with_min_inner_size([660.0, 520.0]),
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
    v.extreme_bg_color = ELEV;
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
    st.spacing.item_spacing = egui::vec2(10.0, 10.0);
    st.spacing.button_padding = egui::vec2(12.0, 7.0);
    ctx.set_style(st);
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
                    play_sfx(self.sfx, Sfx::Err);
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
                        ui.add_space(96.0);
                        card().show(ui, |ui| {
                            ui.set_min_width(440.0);
                            ui.label(RichText::new("UPDATE WAJIB").size(20.0).strong().color(WHITE));
                            ui.label(
                                RichText::new(format!("{} tersedia (saat ini v{})", rel.tag, current_version()))
                                    .size(13.0)
                                    .color(MUTED),
                            );
                            ui.add_space(16.0);
                            let mb_got = self.upd_got as f64 / 1_048_576.0;
                            if let Some(tot) = self.upd_tot {
                                let target = (self.upd_got as f32 / tot.max(1) as f32).clamp(0.0, 1.0);
                                let smooth = ctx.animate_value_with_time(egui::Id::new("upd_p"), target, 0.14);
                                let mb_tot = tot as f64 / 1_048_576.0;
                                ui.add(
                                    egui::ProgressBar::new(smooth)
                                        .fill(BTN_A)
                                        .text(RichText::new(format!("{mb_got:.2} / {mb_tot:.2} MB")).color(WHITE)),
                                );
                            } else {
                                ui.label(RichText::new(format!("Mengunduh delta... {mb_got:.2} MB")).color(WHITE));
                            }
                            ui.add_space(12.0);
                            if let Some(err) = &self.upd_err {
                                ui.label(RichText::new(format!("[ERR] {err}")).color(MUTED));
                                ui.add_space(8.0);
                                if pro_btn(ui, "upd_retry", "Coba Lagi", true, self.sfx) {
                                    self.upd_err = None;
                                }
                            } else {
                                ui.horizontal(|ui| {
                                    pulse_dot(ui, true);
                                    ui.label(RichText::new("Mengunduh & restart otomatis...").size(12.0).color(MUTED));
                                });
                            }
                        });
                    });
                });
            return;
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG).inner_margin(20.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("MIKROTIK CONTROL").size(19.0).strong().color(WHITE));
                        ui.label(RichText::new(format!("v{}  RouterOS", current_version())).size(11.5).color(MUTED));
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if nav_pill(ui, "nav_exit", false, "Exit", self.sfx) {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        if nav_pill(ui, "nav_sfx", self.sfx, if self.sfx { "SFX On" } else { "SFX Off" }, self.sfx) {
                            self.sfx = !self.sfx;
                        }
                        if nav_pill(ui, "nav_scan", self.tab == Tab::Scan, "Scan All", self.sfx) {
                            self.tab = Tab::Scan;
                        }
                        if nav_pill(ui, "nav_custom", self.tab == Tab::Custom, "Custom Setup", self.sfx) {
                            self.tab = Tab::Custom;
                        }
                        if nav_pill(ui, "nav_quick", self.tab == Tab::Quick, "Quick Setup", self.sfx) {
                            self.tab = Tab::Quick;
                        }
                    });
                });

                ui.add_space(12.0);

                card().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Host").color(MUTED).size(12.0));
                        ui.add(egui::TextEdit::singleline(&mut self.h).desired_width(118.0));
                        ui.label(RichText::new("Port").color(MUTED).size(12.0));
                        ui.add(egui::TextEdit::singleline(&mut self.pt).desired_width(50.0));
                        if ui.checkbox(&mut self.tls, RichText::new("TLS").color(WHITE).size(12.0)).changed() {
                            self.pt = if self.tls { "8729" } else { "8728" }.to_string();
                            play_sfx(self.sfx, Sfx::Click);
                        }
                        ui.label(RichText::new("User").color(MUTED).size(12.0));
                        ui.add(egui::TextEdit::singleline(&mut self.u).desired_width(82.0));
                        ui.label(RichText::new("Pass").color(MUTED).size(12.0));
                        ui.add(egui::TextEdit::singleline(&mut self.pw).password(true).desired_width(96.0));
                    });
                });

                ui.add_space(12.0);

                match self.tab {
                    Tab::Quick => self.ui_quick(ui, ctx),
                    Tab::Custom => self.ui_custom(ui, ctx),
                    Tab::Scan => self.ui_scan(ui, ctx),
                }

                ui.add_space(12.0);

                card().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        pulse_dot(ui, self.busy);
                        let st = if self.busy { "Memproses..." } else { "Aktivitas" };
                        ui.label(RichText::new(st).color(WHITE).size(12.5).strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let age = self.toast_at.elapsed().as_secs_f32();
                            toast_bar(ui, &self.toast, age);
                        });
                    });
                    egui::ScrollArea::vertical().max_height(105.0).stick_to_bottom(true).show(ui, |ui| {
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
        let plist = self.port_list();
        card().show(ui, |ui| {
            ui.label(RichText::new("Quick Setup").size(15.0).strong().color(WHITE));
            ui.label(RichText::new("IP dinamis WAN & DHCP Server LAN otomatis").size(12.0).color(MUTED));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("WAN").color(MUTED).size(12.5));
                dropdown(ui, "q_wan_dd", &mut self.wan, &plist, 110.0, self.sfx);
                ui.label(RichText::new("LAN IP").color(MUTED).size(12.5));
                ui.add(egui::TextEdit::singleline(&mut self.lan_cidr).desired_width(130.0));
            });
            ui.add_space(10.0);
            if pro_btn(ui, "q_go", "Auto Setup & Internet", !self.busy, self.sfx) {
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
                        .iter()
                        .filter(|(nm, tp, _)| (tp == "ether" || tp == "wlan") && nm != &wan)
                        .map(|(nm, _, _)| nm.clone())
                        .collect();
                    let _ = tx.send(Msg::Ports(ifs));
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
            for (id, t, lbl) in [
                ("ct_port", CustomTab::PortIp, "Port & IP"),
                ("ct_hs", CustomTab::Hotspot, "Hotspot"),
                ("ct_pw", CustomTab::Pass, "Password"),
                ("ct_dns", CustomTab::DnsNat, "DNS & NAT"),
                ("ct_rst", CustomTab::Reset, "Reset"),
                ("ct_prf", CustomTab::Profil, "Profil"),
            ] {
                if nav_pill(ui, id, self.ctab == t, lbl, self.sfx) {
                    self.ctab = t;
                }
            }
        });
        ui.add_space(8.0);

        let plist = self.port_list();
        card().show(ui, |ui| match self.ctab {
            CustomTab::PortIp => {
                ui.horizontal(|ui| {
                    if pro_btn(ui, "c_load_p", "Load Ports", !self.busy, self.sfx) {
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
                    dropdown(ui, "c_port_dd", &mut self.iface, &plist, 115.0, self.sfx);
                    ui.label(RichText::new("Mode").color(MUTED));
                    let modes = vec!["Dinamis (DHCP)".into(), "Statis".into()];
                    dropdown(ui, "c_mode_dd", &mut self.ip_mode, &modes, 130.0, self.sfx);
                });
                if self.ip_mode == "Statis" {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("IP/CIDR").color(MUTED));
                        ui.add(egui::TextEdit::singleline(&mut self.static_cidr).desired_width(130.0));
                        ui.label(RichText::new("GW").color(MUTED));
                        ui.add(egui::TextEdit::singleline(&mut self.static_gw).desired_width(110.0));
                        ui.checkbox(&mut self.dhcp_srv, RichText::new("DHCP Server").color(WHITE));
                    });
                }
                if pro_btn(ui, "c_apply_p", "Terapkan Port", !self.busy, self.sfx) {
                    let (h, pt, tls, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.u.clone(), self.pw.clone());
                    let (iface, dyn_ip, cidr, gw, dhs) = (self.iface.clone(), self.ip_mode == "Dinamis (DHCP)", self.static_cidr.clone(), self.static_gw.clone(), self.dhcp_srv);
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
                    dropdown(ui, "hs_port_dd", &mut self.hs_iface, &plist, 110.0, self.sfx);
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
                    if pro_btn(ui, "hs_go", "Setup Hotspot", !self.busy, self.sfx) {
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
                    if pro_btn(ui, "pw_go", "Ubah Password", !self.busy, self.sfx) {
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
                let dns_opts = vec![
                    "8.8.8.8,1.1.1.1".into(),
                    "1.1.1.1,9.9.9.9".into(),
                    "8.8.8.8,8.8.4.4".into(),
                ];
                ui.horizontal(|ui| {
                    ui.label(RichText::new("WAN").color(MUTED));
                    dropdown(ui, "dns_wan_dd", &mut self.wan, &plist, 110.0, self.sfx);
                    ui.label(RichText::new("DNS").color(MUTED));
                    dropdown(ui, "dns_s_dd", &mut self.dns_s, &dns_opts, 150.0, self.sfx);
                    if pro_btn(ui, "dns_go", "Set DNS & NAT", !self.busy, self.sfx) {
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
                    if pro_btn(ui, "rst_go", "Reset Config", !self.busy, self.sfx) {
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
                    if pro_btn(ui, "prf_save", "Simpan", true, self.sfx) {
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
                    if pro_btn(ui, "prf_del", "Hapus", true, self.sfx) {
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
                if pro_btn(ui, "sc_go", "Scan Jaringan Lokal", !self.busy, self.sfx) {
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
                egui::ScrollArea::vertical().max_height(105.0).show(ui, |ui| {
                    for (i, d) in self.devs.iter().enumerate() {
                        if ui.selectable_label(self.sel_dev == i, RichText::new(d.label()).color(WHITE)).clicked() {
                            self.sel_dev = i;
                            play_sfx(self.sfx, Sfx::Click);
                        }
                    }
                });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if pro_btn(ui, "sc_one", "Reset Salah Satu", !self.busy, self.sfx) {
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
                    if pro_btn(ui, "sc_all", "Reset All (2x Konfirmasi)", !self.busy && self.rst_step == 0, self.sfx) {
                        self.rst_step = 1;
                        self.rst_txt.clear();
                    }
                });

                if self.rst_step == 1 {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("Konfirmasi [1/2]: Reset {} perangkat?", self.devs.len())).color(WHITE));
                        if pro_btn(ui, "sc_c1", "Lanjut", true, self.sfx) {
                            self.rst_step = 2;
                        }
                        if pro_btn(ui, "sc_b1", "Batal", true, self.sfx) {
                            self.rst_step = 0;
                        }
                    });
                } else if self.rst_step == 2 {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Konfirmasi [2/2]: Ketik RESET").color(WHITE));
                        ui.add(egui::TextEdit::singleline(&mut self.rst_txt).desired_width(90.0));
                        if pro_btn(ui, "sc_c2", "Eksekusi", self.rst_txt.trim() == "RESET", self.sfx) {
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
                        if pro_btn(ui, "sc_b2", "Batal", true, self.sfx) {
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
