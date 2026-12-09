use crate::auth::{has_account, register_local, verify_login};
use crate::discovery::{discover_detailed, local_v4, FoundDevice};
use crate::fx::{
    card, draw_liquid_bg, draw_logo, draw_snow, dropdown, ease_out, nav_pill, pro_btn, pulse_dot,
    side_item, toast_bar, Palette, Theme, PAL_CHRISTMAS, PAL_DEFAULT, PAL_LIQUID, RAD,
};
use crate::local_config::{load_local_config, reset_local_config, save_local_config, LocalConfig};
use crate::router_only::{detect_default_gateway, router_only_block, router_only_enhance};
use crate::routeros_api::RouterOsClient;
use crate::speedtest::{run_real_speedtest, SpeedResult};
use crate::topology::{fetch_live_topology, TopoBranch, TopoNode, TopoTree};
use crate::updater::{check_latest_release, current_version, download_and_apply_update, ReleaseInfo};
use eframe::egui::{self, Color32, Pos2, Rect, RichText, Rounding, Sense, Stroke, Vec2};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Instant;

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Quick,
    Custom,
    Scan,
    Speed,
    Enhance,
    Topology,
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

#[derive(Clone)]
enum TopoSel {
    Branch(TopoBranch),
    Node(TopoNode),
}

enum Msg {
    Log(String),
    Ports(Vec<(String, String, bool)>),
    Scan(Vec<FoundDevice>),
    SpeedStage(String, f32),
    SpeedDone(SpeedResult),
    Topo(TopoTree),
    Traffic(String, f64, f64),
    Health(u8, u8, String),
    UpdateAvailable(ReleaseInfo),
    UpdateProgress(usize, Option<usize>),
    UpdateError(String),
    AuthOk,
    AuthErr(String),
    Done,
}

struct App {
    tab: Tab,
    ctab: CustomTab,
    theme: Theme,
    sb_collapsed: bool,
    h: String,
    pt: String,
    tls: bool,
    router_only: bool,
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
    spd_stage: String,
    spd_prog: f32,
    spd_res: Option<SpeedResult>,
    topo: Option<TopoTree>,
    topo_tried: bool,
    topo_auto: bool,
    topo_last: Instant,
    topo_pan: Vec2,
    topo_zoom: f32,
    topo_offs: HashMap<String, Vec2>,
    topo_sel: Option<TopoSel>,
    topo_traffic: Option<(String, f64, f64)>,
    health: Option<(u8, u8, String)>,
    health_at: Instant,
    logs: Vec<String>,
    toast: String,
    toast_at: Instant,
    busy: bool,
    upd_info: Option<ReleaseInfo>,
    upd_got: usize,
    upd_tot: Option<usize>,
    upd_err: Option<String>,
    upd_started: bool,
    upd_t0: Instant,
    authed: bool,
    auth_has_acc: bool,
    auth_u: String,
    auth_p: String,
    auth_p2: String,
    auth_err: String,
    rx: Receiver<Msg>,
    tx: Sender<Msg>,
}

impl App {
    fn new(cp: PathBuf, pr: String, ek: String) -> Self {
        let cfg = load_local_config(&cp, &pr, if ek.is_empty() { None } else { Some(&ek) })
            .unwrap_or_default();
        let tls = cfg.tls.unwrap_or(false);
        let pt = cfg.port.unwrap_or(if tls { 8729 } else { 8728 }).to_string();
        let saved_theme = match cfg.theme.as_deref() {
            Some("Christmas") => Theme::Christmas,
            Some("Liquid Glass") => Theme::LiquidGlass,
            _ => Theme::Default,
        };
        let saved_sb = cfg.sidebar_collapsed.unwrap_or(false);
        let (tx, rx) = mpsc::channel();
        Self {
            tab: Tab::Quick,
            ctab: CustomTab::PortIp,
            theme: saved_theme,
            sb_collapsed: saved_sb,
            h: match cfg.host.as_deref() {
                Some("192.168.88.1") | None => detect_default_gateway().unwrap_or_else(|| "192.168.1.1".to_string()),
                Some(v) => v.to_string(),
            },
            pt,
            tls,
            router_only: false,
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
            spd_stage: "Siap".to_string(),
            spd_prog: 0.0,
            spd_res: None,
            topo: None,
            topo_tried: false,
            topo_auto: false,
            topo_last: Instant::now(),
            topo_pan: Vec2::ZERO,
            topo_zoom: 1.0,
            topo_offs: HashMap::new(),
            topo_sel: None,
            topo_traffic: None,
            health: None,
            health_at: Instant::now() - std::time::Duration::from_secs(10),
            logs: vec![format!("v{} siap.", current_version())],
            toast: String::new(),
            toast_at: Instant::now(),
            busy: false,
            upd_info: None,
            upd_got: 0,
            upd_tot: None,
            upd_err: None,
            upd_started: false,
            upd_t0: Instant::now(),
            authed: false,
            auth_has_acc: has_account(),
            auth_u: String::new(),
            auth_p: String::new(),
            auth_p2: String::new(),
            auth_err: String::new(),
            rx,
            tx,
        }
    }

    fn set_tab(&mut self, t: Tab) {
        if self.tab != t {
            self.tab = t;
        }
    }

    fn save_ui_prefs(&self) {
        let nc = LocalConfig {
            host: Some(self.h.clone()),
            port: Some(self.port_num()),
            user: Some(self.u.clone()),
            tls: Some(self.tls),
            theme: Some(self.theme.label().to_string()),
            sidebar_collapsed: Some(self.sb_collapsed),
        };
        let ek = if self.ek.is_empty() { None } else { Some(self.ek.as_str()) };
        let _ = save_local_config(&self.cp, &self.pr, &nc, ek);
    }

    fn fetch_branch_traffic(&mut self, ctx: &egui::Context, iface: String) {
        let (h, pt, tls, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.u.clone(), self.pw.clone());
        let tx = self.tx.clone();
        let c = ctx.clone();
        thread::spawn(move || {
            if let Ok(mut cl) = connect_api(&h, pt, tls, &u, &pw) {
                if let Ok((rx, tx_m)) = cl.monitor_traffic(&iface) {
                    let _ = tx.send(Msg::Traffic(iface, rx, tx_m));
                    c.request_repaint();
                }
            }
        });
    }

    fn fetch_health(&mut self, ctx: &egui::Context) {
        self.health_at = Instant::now();
        let (h, pt, tls, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.u.clone(), self.pw.clone());
        let tx = self.tx.clone();
        let c = ctx.clone();
        thread::spawn(move || {
            if let Ok(mut cl) = connect_api(&h, pt, tls, &u, &pw) {
                if let Ok((cpu, ram, up)) = cl.get_health_metrics() {
                    let _ = tx.send(Msg::Health(cpu, ram, up));
                    c.request_repaint();
                }
            }
        });
    }

    fn log(&mut self, s: impl Into<String>) {
        let msg = s.into();
        if msg.starts_with("[OK]") || msg.starts_with("[ERR]") {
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

    fn trigger_topo_refresh(&mut self, ctx: &egui::Context) {
        self.topo_tried = true;
        let (h, pt, tls, ro, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.router_only, self.u.clone(), self.pw.clone());
        self.topo_last = Instant::now();
        self.spawn(ctx, move |tx| match fetch_live_topology(&h, pt, tls, ro, &u, &pw) {
            Ok(t) => {
                let _ = tx.send(Msg::Log(format!("[OK] Topologi dimuat ({} cabang).", t.branches.len())));
                let _ = tx.send(Msg::Topo(t));
            }
            Err(e) => {
                let _ = tx.send(Msg::Log(format!("[ERR] {e}")));
            }
        });
    }
}

pub fn run_gui(cp: &Path, pr: &str, ek: Option<&str>) -> Result<(), String> {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_decorations(false)
            .with_resizable(true)
            .with_inner_size([940.0, 660.0])
            .with_min_inner_size([780.0, 560.0]),
        ..Default::default()
    };
    let cp = cp.to_path_buf();
    let pr = pr.to_string();
    let ek = ek.unwrap_or("").to_string();
    eframe::run_native(
        "MikroTik Control",
        opts,
        Box::new(move |cc| {
            apply_visuals(&cc.egui_ctx, &PAL_DEFAULT);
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

fn apply_visuals(ctx: &egui::Context, pal: &Palette) {
    let mut v = egui::Visuals::dark();
    let r = Rounding::same(RAD);
    v.window_fill = pal.bg;
    v.panel_fill = pal.bg;
    v.extreme_bg_color = pal.elev;
    v.window_stroke = Stroke::NONE;
    v.window_rounding = r;
    v.widgets.noninteractive.bg_fill = pal.card;
    v.widgets.noninteractive.bg_stroke = Stroke::NONE;
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, pal.muted);
    v.widgets.noninteractive.rounding = r;
    v.widgets.inactive.bg_fill = pal.btn;
    v.widgets.inactive.bg_stroke = Stroke::NONE;
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, pal.white);
    v.widgets.inactive.rounding = r;
    v.widgets.hovered.bg_fill = pal.btn_h;
    v.widgets.hovered.bg_stroke = Stroke::NONE;
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, pal.white);
    v.widgets.hovered.rounding = r;
    v.widgets.active.bg_fill = pal.btn_a;
    v.widgets.active.bg_stroke = Stroke::NONE;
    v.widgets.active.fg_stroke = Stroke::new(1.0, pal.white);
    v.widgets.active.rounding = r;
    v.selection.bg_fill = pal.btn_a;
    v.selection.stroke = Stroke::NONE;
    ctx.set_visuals(v);

    let mut st = (*ctx.style()).clone();
    st.spacing.item_spacing = egui::vec2(10.0, 10.0);
    st.spacing.button_padding = egui::vec2(12.0, 7.0);
    ctx.set_style(st);
}

fn connect_api(h: &str, pt: u16, tls: bool, u: &str, pw: &str) -> Result<RouterOsClient, String> {
    RouterOsClient::connect_hybrid(h, pt, 3, tls, true, u, pw)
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

fn fmt_eta(secs: f64) -> String {
    let s = secs.ceil().max(0.0) as u64;
    if s >= 60 {
        format!("{}m {}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(m) = self.rx.try_recv() {
            match m {
                Msg::Log(s) => self.log(s),
                Msg::Ports(ps) => self.ports = ps,
                Msg::Scan(ds) => {
                    if self.h == "192.168.88.1" {
                        if let Some(first) = ds.first() {
                            self.h = first.ip.clone();
                        }
                    }
                    self.devs = ds;
                    self.sel_dev = 0;
                    self.rst_step = 0;
                }
                Msg::SpeedStage(st, pg) => {
                    self.spd_stage = st;
                    self.spd_prog = pg;
                }
                Msg::SpeedDone(res) => self.spd_res = Some(res),
                Msg::Topo(t) => self.topo = Some(t),
                Msg::Traffic(iface, rx, tx) => self.topo_traffic = Some((iface, rx, tx)),
                Msg::Health(cpu, ram, up) => self.health = Some((cpu, ram, up)),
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
                Msg::AuthOk => {
                    self.authed = true;
                    self.auth_has_acc = true;
                    self.auth_err.clear();
                    self.auth_p.clear();
                    self.auth_p2.clear();
                }
                Msg::AuthErr(e) => {
                    self.auth_err = e;
                }
                Msg::Done => self.busy = false,
            }
        }

        let pal = match self.theme {
            Theme::Default => PAL_DEFAULT,
            Theme::Christmas => PAL_CHRISTMAS,
            Theme::LiquidGlass => PAL_LIQUID,
        };
        let xmas_t = ctx.animate_bool_with_time(egui::Id::new("theme_t"), self.theme == Theme::Christmas, 0.24);
        let xmas = self.theme != Theme::Default;
        apply_visuals(ctx, &pal);

        if self.authed && self.health_at.elapsed().as_secs() >= 6 {
            self.fetch_health(ctx);
        }
        if self.tab == Tab::Topology && !self.topo_tried && self.topo.is_none() && !self.busy {
            self.trigger_topo_refresh(ctx);
        }
        if self.tab == Tab::Topology && self.topo_auto && !self.busy && self.topo_last.elapsed().as_secs() >= 5 {
            self.trigger_topo_refresh(ctx);
        }
        if self.tab == Tab::Topology && self.topo_auto {
            ctx.request_repaint_after(std::time::Duration::from_millis(500));
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(pal.bg))
            .show(ctx, |ui| {
                let win_rect = ui.max_rect();
                handle_window_resize(ctx, win_rect);
                draw_liquid_bg(ctx, ui.painter(), win_rect, self.theme == Theme::LiquidGlass);
                draw_snow(ctx, ui.painter(), win_rect, xmas_t);

                egui::Frame::none()
                    .fill(Color32::TRANSPARENT)
                    .inner_margin(14.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.set_min_width(ui.available_width());
                            let drag_w = (ui.available_width() - 96.0).max(120.0);
                            let (drect, dresp) = ui.allocate_exact_size(Vec2::new(drag_w, 22.0), Sense::drag());
                            if dresp.dragged() {
                                ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                            }
                            if let Some((cpu, ram, up)) = &self.health {
                                let g = ui.painter().layout_no_wrap(
                                    format!("CPU {cpu}%  |  RAM {ram}%  |  Uptime {up}"),
                                    egui::FontId::proportional(11.5),
                                    pal.accent,
                                );
                                ui.painter().galley(Pos2::new(drect.left(), drect.center().y - g.size().y * 0.5), g, pal.accent);
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if win_ctrl_btn(ui, 2, &pal) {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                                if win_ctrl_btn(ui, 1, &pal) {
                                    let mx = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!mx));
                                }
                                if win_ctrl_btn(ui, 0, &pal) {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                                }
                            });
                        });
                        ui.add_space(6.0);

                        if let Some(rel) = self.upd_info.clone() {
                            self.ui_update(ui, ctx, &rel, &pal);
                            return;
                        }

                        if !self.authed {
                            self.ui_auth(ui, ctx, &pal);
                            return;
                        }

                        let sb_anim = ctx.animate_bool_with_time(egui::Id::new("sb_col"), self.sb_collapsed, 0.18);
                        let sb_w = 180.0 - sb_anim * (180.0 - 58.0);

                        ui.horizontal_top(|ui| {
                            egui::Frame::none()
                                .fill(pal.card)
                                .rounding(Rounding::same(RAD))
                                .inner_margin(8.0)
                                .show(ui, |ui| {
                                    ui.set_min_width(sb_w - 16.0);
                                    ui.set_max_width(sb_w - 16.0);
                                    ui.set_min_height(ui.available_height());
                                    let iw = sb_w - 16.0;

                                    ui.vertical(|ui| {
                                        ui.set_width(iw);
                                        if self.sb_collapsed {
                                            ui.vertical_centered(|ui| {
                                                draw_logo(ui, 30.0, &pal, xmas);
                                            });
                                        } else {
                                            ui.horizontal(|ui| {
                                                draw_logo(ui, 30.0, &pal, xmas);
                                                ui.vertical(|ui| {
                                                    ui.label(RichText::new("MIKROTIK").size(13.0).strong().color(pal.white));
                                                    ui.label(RichText::new(format!("v{}", current_version())).size(10.0).color(pal.muted));
                                                });
                                            });
                                        }

                                        ui.add_space(6.0);
                                        let cl = if self.sb_collapsed { ">" } else { "<" };
                                        if side_item(ui, "sb_tog", false, cl, "Sidebar", self.sb_collapsed, iw, &pal, xmas) {
                                            self.sb_collapsed = !self.sb_collapsed;
                                            self.save_ui_prefs();
                                        }

                                        ui.add_space(6.0);
                                        for (id, t, code, lbl) in [
                                            ("sb_q", Tab::Quick, "QK", "Quick Setup"),
                                            ("sb_c", Tab::Custom, "CS", "Custom Setup"),
                                            ("sb_s", Tab::Scan, "SC", "Scan All"),
                                            ("sb_sp", Tab::Speed, "SP", "Speed Test"),
                                            ("sb_en", Tab::Enhance, "EN", "Enhance"),
                                            ("sb_tp", Tab::Topology, "TP", "Topology"),
                                        ] {
                                            if side_item(ui, id, self.tab == t, code, lbl, self.sb_collapsed, iw, &pal, xmas) {
                                                self.set_tab(t);
                                            }
                                        }

                                        ui.add_space(10.0);
                                        let th_lbl = self.theme.label();
                                        if side_item(ui, "sb_th", self.theme != Theme::Default, "TH", th_lbl, self.sb_collapsed, iw, &pal, xmas) {
                                            self.theme = self.theme.next();
                                            self.save_ui_prefs();
                                        }
                                        if side_item(ui, "sb_lo", false, "LO", "Logout", self.sb_collapsed, iw, &pal, xmas) {
                                            self.authed = false;
                                        }
                                        if side_item(ui, "sb_ex", false, "EX", "Exit", self.sb_collapsed, iw, &pal, xmas) {
                                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                        }
                                    });
                                });

                            ui.add_space(10.0);

                            ui.vertical(|ui| {
                                ui.set_min_width(ui.available_width());

                                card(&pal).show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(RichText::new("Host").color(pal.muted).size(12.0));
                                        ui.add(egui::TextEdit::singleline(&mut self.h).desired_width(114.0));
                                        if nav_pill(ui, "gw_det", false, "GW", &pal, xmas) {
                                            if let Some(gw) = detect_default_gateway() {
                                                self.h = gw.clone();
                                                self.log(format!("[OK] Gateway terdeteksi: {gw}"));
                                            }
                                        }
                                        ui.label(RichText::new("Port").color(pal.muted).size(12.0));
                                        ui.add(egui::TextEdit::singleline(&mut self.pt).desired_width(48.0));
                                        if ui.checkbox(&mut self.tls, RichText::new("TLS").color(pal.white).size(12.0)).changed() {
                                            self.pt = if self.tls { "8729" } else { "8728" }.to_string();
                                        }
                                        ui.checkbox(&mut self.router_only, RichText::new("Router Only").color(pal.white).size(12.0));
                                        ui.label(RichText::new("User").color(pal.muted).size(12.0));
                                        ui.add(egui::TextEdit::singleline(&mut self.u).desired_width(78.0));
                                        ui.label(RichText::new("Pass").color(pal.muted).size(12.0));
                                        ui.add(egui::TextEdit::singleline(&mut self.pw).password(true).desired_width(92.0));
                                    });
                                });

                                ui.add_space(10.0);

                                match self.tab {
                                    Tab::Quick => self.ui_quick(ui, ctx, &pal, xmas),
                                    Tab::Custom => self.ui_custom(ui, ctx, &pal, xmas),
                                    Tab::Scan => self.ui_scan(ui, ctx, &pal),
                                    Tab::Speed => self.ui_speed(ui, ctx, &pal),
                                    Tab::Enhance => self.ui_enhance(ui, ctx, &pal),
                                    Tab::Topology => self.ui_topology(ui, ctx, &pal),
                                }

                                ui.add_space(10.0);

                                card(&pal).show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        pulse_dot(ui, self.busy, &pal);
                                        let st = if self.busy { "Memproses..." } else { "Log Aktivitas" };
                                        ui.label(RichText::new(st).color(pal.white).size(12.5).strong());
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            if nav_pill(ui, "log_clr", false, "Clear", &pal, xmas) {
                                                self.logs.clear();
                                            }
                                            if nav_pill(ui, "log_cpy", false, "Copy", &pal, xmas) {
                                                ctx.copy_text(self.logs.join("\n"));
                                                self.toast = "[OK] Log disalin.".to_string();
                                                self.toast_at = Instant::now();
                                            }
                                            let age = self.toast_at.elapsed().as_secs_f32();
                                            toast_bar(ui, &self.toast, age, &pal);
                                        });
                                    });
                                    egui::ScrollArea::vertical()
                                        .max_height(95.0)
                                        .auto_shrink([false, false])
                                        .stick_to_bottom(true)
                                        .show(ui, |ui| {
                                            ui.set_min_width(ui.available_width());
                                            for ln in &self.logs {
                                                ui.add(egui::Label::new(RichText::new(ln).color(pal.muted).size(11.5)).wrap());
                                            }
                                        });
                                });
                            });
                        });
                    });
            });
    }
}

fn handle_window_resize(ctx: &egui::Context, r: Rect) {
    let m = 7.0;
    let pos = ctx.input(|i| i.pointer.hover_pos());
    let down = ctx.input(|i| i.pointer.primary_pressed());
    if let Some(p) = pos {
        let left = (p.x - r.left()).abs() < m;
        let right = (r.right() - p.x).abs() < m;
        let top = (p.y - r.top()).abs() < m;
        let bot = (r.bottom() - p.y).abs() < m;
        let dir = match (left, right, top, bot) {
            (true, false, true, false) => Some((egui::ResizeDirection::NorthWest, egui::CursorIcon::ResizeNwSe)),
            (false, true, true, false) => Some((egui::ResizeDirection::NorthEast, egui::CursorIcon::ResizeNeSw)),
            (true, false, false, true) => Some((egui::ResizeDirection::SouthWest, egui::CursorIcon::ResizeNeSw)),
            (false, true, false, true) => Some((egui::ResizeDirection::SouthEast, egui::CursorIcon::ResizeNwSe)),
            (true, false, false, false) => Some((egui::ResizeDirection::West, egui::CursorIcon::ResizeHorizontal)),
            (false, true, false, false) => Some((egui::ResizeDirection::East, egui::CursorIcon::ResizeHorizontal)),
            (false, false, true, false) => Some((egui::ResizeDirection::North, egui::CursorIcon::ResizeVertical)),
            (false, false, false, true) => Some((egui::ResizeDirection::South, egui::CursorIcon::ResizeVertical)),
            _ => None,
        };
        if let Some((d, cur)) = dir {
            ctx.set_cursor_icon(cur);
            if down {
                ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(d));
            }
        }
    }
}

fn win_ctrl_btn(ui: &mut egui::Ui, kind: u8, pal: &Palette) -> bool {
    let (r, resp) = ui.allocate_exact_size(Vec2::new(26.0, 22.0), Sense::click());
    let bg = if resp.hovered() { pal.btn_h } else { pal.card };
    ui.painter().rect_filled(r, Rounding::same(6.0), bg);
    let c = r.center();
    let st = Stroke::new(1.4, pal.white);
    match kind {
        0 => {
            ui.painter().line_segment([Pos2::new(c.x - 4.5, c.y), Pos2::new(c.x + 4.5, c.y)], st);
        }
        1 => {
            ui.painter().rect_stroke(Rect::from_center_size(c, Vec2::splat(8.0)), Rounding::same(1.5), st);
        }
        _ => {
            ui.painter().line_segment([Pos2::new(c.x - 4.0, c.y - 4.0), Pos2::new(c.x + 4.0, c.y + 4.0)], st);
            ui.painter().line_segment([Pos2::new(c.x + 4.0, c.y - 4.0), Pos2::new(c.x - 4.0, c.y + 4.0)], st);
        }
    }
    resp.clicked()
}

impl App {
    fn ui_auth(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Palette) {
        ui.vertical_centered(|ui| {
            ui.add_space(68.0);
            card(pal).show(ui, |ui| {
                ui.set_min_width(320.0);
                ui.set_max_width(340.0);
                let title = if self.auth_has_acc { "LOGIN" } else { "REGISTER" };
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new(title).size(19.0).strong().color(pal.white));
                });
                ui.add_space(12.0);
                ui.allocate_ui(Vec2::new(260.0, 0.0), |ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Username").color(pal.muted).size(12.0));
                        ui.add(egui::TextEdit::singleline(&mut self.auth_u).desired_width(260.0));
                        ui.add_space(6.0);
                        ui.label(RichText::new("Password").color(pal.muted).size(12.0));
                        ui.add(egui::TextEdit::singleline(&mut self.auth_p).password(true).desired_width(260.0));
                        if !self.auth_has_acc {
                            ui.add_space(6.0);
                            ui.label(RichText::new("Confirm Password").color(pal.muted).size(12.0));
                            ui.add(egui::TextEdit::singleline(&mut self.auth_p2).password(true).desired_width(260.0));
                        }
                    });
                });
                if !self.auth_err.is_empty() {
                    ui.add_space(8.0);
                    ui.label(RichText::new(&self.auth_err).color(pal.accent).size(12.0));
                }
                ui.add_space(14.0);
                let btn_lbl = if self.busy {
                    "Memproses..."
                } else if self.auth_has_acc {
                    "Masuk"
                } else {
                    "Daftar"
                };
                let enter = ctx.input(|i| i.key_pressed(egui::Key::Enter));
                if pro_btn(ui, "auth_go", btn_lbl, !self.busy, pal) || (!self.busy && enter) {
                    let (u, p, p2, has) = (self.auth_u.clone(), self.auth_p.clone(), self.auth_p2.clone(), self.auth_has_acc);
                    if !has && p != p2 {
                        self.auth_err = "Konfirmasi password tidak cocok.".to_string();
                    } else {
                        self.auth_err.clear();
                        self.spawn(ctx, move |tx| {
                            if has {
                                match verify_login(&u, &p) {
                                    Ok(true) => { let _ = tx.send(Msg::AuthOk); }
                                    Ok(false) => { let _ = tx.send(Msg::AuthErr("Username atau password salah.".to_string())); }
                                    Err(e) => { let _ = tx.send(Msg::AuthErr(e)); }
                                }
                            } else {
                                match register_local(&u, &p) {
                                    Ok(_) => { let _ = tx.send(Msg::AuthOk); }
                                    Err(e) => { let _ = tx.send(Msg::AuthErr(e)); }
                                }
                            }
                        });
                    }
                }
            });
        });
    }

    fn ui_update(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, rel: &ReleaseInfo, pal: &Palette) {
        if !self.upd_started && self.upd_err.is_none() {
            self.upd_started = true;
            self.upd_t0 = Instant::now();
            let tx = self.tx.clone();
            let c = ctx.clone();
            let rc = rel.clone();
            thread::spawn(move || {
                let res = download_and_apply_update(&rc, |got, tot| {
                    let _ = tx.send(Msg::UpdateProgress(got, tot));
                    c.request_repaint();
                });
                if let Err(e) = res {
                    let _ = tx.send(Msg::UpdateError(e));
                    c.request_repaint();
                }
            });
        }

        ui.vertical_centered(|ui| {
            ui.add_space(90.0);
            card(pal).show(ui, |ui| {
                ui.set_min_width(460.0);
                ui.label(RichText::new("UPDATE WAJIB").size(20.0).strong().color(pal.white));
                ui.label(RichText::new(format!("{} tersedia (saat ini v{})", rel.tag, current_version())).size(13.0).color(pal.muted));
                ui.add_space(14.0);
                let el = self.upd_t0.elapsed().as_secs_f64().max(0.1);
                let bps = self.upd_got as f64 / el;
                let spd = if bps >= 1_048_576.0 {
                    format!("{:.2} MB/s", bps / 1_048_576.0)
                } else {
                    format!("{:.0} KB/s", bps / 1024.0)
                };
                let mg = self.upd_got as f64 / 1_048_576.0;
                if let Some(tot) = self.upd_tot {
                    let tgt = (self.upd_got as f32 / tot.max(1) as f32).clamp(0.0, 1.0);
                    let sm = ctx.animate_value_with_time(egui::Id::new("upd_p"), tgt, 0.14);
                    let mt = tot as f64 / 1_048_576.0;
                    let eta = if bps > 100.0 && tot > self.upd_got {
                        fmt_eta((tot - self.upd_got) as f64 / bps)
                    } else {
                        "0s".to_string()
                    };
                    ui.add(
                        egui::ProgressBar::new(sm)
                            .rounding(Rounding::same(RAD))
                            .fill(pal.btn_h)
                            .text(RichText::new(format!("{mg:.2} / {mt:.2} MB  |  {spd}  |  ETA {eta}")).color(pal.white)),
                    );
                } else {
                    ui.label(RichText::new(format!("Mengunduh... {mg:.2} MB ({spd})")).color(pal.white));
                }
                ui.add_space(10.0);
                if let Some(err) = &self.upd_err {
                    ui.label(RichText::new(format!("[ERR] {err}")).color(pal.muted));
                    if pro_btn(ui, "upd_retry", "Coba Lagi", true, pal) {
                        self.upd_err = None;
                    }
                } else {
                    ui.horizontal(|ui| {
                        pulse_dot(ui, true, pal);
                        ui.label(RichText::new("Mengunduh delta & restart otomatis...").size(12.0).color(pal.muted));
                    });
                }
            });
        });
    }

    fn ui_quick(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Palette, xmas: bool) {
        let plist = self.port_list();
        card(pal).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new("Quick Setup").size(16.0).strong().color(pal.white));
            ui.label(RichText::new("IP dinamis WAN & DHCP Server LAN otomatis").size(12.0).color(pal.muted));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("WAN").color(pal.muted).size(12.5));
                dropdown(ui, "q_wan_dd", &mut self.wan, &plist, 110.0, pal, xmas);
                ui.label(RichText::new("LAN IP").color(pal.muted).size(12.5));
                ui.add(egui::TextEdit::singleline(&mut self.lan_cidr).desired_width(130.0));
            });
            ui.add_space(10.0);
            if pro_btn(ui, "q_go", "Auto Setup & Internet", !self.busy, pal) {
                let (h, pt, tls, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.u.clone(), self.pw.clone());
                let (wan, cidr) = (self.wan.clone(), self.lan_cidr.clone());
                self.spawn(ctx, move |tx| {
                    let _ = tx.send(Msg::Log(format!("Menghubungkan ke {h}:{pt}...")));
                    let mut c = match connect_api(&h, pt, tls, &u, &pw) {
                        Ok(x) => x,
                        Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); return; }
                    };
                    let (gw, net, rng) = match parse_cidr(&cidr) {
                        Ok(v) => v,
                        Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); return; }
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
                    let msg = if ok { "[OK] Quick Setup selesai. Internet aktif." } else { "[OK] Quick Setup selesai. Cek kabel WAN." };
                    let _ = tx.send(Msg::Log(msg.to_string()));
                });
            }
        });
    }

    fn ui_custom(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Palette, xmas: bool) {
        ui.horizontal_wrapped(|ui| {
            for (id, t, lbl) in [
                ("ct_port", CustomTab::PortIp, "Port & IP"),
                ("ct_hs", CustomTab::Hotspot, "Hotspot"),
                ("ct_pw", CustomTab::Pass, "Password"),
                ("ct_dns", CustomTab::DnsNat, "DNS & NAT"),
                ("ct_rst", CustomTab::Reset, "Reset"),
                ("ct_prf", CustomTab::Profil, "Profil"),
            ] {
                if nav_pill(ui, id, self.ctab == t, lbl, pal, xmas) {
                    self.ctab = t;
                }
            }
        });
        ui.add_space(8.0);

        let plist = self.port_list();
        card(pal).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            match self.ctab {
                CustomTab::PortIp => {
                    ui.horizontal(|ui| {
                        if pro_btn(ui, "c_load_p", "Load Ports", !self.busy, pal) {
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
                        ui.label(RichText::new("Port").color(pal.muted));
                        dropdown(ui, "c_port_dd", &mut self.iface, &plist, 115.0, pal, xmas);
                        ui.label(RichText::new("Mode").color(pal.muted));
                        let modes = vec!["Dinamis (DHCP)".into(), "Statis".into()];
                        dropdown(ui, "c_mode_dd", &mut self.ip_mode, &modes, 130.0, pal, xmas);
                    });
                    if self.ip_mode == "Statis" {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("IP/CIDR").color(pal.muted));
                            ui.add(egui::TextEdit::singleline(&mut self.static_cidr).desired_width(130.0));
                            ui.label(RichText::new("GW").color(pal.muted));
                            ui.add(egui::TextEdit::singleline(&mut self.static_gw).desired_width(110.0));
                            ui.checkbox(&mut self.dhcp_srv, RichText::new("DHCP Server").color(pal.white));
                        });
                    }
                    if pro_btn(ui, "c_apply_p", "Terapkan Port", !self.busy, pal) {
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
                        ui.label(RichText::new("Port").color(pal.muted));
                        dropdown(ui, "hs_port_dd", &mut self.hs_iface, &plist, 110.0, pal, xmas);
                        ui.label(RichText::new("IP/CIDR").color(pal.muted));
                        ui.add(egui::TextEdit::singleline(&mut self.hs_cidr).desired_width(120.0));
                        ui.label(RichText::new("DNS").color(pal.muted));
                        ui.add(egui::TextEdit::singleline(&mut self.hs_dns).desired_width(110.0));
                    });
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("User").color(pal.muted));
                        ui.add(egui::TextEdit::singleline(&mut self.hs_u).desired_width(90.0));
                        ui.label(RichText::new("Pass").color(pal.muted));
                        ui.add(egui::TextEdit::singleline(&mut self.hs_p).desired_width(90.0));
                        if pro_btn(ui, "hs_go", "Setup Hotspot", !self.busy, pal) {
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
                        ui.label(RichText::new("Target User").color(pal.muted));
                        ui.add(egui::TextEdit::singleline(&mut self.tu).desired_width(100.0));
                        ui.label(RichText::new("Password Baru").color(pal.muted));
                        ui.add(egui::TextEdit::singleline(&mut self.np).password(true).desired_width(130.0));
                        if pro_btn(ui, "pw_go", "Ubah Password", !self.busy, pal) {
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
                    let dns_opts = vec!["8.8.8.8,1.1.1.1".into(), "1.1.1.1,9.9.9.9".into(), "8.8.8.8,8.8.4.4".into()];
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("WAN").color(pal.muted));
                        dropdown(ui, "dns_wan_dd", &mut self.wan, &plist, 110.0, pal, xmas);
                        ui.label(RichText::new("DNS").color(pal.muted));
                        dropdown(ui, "dns_s_dd", &mut self.dns_s, &dns_opts, 150.0, pal, xmas);
                        if pro_btn(ui, "dns_go", "Set DNS & NAT", !self.busy, pal) {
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
                        ui.checkbox(&mut self.keep_u, RichText::new("Keep Users").color(pal.white));
                        ui.checkbox(&mut self.no_def, RichText::new("No Defaults").color(pal.white));
                        if pro_btn(ui, "rst_go", "Reset Config", !self.busy, pal) {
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
                        if pro_btn(ui, "rst_rb", "Reboot", !self.busy, pal) {
                            let (h, pt, tls, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.u.clone(), self.pw.clone());
                            self.spawn(ctx, move |tx| {
                                match connect_api(&h, pt, tls, &u, &pw).and_then(|mut c| c.reboot_router()) {
                                    Ok(_) => { let _ = tx.send(Msg::Log(format!("[OK] Reboot dikirim ke {h}."))); }
                                    Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); }
                                }
                            });
                        }
                        if pro_btn(ui, "rst_sd", "Shutdown", !self.busy, pal) {
                            let (h, pt, tls, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.u.clone(), self.pw.clone());
                            self.spawn(ctx, move |tx| {
                                match connect_api(&h, pt, tls, &u, &pw).and_then(|mut c| c.shutdown_router()) {
                                    Ok(_) => { let _ = tx.send(Msg::Log(format!("[OK] Shutdown dikirim ke {h}."))); }
                                    Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); }
                                }
                            });
                        }
                    });
                }
                CustomTab::Profil => {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Profil").color(pal.muted));
                        ui.add(egui::TextEdit::singleline(&mut self.pr).desired_width(90.0));
                        ui.label(RichText::new("Key").color(pal.muted));
                        ui.add(egui::TextEdit::singleline(&mut self.ek).password(true).desired_width(110.0));
                        if pro_btn(ui, "prf_save", "Simpan", true, pal) {
                            let nc = LocalConfig {
                                host: Some(self.h.clone()),
                                port: Some(self.port_num()),
                                user: Some(self.u.clone()),
                                tls: Some(self.tls),
                                theme: Some(self.theme.label().to_string()),
                                sidebar_collapsed: Some(self.sb_collapsed),
                            };
                            let ek = if self.ek.is_empty() { None } else { Some(self.ek.as_str()) };
                            match save_local_config(&self.cp, &self.pr, &nc, ek) {
                                Ok(_) => self.log(format!("[OK] Profil '{}' disimpan.", self.pr)),
                                Err(e) => self.log(format!("[ERR] {e}")),
                            }
                        }
                        if pro_btn(ui, "prf_del", "Hapus", true, pal) {
                            match reset_local_config(&self.cp) {
                                Ok(true) => self.log("[OK] Profil dihapus."),
                                Ok(false) => self.log("Profil kosong."),
                                Err(e) => self.log(format!("[ERR] {e}")),
                            }
                        }
                    });
                }
            }
        });
    }

    fn ui_scan(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Palette) {
        card(pal).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Scan All").size(16.0).strong().color(pal.white));
                if pro_btn(ui, "sc_go", "Scan Jaringan Lokal", !self.busy, pal) {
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
                egui::ScrollArea::vertical()
                    .min_scrolled_height(220.0)
                    .max_height(260.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        for (i, d) in self.devs.iter().enumerate() {
                            if ui.selectable_label(self.sel_dev == i, RichText::new(d.label()).color(pal.white).size(12.5)).clicked() {
                                self.sel_dev = i;
                                self.h = d.ip.clone();
                            }
                        }
                    });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if pro_btn(ui, "sc_one", "Reset Salah Satu", !self.busy, pal) {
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
                    if pro_btn(ui, "sc_all", "Reset All (2x Konfirmasi)", !self.busy && self.rst_step == 0, pal) {
                        self.rst_step = 1;
                        self.rst_txt.clear();
                    }
                });

                if self.rst_step == 1 {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("Konfirmasi [1/2]: Reset {} perangkat?", self.devs.len())).color(pal.white));
                        if pro_btn(ui, "sc_c1", "Lanjut", true, pal) { self.rst_step = 2; }
                        if pro_btn(ui, "sc_b1", "Batal", true, pal) { self.rst_step = 0; }
                    });
                } else if self.rst_step == 2 {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Konfirmasi [2/2]: Ketik RESET").color(pal.white));
                        ui.add(egui::TextEdit::singleline(&mut self.rst_txt).desired_width(90.0));
                        if pro_btn(ui, "sc_c2", "Eksekusi", self.rst_txt.trim() == "RESET", pal) {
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
                        if pro_btn(ui, "sc_b2", "Batal", true, pal) { self.rst_step = 0; }
                    });
                }
            }
        });
    }

    fn ui_speed(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Palette) {
        card(pal).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Speed Test").size(16.0).strong().color(pal.white));
                if pro_btn(ui, "sp_go", "Mulai Test", !self.busy, pal) {
                    self.spd_res = None;
                    self.spd_prog = 0.0;
                    self.spawn(ctx, move |tx| {
                        let _ = tx.send(Msg::Log("Menjalankan real speed test...".to_string()));
                        let res = run_real_speedtest(|st, pg| {
                            let _ = tx.send(Msg::SpeedStage(st.to_string(), pg));
                        });
                        match res {
                            Ok(r) => {
                                let _ = tx.send(Msg::Log(format!(
                                    "[OK] Down {:.1} Mbps | Up {:.1} Mbps | Ping {:.1} ms",
                                    r.down_mbps, r.up_mbps, r.ping_ms
                                )));
                                let _ = tx.send(Msg::SpeedDone(r));
                            }
                            Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); }
                        }
                    });
                }
            });

            ui.add_space(6.0);
            let smooth = ctx.animate_value_with_time(egui::Id::new("sp_pg"), self.spd_prog, 0.16);
            ui.add(
                egui::ProgressBar::new(smooth)
                    .rounding(Rounding::same(RAD))
                    .fill(pal.btn_h)
                    .text(RichText::new(&self.spd_stage).color(pal.white)),
            );

            if let Some(r) = &self.spd_res {
                ui.add_space(10.0);
                let bw = ((ui.available_width() - 36.0) / 4.0).max(105.0);
                ui.horizontal_wrapped(|ui| {
                    metric_box(ui, "Download", &format!("{:.1} Mbps", r.down_mbps), bw, pal);
                    metric_box(ui, "Upload", &format!("{:.1} Mbps", r.up_mbps), bw, pal);
                    metric_box(ui, "Ping", &format!("{:.1} ms", r.ping_ms), bw, pal);
                    metric_box(ui, "Jitter", &format!("{:.1} ms", r.jitter_ms), bw, pal);
                });
            }
        });
    }

    fn ui_enhance(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Palette) {
        let my_ip = local_v4().map(|x| x.to_string()).unwrap_or_else(|| "-".to_string());
        card(pal).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new("Enchanted Internet").size(16.0).strong().color(pal.white));
            ui.label(
                RichText::new(format!("Hapus semua limit bandwidth, aktifkan FastTrack & DNS cache, serta prioritaskan OS ini ({my_ip})"))
                    .size(12.0)
                    .color(pal.muted),
            );
            ui.add_space(10.0);
            if pro_btn(ui, "en_go", "Optimize & Prioritaskan Client Ini", !self.busy, pal) {
                let (h, pt, tls, ro, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.router_only, self.u.clone(), self.pw.clone());
                let cip = local_v4().map(|x| x.to_string());
                self.spawn(ctx, move |tx| {
                    if !ro {
                        if let Ok(mut c) = connect_api(&h, pt, tls, &u, &pw) {
                            if let Ok(steps) = c.enhance_internet(cip.as_deref()) {
                                for st in steps {
                                    let _ = tx.send(Msg::Log(format!(" - {st}")));
                                }
                                let _ = tx.send(Msg::Log("[OK] Enchanted Internet diterapkan.".to_string()));
                                return;
                            }
                        }
                    }
                    match router_only_enhance(&h, &u) {
                        Ok(steps) => {
                            for st in steps {
                                let _ = tx.send(Msg::Log(format!(" - {st}")));
                            }
                            let _ = tx.send(Msg::Log("[OK] Optimasi Router Only selesai.".to_string()));
                        }
                        Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); }
                    }
                });
            }
        });
    }

    fn ui_topology(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Palette) {
        card(pal).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Topologi Interaktif").size(16.0).strong().color(pal.white));
                if pro_btn(ui, "tp_ref", "Refresh", !self.busy, pal) {
                    self.trigger_topo_refresh(ctx);
                }
                if pro_btn(ui, "tp_rst", "Reset View", true, pal) {
                    self.topo_pan = Vec2::ZERO;
                    self.topo_zoom = 1.0;
                    self.topo_offs.clear();
                    self.topo_sel = None;
                    self.topo_traffic = None;
                }
                ui.label(RichText::new(format!("{:.0}%", self.topo_zoom * 100.0)).color(pal.muted).size(11.5));
                ui.checkbox(&mut self.topo_auto, RichText::new("Auto (5s)").color(pal.white));
                if pro_btn(ui, "tp_adm", "Jadikan Client Admin", !self.busy, pal) {
                    let (h, pt, tls, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.u.clone(), self.pw.clone());
                    let cip = local_v4().map(|x| x.to_string());
                    self.spawn(ctx, move |tx| {
                        match connect_api(&h, pt, tls, &u, &pw).and_then(|mut c| c.enhance_internet(cip.as_deref())) {
                            Ok(_) => { let _ = tx.send(Msg::Log("[OK] Client ini dijadikan Admin jaringan lokal (Priority 1).".to_string())); }
                            Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); }
                        }
                    });
                }
            });

            ui.add_space(6.0);
            if let Some(t) = self.topo.clone() {
                let avail_w = ui.available_width();
                let (canvas, bg_resp) = ui.allocate_exact_size(Vec2::new(avail_w, 290.0), Sense::drag());
                if bg_resp.dragged() {
                    self.topo_pan += bg_resp.drag_delta();
                }
                if bg_resp.hovered() {
                    let sc = ui.input(|i| i.raw_scroll_delta.y);
                    if sc.abs() > 0.1 {
                        let old_z = self.topo_zoom;
                        let new_z = (old_z * (1.0 + sc * 0.0018)).clamp(0.4, 2.5);
                        if let Some(mp) = ui.input(|i| i.pointer.hover_pos()) {
                            let origin = canvas.center() + self.topo_pan;
                            let rel = (mp - origin) / old_z;
                            self.topo_pan = mp - canvas.center() - rel * new_z;
                        }
                        self.topo_zoom = new_z;
                    }
                }
                let z = self.topo_zoom;
                let now_t = ui.input(|i| i.time) as f32;
                let p = ui.painter_at(canvas);
                p.rect_filled(canvas, Rounding::same(RAD), pal.bg);

                let origin = canvas.center() + self.topo_pan;
                let root_off = *self.topo_offs.get("root").unwrap_or(&Vec2::ZERO);
                let root_center = origin + Vec2::new(0.0, -95.0 * z) + root_off;
                let root_rect = Rect::from_center_size(root_center, Vec2::new(152.0 * z, 54.0 * z));
                let r_resp = ui.interact(root_rect.intersect(canvas), egui::Id::new("tp_root"), Sense::drag());
                if r_resp.dragged() {
                    *self.topo_offs.entry("root".to_string()).or_default() += r_resp.drag_delta();
                }

                let nb = t.branches.len().max(1);
                let br_span = ((nb as f32 - 1.0) * 165.0 * z).max(0.0);

                for (i, br) in t.branches.iter().enumerate() {
                    let bid = format!("br:{}", br.iface);
                    let boff = *self.topo_offs.get(&bid).unwrap_or(&Vec2::ZERO);
                    let bx = -br_span * 0.5 + i as f32 * 165.0 * z;
                    let bcenter = origin + Vec2::new(bx, 0.0) + boff;
                    let brect = Rect::from_center_size(bcenter, Vec2::new(122.0 * z, 44.0 * z));

                    let bp0 = Pos2::new(root_rect.center().x, root_rect.bottom());
                    let bp1 = Pos2::new(brect.center().x, brect.top());
                    let line_col = if br.disabled { Color32::from_rgb(239, 68, 68) } else { pal.btn_h };
                    p.line_segment([bp0, bp1], Stroke::new(1.8, line_col));
                    if !br.disabled && br.up {
                        let ft = (now_t * 0.65 + i as f32 * 0.21).fract();
                        p.circle_filled(bp0.lerp(bp1, ft), (2.8 * z).max(1.5), pal.white);
                    }

                    let nc = br.children.len().max(1);
                    let c_span = ((nc as f32 - 1.0) * 136.0 * z).max(0.0);
                    for (j, nd) in br.children.iter().enumerate() {
                        let noff = *self.topo_offs.get(&nd.id).unwrap_or(&Vec2::ZERO);
                        let nx = -c_span * 0.5 + j as f32 * 136.0 * z;
                        let ncenter = bcenter + Vec2::new(nx, 92.0 * z) + noff;
                        let nrect = Rect::from_center_size(ncenter, Vec2::new(124.0 * z, 48.0 * z));

                        let np0 = Pos2::new(brect.center().x, brect.bottom());
                        let np1 = Pos2::new(nrect.center().x, nrect.top());
                        let n_line = if nd.blocked || br.disabled { Color32::from_rgb(239, 68, 68) } else { pal.muted };
                        p.line_segment([np0, np1], Stroke::new(1.5, n_line));
                        if !nd.blocked && !br.disabled {
                            let ft = (now_t * 0.8 + (i + j) as f32 * 0.17).fract();
                            p.circle_filled(np0.lerp(np1, ft), (2.4 * z).max(1.3), pal.accent);
                        }

                        if canvas.intersects(nrect) {
                            let nresp = ui.interact(nrect.intersect(canvas), egui::Id::new(&nd.id), Sense::click_and_drag());
                            if nresp.dragged() {
                                *self.topo_offs.entry(nd.id.clone()).or_default() += nresp.drag_delta();
                            }
                            if nresp.clicked() {
                                self.topo_sel = Some(TopoSel::Node(nd.clone()));
                            }
                        }

                        let nbg = if nd.blocked { Color32::from_rgb(130, 32, 32) } else if nd.is_client { pal.btn_h } else { pal.elev };
                        p.rect_filled(nrect, Rounding::same(RAD * z), nbg);
                        let ik = if nd.is_client { 2 } else if nd.is_mobile { 3 } else { 1 };
                        let cp = p.with_clip_rect(nrect.intersect(canvas));
                        draw_topo_icon(&cp, nrect, ik, z, pal);
                        draw_node_txt(&cp, nrect, &nd.title, &nd.ip, z, pal);
                    }

                    if canvas.intersects(brect) {
                        let bresp = ui.interact(brect.intersect(canvas), egui::Id::new(&bid), Sense::click_and_drag());
                        if bresp.dragged() {
                            *self.topo_offs.entry(bid.clone()).or_default() += bresp.drag_delta();
                        }
                        if bresp.clicked() {
                            self.topo_sel = Some(TopoSel::Branch(br.clone()));
                            self.fetch_branch_traffic(ctx, br.iface.clone());
                        }
                    }

                    let bbg = if br.disabled { Color32::from_rgb(130, 32, 32) } else { pal.btn };
                    p.rect_filled(brect, Rounding::same(RAD * z), bbg);
                    let bst = if br.disabled { "MATI" } else if br.up { "UP" } else { "DOWN" };
                    let cp = p.with_clip_rect(brect.intersect(canvas));
                    draw_topo_icon(&cp, brect, 1, z, pal);
                    draw_node_txt(&cp, brect, &br.iface, bst, z, pal);
                }

                p.rect_filled(root_rect, Rounding::same(RAD * z), pal.btn_a);
                let cp = p.with_clip_rect(root_rect.intersect(canvas));
                draw_topo_icon(&cp, root_rect, 0, z, pal);
                draw_node_txt(&cp, root_rect, &t.root_title, &t.root_ip, z, pal);
                ctx.request_repaint();

                if let Some(sel) = self.topo_sel.clone() {
                    ui.add_space(8.0);
                    egui::Frame::none()
                        .fill(pal.elev)
                        .rounding(Rounding::same(RAD))
                        .inner_margin(12.0)
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            match sel {
                                TopoSel::Branch(br) => {
                                    ui.horizontal(|ui| {
                                        let st = if br.disabled { "DISABLED (MATI)" } else if br.up { "UP" } else { "DOWN" };
                                        let traf = match &self.topo_traffic {
                                            Some((ifn, rx, tx)) if ifn == &br.iface => {
                                                let tot = rx + tx;
                                                let load = if tot > 80.0 { "FULL" } else if tot > 25.0 { "PADAT" } else { "NORMAL" };
                                                format!("  |  Rx {rx:.2} / Tx {tx:.2} Mbps ({load})")
                                            }
                                            _ => String::new(),
                                        };
                                        ui.label(RichText::new(format!("Jalur: {}  |  Status: {}{}", br.iface, st, traf)).color(pal.white).strong());
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            if !br.iface_id.is_empty() {
                                                let lbl = if br.disabled { "Nyalakan Jalur" } else { "Matikan Jalur" };
                                                if pro_btn(ui, "tp_btog", lbl, !self.busy, pal) {
                                                    let (h, pt, tls, ro, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.router_only, self.u.clone(), self.pw.clone());
                                                    let (iid, nm, en) = (br.iface_id.clone(), br.iface.clone(), br.disabled);
                                                    self.spawn(ctx, move |tx| {
                                                        match connect_api(&h, pt, tls, &u, &pw).and_then(|mut c| c.set_interface_enabled(&iid, en)) {
                                                            Ok(_) => {
                                                                let act = if en { "dinyalakan" } else { "dimatikan" };
                                                                let _ = tx.send(Msg::Log(format!("[OK] Jalur {nm} {act}.")));
                                                                if let Ok(nt) = fetch_live_topology(&h, pt, tls, ro, &u, &pw) {
                                                                    let _ = tx.send(Msg::Topo(nt));
                                                                }
                                                            }
                                                            Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); }
                                                        }
                                                    });
                                                }
                                            }
                                            if pro_btn(ui, "tp_trf", "Traffic", true, pal) {
                                                self.fetch_branch_traffic(ctx, br.iface.clone());
                                            }
                                        });
                                    });
                                }
                                TopoSel::Node(nd) => {
                                    ui.horizontal(|ui| {
                                        let hn = if nd.hostname.is_empty() { "-" } else { nd.hostname.as_str() };
                                        let mc = if nd.mac.is_empty() { "-" } else { nd.mac.as_str() };
                                        ui.label(
                                            RichText::new(format!("{}  |  IP: {}  |  Host: {}  |  MAC: {}  |  Port: {}", nd.kind, nd.ip, hn, mc, nd.iface))
                                                .color(pal.white)
                                                .size(12.0),
                                        );
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            if !nd.ip.is_empty() {
                                                if pro_btn(ui, "tp_blk", "Putus Jalur", !self.busy, pal) {
                                                    let (h, pt, tls, ro, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.router_only, self.u.clone(), self.pw.clone());
                                                    let ip = nd.ip.clone();
                                                    if let Some(t) = &mut self.topo {
                                                        for br in &mut t.branches {
                                                            for c in &mut br.children {
                                                                if c.ip == ip {
                                                                    c.blocked = true;
                                                                }
                                                            }
                                                        }
                                                    }
                                                    self.spawn(ctx, move |tx| {
                                                        if !ro {
                                                            if let Ok(mut c) = connect_api(&h, pt, tls, &u, &pw) {
                                                                if c.set_client_blocked(&ip, true).is_ok() {
                                                                    let _ = tx.send(Msg::Log(format!("[OK] Jalur {ip} diputus dari MikroTik.")));
                                                                    return;
                                                                }
                                                            }
                                                        }
                                                        match router_only_block(&h, &u, &ip, true) {
                                                            Ok(msg) => { let _ = tx.send(Msg::Log(format!("[OK] {msg}"))); }
                                                            Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); }
                                                        }
                                                    });
                                                }
                                                if pro_btn(ui, "tp_unb", "Sambung", !self.busy, pal) {
                                                    let (h, pt, tls, ro, u, pw) = (self.h.clone(), self.port_num(), self.tls, self.router_only, self.u.clone(), self.pw.clone());
                                                    let ip = nd.ip.clone();
                                                    if let Some(t) = &mut self.topo {
                                                        for br in &mut t.branches {
                                                            for c in &mut br.children {
                                                                if c.ip == ip {
                                                                    c.blocked = false;
                                                                }
                                                            }
                                                        }
                                                    }
                                                    self.spawn(ctx, move |tx| {
                                                        if !ro {
                                                            if let Ok(mut c) = connect_api(&h, pt, tls, &u, &pw) {
                                                                if c.set_client_blocked(&ip, false).is_ok() {
                                                                    let _ = tx.send(Msg::Log(format!("[OK] Jalur {ip} disambung kembali.")));
                                                                    return;
                                                                }
                                                            }
                                                        }
                                                        match router_only_block(&h, &u, &ip, false) {
                                                            Ok(msg) => { let _ = tx.send(Msg::Log(format!("[OK] {msg}"))); }
                                                            Err(e) => { let _ = tx.send(Msg::Log(format!("[ERR] {e}"))); }
                                                        }
                                                    });
                                                }
                                            }
                                        });
                                    });
                                }
                            }
                        });
                }
            } else {
                ui.label(RichText::new("Klik Refresh untuk memuat topologi interaktif (drag canvas/node, klik node untuk detail & matikan/nyalakan jalur).").color(pal.muted).size(12.0));
            }
        });
    }
}

fn draw_topo_icon(p: &egui::Painter, r: Rect, kind: u8, z: f32, pal: &Palette) {
    let cx = r.left() + 14.0 * z;
    let cy = r.center().y;
    match kind {
        0 => {
            let box_r = Rect::from_center_size(Pos2::new(cx, cy + 2.0 * z), Vec2::new(14.0 * z, 9.0 * z));
            p.rect_filled(box_r, Rounding::same(2.0 * z), pal.white);
            p.line_segment([Pos2::new(cx - 4.0 * z, cy - 2.0 * z), Pos2::new(cx - 4.0 * z, cy - 8.0 * z)], Stroke::new(1.5 * z, pal.white));
            p.line_segment([Pos2::new(cx + 4.0 * z, cy - 2.0 * z), Pos2::new(cx + 4.0 * z, cy - 8.0 * z)], Stroke::new(1.5 * z, pal.white));
        }
        1 => {
            let box_r = Rect::from_center_size(Pos2::new(cx, cy), Vec2::new(14.0 * z, 8.0 * z));
            p.rect_filled(box_r, Rounding::same(2.0 * z), pal.white);
            for dx in [-4.0, 0.0, 4.0] {
                p.circle_filled(Pos2::new(cx + dx * z, cy), (1.2 * z).max(0.8), pal.card);
            }
        }
        2 => {
            let scr = Rect::from_center_size(Pos2::new(cx, cy - 2.0 * z), Vec2::new(13.0 * z, 9.0 * z));
            p.rect_filled(scr, Rounding::same(2.0 * z), pal.white);
            p.line_segment([Pos2::new(cx - 4.0 * z, cy + 5.0 * z), Pos2::new(cx + 4.0 * z, cy + 5.0 * z)], Stroke::new(1.6 * z, pal.white));
        }
        _ => {
            let ph = Rect::from_center_size(Pos2::new(cx, cy), Vec2::new(8.0 * z, 14.0 * z));
            p.rect_filled(ph, Rounding::same(2.0 * z), pal.white);
            p.circle_filled(Pos2::new(cx, cy + 4.5 * z), (1.0 * z).max(0.6), pal.card);
        }
    }
}

fn draw_node_txt(p: &egui::Painter, r: Rect, title: &str, sub: &str, z: f32, pal: &Palette) {
    let x_off = 28.0 * z;
    let tg = p.layout_no_wrap(title.to_string(), egui::FontId::proportional((11.5 * z).max(6.5)), pal.white);
    let sg = p.layout_no_wrap(sub.to_string(), egui::FontId::proportional((10.0 * z).max(5.5)), pal.muted);
    p.galley(Pos2::new(r.left() + x_off, r.top() + 7.0 * z), tg, pal.white);
    p.galley(Pos2::new(r.left() + x_off, r.top() + 23.0 * z), sg, pal.muted);
}

fn metric_box(ui: &mut egui::Ui, lbl: &str, val: &str, w: f32, pal: &Palette) {
    egui::Frame::none()
        .fill(pal.elev)
        .rounding(Rounding::same(RAD))
        .inner_margin(12.0)
        .show(ui, |ui| {
            ui.set_min_width(w);
            ui.label(RichText::new(lbl).color(pal.muted).size(11.5));
            ui.label(RichText::new(val).color(pal.white).size(15.5).strong());
        });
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
