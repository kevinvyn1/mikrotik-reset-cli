use eframe::egui::{self, Color32, Id, Pos2, Rect, RichText, Rounding, Sense, Stroke, Vec2};

pub const RAD: f32 = 10.0;
pub const WIN_RAD: f32 = 18.0;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    Default,
    Christmas,
    LiquidGlass,
}

impl Theme {
    pub fn next(self) -> Self {
        match self {
            Theme::Default => Theme::Christmas,
            Theme::Christmas => Theme::LiquidGlass,
            Theme::LiquidGlass => Theme::Default,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Theme::Default => "Default",
            Theme::Christmas => "Christmas",
            Theme::LiquidGlass => "Liquid Glass",
        }
    }
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub card: Color32,
    pub elev: Color32,
    pub btn: Color32,
    pub btn_h: Color32,
    pub btn_a: Color32,
    pub white: Color32,
    pub muted: Color32,
    pub accent: Color32,
}

pub const PAL_DEFAULT: Palette = Palette {
    bg: Color32::from_rgb(18, 20, 24),
    card: Color32::from_rgb(27, 30, 36),
    elev: Color32::from_rgb(35, 39, 48),
    btn: Color32::from_rgb(42, 47, 57),
    btn_h: Color32::from_rgb(56, 62, 75),
    btn_a: Color32::from_rgb(72, 80, 96),
    white: Color32::from_rgb(248, 250, 252),
    muted: Color32::from_rgb(148, 156, 168),
    accent: Color32::from_rgb(226, 232, 240),
};

pub const PAL_CHRISTMAS: Palette = Palette {
    bg: Color32::from_rgb(154, 24, 34),
    card: Color32::from_rgb(180, 38, 48),
    elev: Color32::from_rgb(198, 56, 66),
    btn: Color32::from_rgb(212, 70, 80),
    btn_h: Color32::from_rgb(226, 90, 98),
    btn_a: Color32::from_rgb(248, 250, 252),
    white: Color32::from_rgb(255, 255, 255),
    muted: Color32::from_rgb(250, 210, 214),
    accent: Color32::from_rgb(253, 224, 71),
};

pub const PAL_LIQUID: Palette = Palette {
    bg: Color32::from_rgb(13, 15, 20),
    card: Color32::from_rgba_premultiplied(28, 34, 42, 185),
    elev: Color32::from_rgba_premultiplied(44, 52, 66, 195),
    btn: Color32::from_rgba_premultiplied(92, 74, 178, 210),
    btn_h: Color32::from_rgba_premultiplied(112, 96, 212, 230),
    btn_a: Color32::from_rgba_premultiplied(242, 204, 58, 235),
    white: Color32::from_rgb(252, 253, 255),
    muted: Color32::from_rgb(196, 206, 220),
    accent: Color32::from_rgb(250, 204, 21),
};

pub fn draw_liquid_bg(ctx: &egui::Context, painter: &egui::Painter, rect: Rect, active: bool) {
    if !active {
        return;
    }
    let t = ctx.input(|i| i.time) as f32;
    let c1 = Pos2::new(
        rect.left() + rect.width() * (0.20 + (t * 0.25).sin() * 0.04),
        rect.top() + rect.height() * (0.28 + (t * 0.20).cos() * 0.04),
    );
    let c2 = Pos2::new(
        rect.left() + rect.width() * (0.78 + (t * 0.18).cos() * 0.05),
        rect.top() + rect.height() * (0.24 + (t * 0.22).sin() * 0.04),
    );
    let c3 = Pos2::new(
        rect.left() + rect.width() * (0.62 + (t * 0.15).sin() * 0.05),
        rect.top() + rect.height() * (0.82 + (t * 0.19).cos() * 0.03),
    );
    for (center, r, col) in [
        (c1, 210.0, Color32::from_rgba_unmultiplied(34, 139, 98, 34)),
        (c2, 220.0, Color32::from_rgba_unmultiplied(250, 204, 21, 26)),
        (c3, 230.0, Color32::from_rgba_unmultiplied(109, 82, 214, 34)),
    ] {
        painter.circle_filled(center, r, col);
        painter.circle_filled(center, r * 0.62, col);
    }
    let gloss = Rect::from_min_size(Pos2::new(rect.left() + 18.0, rect.top() + 1.0), Vec2::new(rect.width() - 36.0, 2.0));
    painter.rect_filled(gloss, Rounding::same(1.0), Color32::from_rgba_unmultiplied(255, 255, 255, 48));
    ctx.request_repaint();
}

impl Palette {
    pub fn lerp(a: &Palette, b: &Palette, t: f32) -> Palette {
        Palette {
            bg: lerp_c(a.bg, b.bg, t),
            card: lerp_c(a.card, b.card, t),
            elev: lerp_c(a.elev, b.elev, t),
            btn: lerp_c(a.btn, b.btn, t),
            btn_h: lerp_c(a.btn_h, b.btn_h, t),
            btn_a: lerp_c(a.btn_a, b.btn_a, t),
            white: lerp_c(a.white, b.white, t),
            muted: lerp_c(a.muted, b.muted, t),
            accent: lerp_c(a.accent, b.accent, t),
        }
    }

    pub fn active_txt(&self, xmas: bool) -> Color32 {
        if xmas {
            Color32::from_rgb(154, 24, 34)
        } else {
            self.white
        }
    }
}

pub fn ease_out(t: f32) -> f32 {
    let inv = 1.0 - t.clamp(0.0, 1.0);
    1.0 - inv * inv * inv
}

pub fn lerp_c(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 { (x as f32 + (y as f32 - x as f32) * t).round() as u8 };
    Color32::from_rgba_unmultiplied(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()), mix(a.a(), b.a()))
}

pub fn card(pal: &Palette) -> egui::Frame {
    egui::Frame::none()
        .fill(pal.card)
        .rounding(Rounding::same(RAD))
        .inner_margin(16.0)
}

pub fn draw_snow(ctx: &egui::Context, painter: &egui::Painter, rect: Rect, alpha: f32) {
    if alpha <= 0.01 {
        return;
    }
    let t = ctx.input(|i| i.time) as f32;
    let a = (110.0 * alpha.clamp(0.0, 1.0)) as u8;
    let col = Color32::from_rgba_unmultiplied(255, 255, 255, a);
    for i in 0..28 {
        let fi = i as f32;
        let x_base = ((fi * 73.13).sin() * 0.5 + 0.5) * rect.width();
        let drift = (t * (0.4 + (i % 4) as f32 * 0.15) + fi).sin() * 14.0;
        let speed = 18.0 + (i % 5) as f32 * 7.0;
        let y = ((t * speed + fi * 41.7) % rect.height()).max(0.0);
        let rad = 1.4 + (i % 3) as f32 * 0.7;
        painter.circle_filled(Pos2::new(rect.left() + x_base + drift, rect.top() + y), rad, col);
    }
    ctx.request_repaint();
}

pub fn draw_logo(ui: &mut egui::Ui, sz: f32, pal: &Palette, xmas: bool) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(sz), Sense::hover());
    let p = ui.painter();
    p.rect_filled(r, Rounding::same(RAD), pal.btn_a);
    let c = r.center();
    let d = sz * 0.24;
    let top = Pos2::new(c.x, c.y - d);
    let bl = Pos2::new(c.x - d, c.y + d * 0.8);
    let br = Pos2::new(c.x + d, c.y + d * 0.8);
    let nc = pal.active_txt(xmas);
    let st = Stroke::new(1.5, if xmas { pal.card } else { pal.muted });
    p.line_segment([top, bl], st);
    p.line_segment([top, br], st);
    p.line_segment([bl, br], st);
    p.circle_filled(top, 2.8, nc);
    p.circle_filled(bl, 2.8, nc);
    p.circle_filled(br, 2.8, nc);
}

pub fn side_item(
    ui: &mut egui::Ui,
    id_s: &str,
    active: bool,
    code: &str,
    lbl: &str,
    collapsed: bool,
    w: f32,
    pal: &Palette,
    xmas: bool,
) -> bool {
    let id = Id::new(id_s);
    let anim = ui.ctx().animate_bool_with_time(id.with("act"), active, 0.16);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 36.0), Sense::click());
    let hov = ui.ctx().animate_bool_with_time(id.with("hov"), resp.hovered(), 0.12);
    let press = if resp.is_pointer_button_down_on() { 0.98 } else { 1.0 };
    let r = Rect::from_center_size(rect.center(), rect.size() * press);

    let bg = lerp_c(lerp_c(pal.card, pal.btn_h, hov), pal.btn_a, anim);
    let atxt = pal.active_txt(xmas);
    let tc = lerp_c(lerp_c(pal.muted, pal.white, hov), atxt, anim);

    ui.painter().rect_filled(r, Rounding::same(RAD), bg);

    let cg = ui.painter().layout_no_wrap(code.to_string(), egui::FontId::monospace(11.5), tc);
    if collapsed {
        let cp = Pos2::new(r.center().x - cg.size().x * 0.5, r.center().y - cg.size().y * 0.5);
        ui.painter().galley(cp, cg, tc);
    } else {
        let cp = Pos2::new(r.left() + 12.0, r.center().y - cg.size().y * 0.5);
        ui.painter().galley(cp, cg, tc);
        let lg = ui.painter().layout_no_wrap(lbl.to_string(), egui::FontId::proportional(13.0), tc);
        let lp = Pos2::new(r.left() + 36.0, r.center().y - lg.size().y * 0.5);
        ui.painter().galley(lp, lg, tc);
    }

    resp.clicked()
}

pub fn nav_pill(ui: &mut egui::Ui, id_s: &str, active: bool, lbl: &str, pal: &Palette, xmas: bool) -> bool {
    let id = Id::new(id_s);
    let anim = ui.ctx().animate_bool_with_time(id.with("act"), active, 0.16);
    let font = egui::FontId::proportional(12.5);
    let galley = ui.painter().layout_no_wrap(lbl.to_string(), font, pal.white);
    let sz = Vec2::new(galley.size().x + 22.0, 32.0);
    let (rect, resp) = ui.allocate_exact_size(sz, Sense::click());

    let hov = ui.ctx().animate_bool_with_time(id.with("hov"), resp.hovered(), 0.12);
    let press = if resp.is_pointer_button_down_on() { 0.97 } else { 1.0 };
    let r = Rect::from_center_size(rect.center(), rect.size() * press);

    let bg = lerp_c(lerp_c(pal.elev, pal.btn_h, hov), pal.btn_a, anim);
    let tc = lerp_c(lerp_c(pal.muted, pal.white, hov), pal.active_txt(xmas), anim);

    ui.painter().rect_filled(r, Rounding::same(RAD), bg);
    let tp = Pos2::new(r.center().x - galley.size().x * 0.5, r.center().y - galley.size().y * 0.5);
    ui.painter().galley(tp, galley, tc);

    resp.clicked()
}

pub fn pro_btn(ui: &mut egui::Ui, id_s: &str, lbl: &str, enabled: bool, pal: &Palette) -> bool {
    let id = Id::new(id_s);
    let font = egui::FontId::proportional(13.0);
    let galley = ui.painter().layout_no_wrap(lbl.to_string(), font, pal.white);
    let sz = Vec2::new(galley.size().x + 26.0, 34.0);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(sz, sense);

    let hov = ui.ctx().animate_bool_with_time(id.with("hov"), enabled && resp.hovered(), 0.12);
    let press = if enabled && resp.is_pointer_button_down_on() { 0.97 } else { 1.0 };
    let r = Rect::from_center_size(rect.center(), rect.size() * press);

    let bg = if enabled { lerp_c(pal.btn, pal.btn_h, hov) } else { pal.elev };
    let tc = if enabled { pal.white } else { pal.muted };

    ui.painter().rect_filled(r, Rounding::same(RAD), bg);
    let tp = Pos2::new(r.center().x - galley.size().x * 0.5, r.center().y - galley.size().y * 0.5);
    ui.painter().galley(tp, galley, tc);

    enabled && resp.clicked()
}

pub fn dropdown(
    ui: &mut egui::Ui,
    id_s: &str,
    cur: &mut String,
    opts: &[String],
    w: f32,
    pal: &Palette,
    xmas: bool,
) -> bool {
    let id = Id::new(id_s);
    let open_id = id.with("open");
    let mut is_open = ui.ctx().data_mut(|d| d.get_temp::<bool>(open_id).unwrap_or(false));
    let mut changed = false;

    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 32.0), Sense::click());
    let hov = ui.ctx().animate_bool_with_time(id.with("hov"), resp.hovered(), 0.12);
    let bg = lerp_c(pal.elev, pal.btn_h, hov);
    ui.painter().rect_filled(rect, Rounding::same(RAD), bg);

    let txt = if cur.is_empty() { "-" } else { cur.as_str() };
    let fg = ui.painter().layout_no_wrap(txt.to_string(), egui::FontId::proportional(12.5), pal.white);
    ui.painter().galley(Pos2::new(rect.left() + 10.0, rect.center().y - fg.size().y * 0.5), fg, pal.white);

    let arrow = if is_open { "^" } else { "v" };
    let ag = ui.painter().layout_no_wrap(arrow.to_string(), egui::FontId::proportional(11.0), pal.muted);
    ui.painter().galley(Pos2::new(rect.right() - 18.0, rect.center().y - ag.size().y * 0.5), ag, pal.muted);

    if resp.clicked() {
        is_open = !is_open;
    }

    let anim = ui.ctx().animate_bool_with_time(id.with("anim"), is_open, 0.16);
    let e = ease_out(anim);

    if e > 0.01 && !opts.is_empty() {
        let area_id = id.with("popup");
        let pos = Pos2::new(rect.left(), rect.bottom() + 4.0);
        let pop_resp = egui::Area::new(area_id)
            .order(egui::Order::Foreground)
            .fixed_pos(pos)
            .show(ui.ctx(), |ui| {
                let row_h = 28.0;
                let full_h = (opts.len() as f32 * row_h).min(180.0) + 8.0;
                let cur_h = full_h * e;
                egui::Frame::none()
                    .fill(pal.elev)
                    .rounding(Rounding::same(RAD))
                    .inner_margin(4.0)
                    .show(ui, |ui| {
                        ui.set_min_width(w - 8.0);
                        ui.set_max_height(cur_h);
                        egui::ScrollArea::vertical().max_height(cur_h).show(ui, |ui| {
                            for opt in opts {
                                let sel = cur == opt;
                                let (rr, rresp) = ui.allocate_exact_size(Vec2::new(w - 12.0, row_h), Sense::click());
                                let rhov = rresp.hovered();
                                let rbg = if sel { pal.btn_a } else if rhov { pal.btn_h } else { pal.elev };
                                ui.painter().rect_filled(rr, Rounding::same(6.0), rbg);
                                let tc = if sel { pal.active_txt(xmas) } else if rhov { pal.white } else { pal.muted };
                                let og = ui.painter().layout_no_wrap(opt.clone(), egui::FontId::proportional(12.5), tc);
                                ui.painter().galley(Pos2::new(rr.left() + 8.0, rr.center().y - og.size().y * 0.5), og, tc);
                                if rresp.clicked() {
                                    *cur = opt.clone();
                                    changed = true;
                                    is_open = false;
                                }
                            }
                        });
                    });
            });
        if ui.input(|i| i.pointer.any_click()) && !resp.hovered() && !pop_resp.response.hovered() {
            is_open = false;
        }
    }

    ui.ctx().data_mut(|d| d.insert_temp(open_id, is_open));
    changed
}

pub fn pulse_dot(ui: &mut egui::Ui, active: bool, pal: &Palette) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    if active {
        let t = ui.input(|i| i.time) as f32;
        let pulse = (t * 4.5).sin() * 0.5 + 0.5;
        let rad = 3.2 + pulse * 1.6;
        let col = lerp_c(pal.muted, pal.white, pulse);
        ui.painter().circle_filled(r.center(), rad, col);
        ui.ctx().request_repaint();
    } else {
        ui.painter().circle_filled(r.center(), 3.2, pal.muted);
    }
}

pub fn toast_bar(ui: &mut egui::Ui, msg: &str, age_secs: f32, pal: &Palette) {
    if msg.is_empty() || age_secs > 4.5 {
        return;
    }
    let fade_in = ease_out((age_secs / 0.18).clamp(0.0, 1.0));
    let fade_out = if age_secs > 3.8 {
        (1.0 - (age_secs - 3.8) / 0.7).clamp(0.0, 1.0)
    } else {
        1.0
    };
    let a = (fade_in * fade_out).clamp(0.0, 1.0);
    let bg = Color32::from_rgba_unmultiplied(pal.elev.r(), pal.elev.g(), pal.elev.b(), (240.0 * a) as u8);
    let tc = Color32::from_rgba_unmultiplied(pal.white.r(), pal.white.g(), pal.white.b(), (255.0 * a) as u8);
    egui::Frame::none()
        .fill(bg)
        .rounding(Rounding::same(RAD))
        .inner_margin(egui::Margin::symmetric(12.0, 7.0))
        .show(ui, |ui| {
            ui.label(RichText::new(msg).color(tc).size(12.0));
        });
    ui.ctx().request_repaint();
}
