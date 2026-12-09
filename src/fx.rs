use eframe::egui::{self, Color32, Id, Pos2, Rect, RichText, Sense, Stroke, Vec2};
use std::thread;

pub const BG: Color32 = Color32::from_rgb(18, 20, 24);
pub const CARD: Color32 = Color32::from_rgb(27, 30, 36);
pub const ELEV: Color32 = Color32::from_rgb(35, 39, 48);
pub const BTN: Color32 = Color32::from_rgb(42, 47, 57);
pub const BTN_H: Color32 = Color32::from_rgb(56, 62, 75);
pub const BTN_A: Color32 = Color32::from_rgb(72, 80, 96);
pub const WHITE: Color32 = Color32::from_rgb(248, 250, 252);
pub const MUTED: Color32 = Color32::from_rgb(148, 156, 168);

#[derive(Clone, Copy)]
pub enum Sfx {
    Click,
    Ok,
    Err,
}

#[cfg(windows)]
pub fn play_sfx(enabled: bool, kind: Sfx) {
    if !enabled {
        return;
    }
    extern "system" {
        fn Beep(freq: u32, dur: u32) -> i32;
    }
    thread::spawn(move || unsafe {
        match kind {
            Sfx::Click => {
                Beep(920, 12);
            }
            Sfx::Ok => {
                Beep(860, 28);
                Beep(1180, 42);
            }
            Sfx::Err => {
                Beep(260, 55);
            }
        }
    });
}

#[cfg(not(windows))]
pub fn play_sfx(_enabled: bool, _kind: Sfx) {}

pub fn ease_out(t: f32) -> f32 {
    let inv = 1.0 - t.clamp(0.0, 1.0);
    1.0 - inv * inv * inv
}

pub fn lerp_c(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 { (x as f32 + (y as f32 - x as f32) * t).round() as u8 };
    Color32::from_rgba_unmultiplied(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()), mix(a.a(), b.a()))
}

pub fn card() -> egui::Frame {
    egui::Frame::none()
        .fill(CARD)
        .rounding(10.0)
        .inner_margin(16.0)
}

pub fn nav_pill(ui: &mut egui::Ui, id_s: &str, active: bool, lbl: &str, sfx: bool) -> bool {
    let id = Id::new(id_s);
    let anim = ui.ctx().animate_bool_with_time(id.with("act"), active, 0.16);
    let font = egui::FontId::proportional(13.0);
    let galley = ui.painter().layout_no_wrap(lbl.to_string(), font.clone(), WHITE);
    let sz = Vec2::new(galley.size().x + 24.0, 32.0);
    let (rect, resp) = ui.allocate_exact_size(sz, Sense::click());

    let hov = ui.ctx().animate_bool_with_time(id.with("hov"), resp.hovered(), 0.12);
    let press = if resp.is_pointer_button_down_on() { 0.97 } else { 1.0 };
    let r = Rect::from_center_size(rect.center(), rect.size() * press);

    let bg = lerp_c(lerp_c(CARD, BTN_H, hov), BTN_A, anim);
    let tc = lerp_c(MUTED, WHITE, (anim + hov * 0.6).min(1.0));

    ui.painter().rect_filled(r, 7.0, bg);
    let tp = Pos2::new(r.center().x - galley.size().x * 0.5, r.center().y - galley.size().y * 0.5);
    ui.painter().galley(tp, galley, tc);

    if resp.clicked() {
        play_sfx(sfx, Sfx::Click);
    }
    resp.clicked()
}

pub fn pro_btn(ui: &mut egui::Ui, id_s: &str, lbl: &str, enabled: bool, sfx: bool) -> bool {
    let id = Id::new(id_s);
    let font = egui::FontId::proportional(13.0);
    let galley = ui.painter().layout_no_wrap(lbl.to_string(), font, WHITE);
    let sz = Vec2::new(galley.size().x + 28.0, 34.0);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(sz, sense);

    let hov = ui.ctx().animate_bool_with_time(id.with("hov"), enabled && resp.hovered(), 0.12);
    let press = if enabled && resp.is_pointer_button_down_on() { 0.97 } else { 1.0 };
    let r = Rect::from_center_size(rect.center(), rect.size() * press);

    let bg = if enabled { lerp_c(BTN, BTN_H, hov) } else { ELEV };
    let tc = if enabled { WHITE } else { MUTED };

    ui.painter().rect_filled(r, 7.0, bg);
    let tp = Pos2::new(r.center().x - galley.size().x * 0.5, r.center().y - galley.size().y * 0.5);
    ui.painter().galley(tp, galley, tc);

    if enabled && resp.clicked() {
        play_sfx(sfx, Sfx::Click);
        true
    } else {
        false
    }
}

pub fn dropdown(
    ui: &mut egui::Ui,
    id_s: &str,
    cur: &mut String,
    opts: &[String],
    w: f32,
    sfx: bool,
) -> bool {
    let id = Id::new(id_s);
    let open_id = id.with("open");
    let mut is_open = ui.ctx().data_mut(|d| d.get_temp::<bool>(open_id).unwrap_or(false));
    let mut changed = false;

    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 32.0), Sense::click());
    let hov = ui.ctx().animate_bool_with_time(id.with("hov"), resp.hovered(), 0.12);
    let bg = lerp_c(ELEV, BTN_H, hov);
    ui.painter().rect_filled(rect, 6.0, bg);

    let txt = if cur.is_empty() { "-" } else { cur.as_str() };
    let fg = ui.painter().layout_no_wrap(txt.to_string(), egui::FontId::proportional(12.5), WHITE);
    ui.painter().galley(Pos2::new(rect.left() + 10.0, rect.center().y - fg.size().y * 0.5), fg, WHITE);

    let arrow = if is_open { "^" } else { "v" };
    let ag = ui.painter().layout_no_wrap(arrow.to_string(), egui::FontId::proportional(11.0), MUTED);
    ui.painter().galley(Pos2::new(rect.right() - 18.0, rect.center().y - ag.size().y * 0.5), ag, MUTED);

    if resp.clicked() {
        is_open = !is_open;
        play_sfx(sfx, Sfx::Click);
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
                    .fill(ELEV)
                    .rounding(8.0)
                    .inner_margin(4.0)
                    .show(ui, |ui| {
                        ui.set_min_width(w - 8.0);
                        ui.set_max_height(cur_h);
                        egui::ScrollArea::vertical().max_height(cur_h).show(ui, |ui| {
                            for opt in opts {
                                let sel = cur == opt;
                                let (rr, rresp) = ui.allocate_exact_size(Vec2::new(w - 12.0, row_h), Sense::click());
                                let rhov = if rresp.hovered() { 1.0 } else { 0.0 };
                                let rbg = if sel { BTN_A } else if rhov > 0.0 { BTN_H } else { ELEV };
                                ui.painter().rect_filled(rr, 5.0, rbg);
                                let tc = if sel || rhov > 0.0 { WHITE } else { MUTED };
                                let og = ui.painter().layout_no_wrap(opt.clone(), egui::FontId::proportional(12.5), tc);
                                ui.painter().galley(Pos2::new(rr.left() + 8.0, rr.center().y - og.size().y * 0.5), og, tc);
                                if rresp.clicked() {
                                    *cur = opt.clone();
                                    changed = true;
                                    is_open = false;
                                    play_sfx(sfx, Sfx::Click);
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

pub fn pulse_dot(ui: &mut egui::Ui, active: bool) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    if active {
        let t = ui.input(|i| i.time) as f32;
        let pulse = (t * 4.5).sin() * 0.5 + 0.5;
        let rad = 3.2 + pulse * 1.6;
        let col = lerp_c(MUTED, WHITE, pulse);
        ui.painter().circle_filled(r.center(), rad, col);
        ui.ctx().request_repaint();
    } else {
        ui.painter().circle_filled(r.center(), 3.2, MUTED);
    }
}

pub fn toast_bar(ui: &mut egui::Ui, msg: &str, age_secs: f32) {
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
    let bg = Color32::from_rgba_unmultiplied(35, 39, 48, (240.0 * a) as u8);
    let tc = Color32::from_rgba_unmultiplied(248, 250, 252, (255.0 * a) as u8);
    egui::Frame::none()
        .fill(bg)
        .rounding(7.0)
        .inner_margin(egui::Margin::symmetric(12.0, 7.0))
        .show(ui, |ui| {
            ui.label(RichText::new(msg).color(tc).size(12.0));
        });
    ui.ctx().request_repaint();
}
