use crate::theme::Palette;
use eframe::egui::{self, Color32, Pos2, Rect, Stroke, Vec2};
use kinedex_protocol::decode_bmp_rgba;
use std::f32::consts::PI;
use std::path::Path;

/// Draw AsphDex's signature 180-degree semicircle threat gauge (`0..=100`).
pub fn draw_threat_gauge(ui: &mut egui::Ui, score: u8, verdict: &str, palette: Palette) {
    let desired = Vec2::new(230.0, 138.0);
    let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
    let p = ui.painter();

    let center = Pos2::new(rect.center().x, rect.bottom() - 28.0);
    let radius = 78.0;
    let steps = 48usize;

    // Background track arc (PI down to 0, i.e., left-to-right top semicircle)
    let track_pts: Vec<Pos2> = (0..=steps)
        .map(|i| {
            let t = i as f32 / steps as f32;
            let angle = PI * (1.0 - t);
            Pos2::new(
                center.x + radius * angle.cos(),
                center.y - radius * angle.sin(),
            )
        })
        .collect();
    p.add(egui::Shape::line(
        track_pts,
        Stroke::new(11.0_f32, palette.active),
    ));

    // Active score gradient arc
    let clamped = (score.min(100) as f32) / 100.0;
    if clamped > 0.0 {
        let active_steps = ((steps as f32) * clamped).ceil().max(1.0) as usize;
        for i in 0..active_steps {
            let t0 = i as f32 / steps as f32;
            let t1 = ((i + 1) as f32 / steps as f32).min(clamped);
            let a0 = PI * (1.0 - t0);
            let a1 = PI * (1.0 - t1);
            let p0 = Pos2::new(center.x + radius * a0.cos(), center.y - radius * a0.sin());
            let p1 = Pos2::new(center.x + radius * a1.cos(), center.y - radius * a1.sin());
            let color = gauge_gradient((t0 + t1) * 0.5);
            p.line_segment([p0, p1], Stroke::new(11.0_f32, color));
        }
    }

    let value_color = if score >= 70 {
        palette.error
    } else if score >= 35 {
        palette.warn
    } else {
        palette.accent
    };

    p.text(
        Pos2::new(center.x, center.y - 26.0),
        egui::Align2::CENTER_CENTER,
        format!("{score}"),
        egui::FontId::monospace(30.0),
        value_color,
    );
    p.text(
        Pos2::new(center.x, center.y + 8.0),
        egui::Align2::CENTER_CENTER,
        verdict,
        egui::FontId::proportional(12.0),
        palette.muted,
    );
}

fn gauge_gradient(t: f32) -> Color32 {
    if t < 0.55 {
        let k = t / 0.55;
        lerp_color(
            Color32::from_rgb(0x24, 0xff, 0x72),
            Color32::from_rgb(0xd7, 0xff, 0x42),
            k,
        )
    } else {
        let k = (t - 0.55) / 0.45;
        lerp_color(
            Color32::from_rgb(0xd7, 0xff, 0x42),
            Color32::from_rgb(0xff, 0x3d, 0x5e),
            k,
        )
    }
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 { ((x as f32) + ((y as f32) - (x as f32)) * t).round() as u8 };
    Color32::from_rgb(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()))
}

/// Draw a crisp AsphDex card container.
pub fn card_frame(palette: Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(1.0_f32, palette.line))
        .corner_radius(2.0)
        .inner_margin(egui::Margin::same(12))
}

/// Draw a hairline pill badge.
pub fn pill_badge(ui: &mut egui::Ui, label: &str, fg: Color32, border: Color32, bg: Color32) {
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(2.0)
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(label).monospace().size(11.0).color(fg));
        });
}

/// Draw dashed dropzone outline like AsphDex's `#uploadZone`.
pub fn draw_dropzone_border(ui: &egui::Ui, rect: Rect, hot: bool, palette: Palette) {
    let color = if hot {
        palette.accent
    } else {
        palette.line_hot
    };
    ui.painter().rect_stroke(
        rect,
        2.0,
        Stroke::new(1.0_f32, color),
        egui::StrokeKind::Inside,
    );
}

/// Safely decode a BMP screenshot on disk and upload it as an `egui` texture.
pub fn load_bmp_texture(
    ctx: &egui::Context,
    path: &Path,
    name: &str,
) -> Option<egui::TextureHandle> {
    let bytes = std::fs::read(path).ok()?;
    let (w, h, rgba) = decode_bmp_rgba(&bytes)?;
    let image = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
    Some(ctx.load_texture(name, image, egui::TextureOptions::LINEAR))
}
