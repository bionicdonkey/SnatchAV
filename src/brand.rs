//! SnatchAV's look: one palette and one shield, shared by the window and the tray.

use std::f64::consts::{PI, TAU};

use gtk::cairo;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Health {
    Good,
    #[default]
    Warn,
    Bad,
    Busy,
}

impl Health {
    pub const ALL: [Health; 4] = [Self::Good, Self::Warn, Self::Bad, Self::Busy];

    pub fn class(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Warn => "warn",
            Self::Bad => "bad",
            Self::Busy => "busy",
        }
    }

    /// Gradient, lightest first. Dark enough for white text.
    fn colors(self) -> (u32, u32) {
        match self {
            Self::Good => (0x13927a, 0x12507a),
            Self::Warn => (0xc2650a, 0x8a3606),
            Self::Bad => (0xd03040, 0x7a122e),
            Self::Busy => (0x1f7fca, 0x2b3a8a),
        }
    }
}

/// `@define-color` rules so the stylesheet uses the same values.
pub fn css_colors() -> String {
    Health::ALL
        .iter()
        .map(|h| {
            let (a, b) = h.colors();
            let n = h.class();
            format!("@define-color {n}_a #{a:06x};\n@define-color {n}_b #{b:06x};\n")
        })
        .collect()
}

fn rgb(hex: u32) -> (f64, f64, f64) {
    let part = |shift: u32| f64::from((hex >> shift) & 0xff) / 255.0;
    (part(16), part(8), part(0))
}

fn gradient(health: Health, height: f64) -> cairo::LinearGradient {
    let (a, b) = health.colors();
    let paint = cairo::LinearGradient::new(0.0, 0.0, 0.0, height);
    let ((r1, g1, b1), (r2, g2, b2)) = (rgb(a), rgb(b));
    paint.add_color_stop_rgb(0.0, r1, g1, b1);
    paint.add_color_stop_rgb(1.0, r2, g2, b2);
    paint
}

fn outline(cr: &cairo::Context) {
    cr.move_to(0.5, 0.03);
    cr.line_to(0.92, 0.18);
    cr.line_to(0.92, 0.49);
    cr.curve_to(0.92, 0.75, 0.74, 0.90, 0.5, 0.98);
    cr.curve_to(0.26, 0.90, 0.08, 0.75, 0.08, 0.49);
    cr.line_to(0.08, 0.18);
    cr.close_path();
}

fn glyph(cr: &cairo::Context, health: Health) {
    cr.set_line_width(0.11);
    cr.set_line_cap(cairo::LineCap::Round);
    cr.set_line_join(cairo::LineJoin::Round);
    match health {
        Health::Good => {
            cr.move_to(0.31, 0.50);
            cr.line_to(0.45, 0.64);
            cr.line_to(0.70, 0.37);
        }
        Health::Warn => {
            cr.move_to(0.5, 0.29);
            cr.line_to(0.5, 0.53);
            cr.move_to(0.5, 0.70);
            cr.line_to(0.5, 0.701);
        }
        Health::Bad => {
            cr.move_to(0.36, 0.36);
            cr.line_to(0.64, 0.64);
            cr.move_to(0.64, 0.36);
            cr.line_to(0.36, 0.64);
        }
        Health::Busy => {
            cr.arc(0.46, 0.45, 0.14, 0.0, TAU);
            cr.move_to(0.57, 0.56);
            cr.line_to(0.68, 0.68);
        }
    }
    let _ = cr.stroke();
}

/// The shield in a `size` square. On a coloured banner it is drawn inverted.
pub fn shield(cr: &cairo::Context, size: f64, health: Health, inverted: bool) {
    let _ = cr.save();
    cr.scale(size, size);
    outline(cr);
    if inverted {
        cr.set_source_rgb(1.0, 1.0, 1.0);
        let _ = cr.fill();
        let _ = cr.set_source(gradient(health, 1.0));
    } else {
        let _ = cr.set_source(gradient(health, 1.0));
        let _ = cr.fill_preserve();
        // A light rim keeps the icon legible on dark panels.
        cr.set_source_rgba(1.0, 1.0, 1.0, 0.85);
        cr.set_line_width(0.055);
        let _ = cr.stroke();
        cr.set_source_rgb(1.0, 1.0, 1.0);
    }
    glyph(cr, health);
    let _ = cr.restore();
}

/// The banner emblem: the shield inside radar rings, with an optional sweep angle.
pub fn emblem(cr: &cairo::Context, size: f64, health: Health, sweep: Option<f64>) {
    let c = size / 2.0;
    cr.set_line_width(1.5);
    for (radius, alpha) in [(0.49, 0.16), (0.39, 0.26)] {
        cr.set_source_rgba(1.0, 1.0, 1.0, alpha);
        cr.new_sub_path();
        cr.arc(c, c, size * radius, 0.0, TAU);
        let _ = cr.stroke();
    }
    if let Some(angle) = sweep {
        // A fading trail behind the leading edge.
        for step in 0..14 {
            let from = angle - f64::from(step + 1) * PI / 28.0;
            cr.set_source_rgba(1.0, 1.0, 1.0, 0.30 * (1.0 - f64::from(step) / 14.0));
            cr.move_to(c, c);
            cr.arc(c, c, size * 0.49, from, from + PI / 28.0);
            cr.close_path();
            let _ = cr.fill();
        }
    }
    let inner = size * 0.58;
    let _ = cr.save();
    cr.translate(c - inner / 2.0, c - inner / 2.0);
    shield(cr, inner, health, true);
    let _ = cr.restore();
}

/// Cairo's premultiplied native-endian ARGB to the tray protocol's straight
/// ARGB in network byte order.
fn to_network_argb(pixels: &[u8]) -> Vec<u8> {
    pixels
        .chunks_exact(4)
        .flat_map(|p| {
            let v = u32::from_ne_bytes([p[0], p[1], p[2], p[3]]);
            let a = v >> 24;
            let straight = |shift: u32| {
                (((v >> shift) & 0xff) * 255 + a / 2).checked_div(a).unwrap_or(0).min(255) as u8
            };
            [a as u8, straight(16), straight(8), straight(0)]
        })
        .collect()
}

/// (size, pixels) for each tray icon size.
pub fn tray_pixmaps(health: Health) -> Vec<(i32, Vec<u8>)> {
    [16, 22, 24, 32, 48, 64]
        .into_iter()
        .filter_map(|size| {
            let mut surface = cairo::ImageSurface::create(cairo::Format::ARgb32, size, size).ok()?;
            {
                let cr = cairo::Context::new(&surface).ok()?;
                shield(&cr, f64::from(size), health, false);
            }
            surface.flush();
            let stride = surface.stride() as usize;
            let data = surface.data().ok()?;
            let rows: Vec<u8> = data
                .chunks(stride)
                .flat_map(|row| &row[..size as usize * 4])
                .copied()
                .collect();
            Some((size, to_network_argb(&rows)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_cairo_pixels_for_the_tray() {
        let opaque_red = 0xffff_0000u32.to_ne_bytes();
        let half_red = 0x8080_0000u32.to_ne_bytes();
        let out = to_network_argb(&[opaque_red, half_red].concat());
        assert_eq!(out, [255, 255, 0, 0, 128, 255, 0, 0]);
    }

    #[test]
    fn every_state_has_its_own_icon() {
        let icons: Vec<_> = Health::ALL.iter().map(|h| tray_pixmaps(*h)).collect();
        for (i, set) in icons.iter().enumerate() {
            assert_eq!(set.len(), 6);
            assert!(set.iter().all(|(s, d)| d.len() == (*s * *s * 4) as usize));
            assert!(icons.iter().skip(i + 1).all(|other| other[3] != set[3]));
        }
    }
}
