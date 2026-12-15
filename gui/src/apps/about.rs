//! About Kalkan: the version, and the desktop's own five capabilities, read
//! with `cap_info`.

use super::{Ui, View};
use crate::canvas::Canvas;
use crate::font::{self, Style};
use crate::geom::{Point, Rect};
use crate::icons::{self, Icon};
use crate::system::{self, Cap, Error, System};
use crate::text::Text;
use crate::theme;

/// The desktop's capability slots and what each one allows
/// (`libkalkan::desktop::slot`, `docs/DESKTOP.md`).
pub const SLOTS: [(u64, &str); 5] = [
    (1, "asking the root task for things"),
    (2, "keyboard and mouse events, serial log lines"),
    (3, "drawing every pixel above the kernel's strip"),
    (4, "mapping the screen"),
    (5, "sleeping until input arrives"),
];

const PAD: i32 = 20;
const HERO_H: i32 = 132;
const ROW_H: i32 = 30;

/// About Kalkan's state: what `cap_info` said about the desktop's slots.
pub struct About {
    version: &'static str,
    caps: [Option<Result<Cap, Error>>; 5],
}

impl About {
    /// The window for Kalkan `version`.
    #[must_use]
    pub const fn new(version: &'static str) -> Self {
        Self {
            version,
            caps: [None; 5],
        }
    }

    /// Reads the desktop's capabilities again.
    pub fn refresh(&mut self, sys: &mut dyn System) {
        for (cap, (slot, _)) in self.caps.iter_mut().zip(SLOTS) {
            *cap = Some(sys.own_cap(slot));
        }
    }
}

impl View for About {
    fn render(&self, cv: &mut Canvas<'_>, client: Rect, _ui: &Ui) {
        cv.fill(client, theme::SURFACE);
        // The hero: a band with the shield, the name and the version.
        let hero = client.top_rows(HERO_H);
        cv.gradient(hero, 0x1d2b60, theme::SURFACE);
        icons::draw(
            cv,
            Icon::Kalkan,
            Rect::new(hero.x + PAD + 4, hero.y + 22, 80, 80),
        );
        let x = hero.x + PAD + 112;
        font::draw_large(
            cv,
            x,
            hero.y + 20,
            "Kalkan",
            3,
            theme::TEXT_BRIGHT,
            Style::Bold,
        );
        let version = Text::<48>::format(format_args!("Version {}", self.version));
        font::draw(
            cv,
            x + 2,
            hero.y + 72,
            version.as_str(),
            theme::BLUE,
            Style::Regular,
        );
        font::draw_fitted(
            cv,
            x + 2,
            hero.y + 94,
            "A capability-based microkernel for x86-64, in Rust.",
            hero.right() - x - PAD,
            theme::TEXT_DIM,
            Style::Regular,
        );
        // The desktop's capabilities.
        let mut y = hero.bottom() + 12;
        font::draw(
            cv,
            client.x + PAD,
            y,
            "What this desktop holds",
            theme::TEXT_BRIGHT,
            Style::Bold,
        );
        y += 26;
        let table = Rect::new(client.x + PAD, y, client.w - 2 * PAD, ROW_H * 5 + 2);
        cv.round_rect(table, 8, theme::BG, 255);
        cv.round_frame(table, 8, theme::BORDER, 255);
        let cols = [table.x + 14, table.x + 44, table.x + 158, table.x + 212];
        for (i, ((slot, what), cap)) in SLOTS.iter().zip(self.caps.iter()).enumerate() {
            let ry = table.y + 1 + i as i32 * ROW_H;
            if i > 0 {
                cv.fill(Rect::new(table.x + 1, ry, table.w - 2, 1), theme::SEPARATOR);
            }
            let ty = ry + (ROW_H - 16) / 2;
            let n = Text::<4>::format(format_args!("{slot}"));
            font::draw(cv, cols[0], ty, n.as_str(), theme::TEXT_FAINT, Style::Mono);
            match cap {
                Some(Ok(c)) => {
                    font::draw(
                        cv,
                        cols[1],
                        ty,
                        system::object_name(c.kind),
                        theme::TEXT_BRIGHT,
                        Style::Regular,
                    );
                    let rights = Text::<8>::format(format_args!("{}", c.rights));
                    font::draw(cv, cols[2], ty, rights.as_str(), theme::BLUE, Style::Mono);
                }
                Some(Err(e)) => {
                    font::draw(cv, cols[1], ty, e.name(), theme::RED, Style::Regular);
                }
                None => {
                    font::draw(cv, cols[1], ty, "?", theme::TEXT_DIM, Style::Regular);
                }
            }
            font::draw_fitted(
                cv,
                cols[3],
                ty,
                what,
                table.right() - cols[3] - 10,
                theme::TEXT,
                Style::Regular,
            );
        }
        // The point of it all.
        let y = table.bottom() + 16;
        icons::draw(cv, Icon::ShieldOk, Rect::new(client.x + PAD, y, 20, 20));
        font::draw_fitted(
            cv,
            client.x + PAD + 28,
            y + 2,
            "This desktop can draw and read the keyboard, nothing else.",
            client.w - 2 * PAD - 28,
            theme::GREEN,
            Style::Regular,
        );
        font::draw_fitted(
            cv,
            client.x + PAD + 28,
            y + 22,
            "Anything else it must ask the root task for.",
            client.w - 2 * PAD - 28,
            theme::TEXT_DIM,
            Style::Regular,
        );
    }

    fn hit(&self, _client: Rect, _p: Point) -> super::Control {
        super::Control::None
    }
}
