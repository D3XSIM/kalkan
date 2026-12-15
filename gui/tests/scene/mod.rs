//! Drives a [`Desktop`] like the desktop process does, with a fake system,
//! and draws it like the desktop process does: dirty rectangles only, a band
//! of rows at a time, into a picture of the screen.

#![allow(dead_code)]

use gui::apps::App;
use gui::input::{Key, Press};
use gui::{Canvas, Desktop, Point, Rect};
use kcore::abi::input::{Event, button, key};

use crate::fake::Fake;

/// Rows composed at a time (the desktop process uses a band of this order).
const BAND_ROWS: i32 = 37;

pub struct Scene {
    desktop: Box<Desktop>,
    sys: Fake,
    width: i32,
    height: i32,
    screen: Vec<u32>,
    band: Vec<u32>,
    /// Pixels drawn so far (to see how much work the dirty rectangles save).
    pub drawn: u64,
    held: u8,
}

impl Scene {
    pub fn new(width: i32, height: i32, mut sys: Fake) -> Self {
        let mut desktop = Box::new(Desktop::new("0.4.0"));
        let info = sys.info;
        desktop.start(width, height, info, &mut sys);
        let mut s = Self {
            desktop,
            sys,
            width,
            height,
            screen: vec![0xff00ff; (width * height) as usize],
            band: vec![0; (width * BAND_ROWS) as usize],
            drawn: 0,
            held: 0,
        };
        s.draw();
        s
    }

    pub fn width(&self) -> usize {
        self.width as usize
    }

    pub fn height(&self) -> usize {
        self.height as usize
    }

    pub fn desktop(&self) -> &Desktop {
        &self.desktop
    }

    pub fn sys(&mut self) -> &mut Fake {
        &mut self.sys
    }

    pub fn log(&mut self) -> Vec<String> {
        self.sys.take_log()
    }

    /// Draws what changed, like the desktop process.
    pub fn draw(&mut self) {
        let rects: Vec<Rect> = self.desktop.dirty().to_vec();
        for r in rects {
            let mut y = r.y;
            while y < r.bottom() {
                let rows = BAND_ROWS.min(r.bottom() - y);
                let len = (r.w * rows) as usize;
                let band = &mut self.band[..len];
                band.fill(0x00ff00);
                {
                    let clip = Rect::new(r.x, y, r.w, rows);
                    let mut cv = Canvas::new(band, r.w as usize, Point::new(r.x, y), clip);
                    self.desktop.render(&mut cv);
                }
                for row in 0..rows {
                    let src = &band[(row * r.w) as usize..((row + 1) * r.w) as usize];
                    let at = ((y + row) * self.width + r.x) as usize;
                    self.screen[at..at + r.w as usize].copy_from_slice(src);
                }
                self.drawn += len as u64;
                y += rows;
            }
        }
        self.desktop.clear_dirty();
    }

    /// The screen after drawing what changed.
    pub fn frame(&mut self) -> &[u32] {
        self.draw();
        &self.screen
    }

    /// The whole screen drawn from scratch (to compare with [`Scene::frame`]).
    pub fn fresh(&self) -> Vec<u32> {
        let mut px = vec![0u32; (self.width * self.height) as usize];
        let all = Rect::new(0, 0, self.width, self.height);
        let mut cv = Canvas::new(&mut px, self.width as usize, Point::new(0, 0), all);
        self.desktop.render(&mut cv);
        px
    }

    pub fn event(&mut self, e: Event) {
        self.desktop.event(e, &mut self.sys);
        self.desktop.input_done(&mut self.sys);
        self.run_actions();
        self.draw();
    }

    /// Does what the desktop left for after drawing, like the desktop process.
    pub fn run_actions(&mut self) {
        while let Some(a) = self.desktop.take_action() {
            self.draw();
            self.desktop.perform(a, &mut self.sys);
        }
        self.draw();
    }

    fn mouse(&mut self, dx: i32, dy: i32, buttons: u8) {
        self.event(Event::Mouse {
            dx: dx.clamp(-32768, 32767) as i16,
            dy: dy.clamp(-32768, 32767) as i16,
            buttons,
        });
    }

    pub fn move_to(&mut self, x: i32, y: i32) {
        let p = self.desktop.pointer();
        let held = self.held;
        self.mouse(x - p.x, y - p.y, held);
    }

    pub fn press_at(&mut self, x: i32, y: i32) {
        self.move_to(x, y);
        self.held = button::LEFT;
        self.mouse(0, 0, button::LEFT);
    }

    pub fn release(&mut self) {
        self.held = 0;
        self.mouse(0, 0, 0);
    }

    pub fn click(&mut self, x: i32, y: i32) {
        self.press_at(x, y);
        self.release();
    }

    pub fn double_click(&mut self, x: i32, y: i32) {
        self.click(x, y);
        self.click(x, y);
    }

    pub fn drag(&mut self, from: (i32, i32), to: (i32, i32)) {
        self.press_at(from.0, from.1);
        // In a few steps, like a real mouse.
        for k in 1..=4 {
            let x = from.0 + (to.0 - from.0) * k / 4;
            let y = from.1 + (to.1 - from.1) * k / 4;
            self.move_to(x, y);
        }
        self.release();
    }

    /// Drags `app`'s window by its title bar so that its frame starts at `(x, y)`.
    pub fn drag_title(&mut self, app: App, x: i32, y: i32) {
        let f = self.desktop.window(app).expect("window shows");
        self.drag((f.x + 60, f.y + 12), (x + 60, y + 12));
    }

    /// Opens `app` from the start menu.
    pub fn open(&mut self, app: App) {
        let start = self.desktop.start_button();
        self.click(start.center_x(), start.center_y());
        let item = self.desktop.menu_item(app.index());
        self.click(item.center_x(), item.center_y());
        assert!(self.desktop.window(app).is_some(), "{app:?} opened");
    }

    pub fn key_event(&mut self, code: u8, pressed: bool, ch: u8, modifiers: u8) {
        self.event(Event::Key {
            code,
            pressed,
            ch,
            modifiers,
        });
    }

    /// Presses and releases a key with modifiers.
    pub fn chord(&mut self, code: u8, ch: u8, modifiers: u8) {
        self.key_event(code, true, ch, modifiers);
        self.key_event(code, false, ch, modifiers);
    }

    pub fn key(&mut self, k: Key) {
        self.desktop.press(Press::plain(k), &mut self.sys);
        self.run_actions();
        self.draw();
    }

    /// Types `text` on the serial line, as one burst of events (like a
    /// terminal sends an escape sequence).
    pub fn type_text(&mut self, text: &str) {
        for b in text.bytes() {
            let e = Event::Key {
                code: key::SERIAL,
                pressed: true,
                ch: b,
                modifiers: 0,
            };
            self.desktop.event(e, &mut self.sys);
        }
        self.desktop.input_done(&mut self.sys);
        self.run_actions();
        self.draw();
    }

    pub fn type_line(&mut self, text: &str) {
        self.type_text(text);
        self.type_text("\n");
    }
}
