//! Renders scenes of the desktop into PNG files under
//! `<target>/gui-preview/`, so that the design can be looked at without
//! booting the system. Every scene is also a test that rendering never panics.

mod fake;
mod png;
mod scene;

use fake::Fake;
use gui::apps::App;
use gui::font::{self, Style};
use gui::system::System;
use gui::theme;
use gui::{Canvas, Point, Rect};
use scene::Scene;

#[test]
fn font_sheet() {
    let (w, h) = (900usize, 560usize);
    let mut px = vec![theme::BG; w * h];
    let mut cv = Canvas::new(
        &mut px,
        w,
        Point::new(0, 0),
        Rect::new(0, 0, w as i32, h as i32),
    );
    let all: String = (b' '..=b'~').map(char::from).collect();
    let (a, b) = all.split_at(48);
    let mut y = 8;
    for style in [Style::Mono, Style::Regular, Style::Bold] {
        font::draw(&mut cv, 8, y, a, theme::TEXT, style);
        font::draw(&mut cv, 8, y + 18, b, theme::TEXT, style);
        y += 44;
    }
    let samples = [
        "root@kalkan> attack 15",
        "a new process tries to dereference a null pointer ...",
        "result: killed: page fault at 0x0, error 0x4",
        "Terminal  Task Manager  Security Center  About Kalkan",
        "The quick brown fox jumps over the lazy dog. 0123456789",
        "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG!",
    ];
    for s in samples {
        font::draw(&mut cv, 8, y, s, theme::TEXT, Style::Mono);
        font::draw(&mut cv, 460, y, s, theme::TEXT, Style::Regular);
        y += 20;
    }
    for s in samples {
        font::draw(&mut cv, 8, y, s, theme::TEXT_BRIGHT, Style::Bold);
        y += 20;
    }
    font::draw_large(
        &mut cv,
        8,
        y,
        "Kalkan 172/172",
        2,
        theme::TEXT_BRIGHT,
        Style::Regular,
    );
    font::draw_large(
        &mut cv,
        300,
        y,
        "Security",
        2,
        theme::TEXT_BRIGHT,
        Style::Bold,
    );
    y += 36;
    font::draw_large(&mut cv, 8, y, "Kalkan", 3, theme::TEXT_BRIGHT, Style::Bold);
    font::draw_large(&mut cv, 300, y, "Kalkan", 3, theme::BLUE, Style::Regular);
    png::save("font.png", w, h, &px);
    png::save_zoomed("font-zoom-1.png", w, &px, (0, 0, 400, 140), 3);
    png::save_zoomed("font-zoom-2.png", w, &px, (455, 140, 440, 120), 3);
    png::save_zoomed("font-zoom-3.png", w, &px, (0, 140, 440, 120), 3);
}

#[test]
fn wallpaper_and_icons() {
    use gui::icons::{self, Icon};
    let (w, h) = (1280usize, 776usize);
    let mut px = vec![0u32; w * h];
    let area = Rect::new(0, 0, w as i32, h as i32);
    let mut cv = Canvas::new(&mut px, w, Point::new(0, 0), area);
    gui::wallpaper::draw(&mut cv, area);
    let all = [
        Icon::Terminal,
        Icon::TaskManager,
        Icon::Security,
        Icon::About,
        Icon::Kalkan,
        Icon::ShieldOk,
        Icon::ShieldFail,
        Icon::Power,
    ];
    for (i, icon) in all.into_iter().enumerate() {
        let x = 20 + i as i32 * 70;
        icons::draw(&mut cv, icon, Rect::new(x, 20, 48, 48));
        icons::draw(&mut cv, icon, Rect::new(x, 80, 32, 32));
        icons::draw(&mut cv, icon, Rect::new(x, 120, 24, 24));
        icons::draw(&mut cv, icon, Rect::new(x, 150, 16, 16));
    }
    icons::pointer(&mut cv, 640, 388);
    png::save("wallpaper.png", w, h, &px);
    png::save_zoomed("icons-zoom.png", w, &px, (10, 10, 570, 170), 3);
}

/// Renders the desktop the way the desktop process does (dirty rectangles,
/// a band of rows at a time) and saves it.
fn shoot(scene: &mut Scene, name: &str) {
    let (w, h) = (scene.width(), scene.height());
    let px = scene.frame();
    png::save(name, w, h, px);
}

fn sizes() -> [(i32, i32, &'static str); 2] {
    [(1280, 800, "1280x800"), (1024, 768, "1024x768")]
}

#[test]
fn empty_desktop() {
    for (w, h, tag) in sizes() {
        let mut s = Scene::new(w, h, Fake::new());
        s.move_to(w * 2 / 3, h / 3);
        shoot(&mut s, &format!("desktop-empty-{tag}.png"));
    }
}

#[test]
fn start_menu() {
    for (w, h, tag) in sizes() {
        let mut s = Scene::new(w, h, Fake::new());
        let start = s.desktop().start_button();
        s.click(start.center_x(), start.center_y());
        assert!(s.desktop().menu_open());
        // Point at the Security Center entry.
        let item = s.desktop().menu_item(App::Security.index());
        s.move_to(item.x + 110, item.center_y() + 6);
        shoot(&mut s, &format!("desktop-menu-{tag}.png"));
    }
}

#[test]
fn three_windows() {
    for (w, h, tag) in sizes() {
        let mut s = Scene::new(w, h, Fake::new());
        s.sys().spin().unwrap();
        s.sys().spin().unwrap();
        s.open(App::Security);
        s.open(App::About);
        s.open(App::TaskManager);
        // Spread them out a little.
        s.drag_title(App::About, w - 560, 60);
        s.drag_title(App::TaskManager, 60, h - 40 - 500);
        let tm = s.desktop().window(App::TaskManager).unwrap();
        s.move_to(tm.right() - 30, tm.y + 14);
        shoot(&mut s, &format!("desktop-windows-{tag}.png"));
    }
}

#[test]
fn terminal_with_output() {
    for (w, h, tag) in sizes() {
        let mut s = Scene::new(w, h, Fake::new());
        s.open(App::Terminal);
        for line in ["help", "spin", "ps", "attack 15", "mem", "caps"] {
            s.type_line(line);
        }
        s.type_text("attack 1");
        shoot(&mut s, &format!("desktop-terminal-{tag}.png"));
    }
}

#[test]
fn security_center() {
    for (w, h, tag) in sizes() {
        let mut fake = Fake::new();
        fake.escapes.push(17);
        let mut s = Scene::new(w, h, fake);
        s.open(App::Security);
        let win = s.desktop().window(App::Security).unwrap();
        // Run every attack, then look at the one that got through.
        s.click(
            win.right() - 16 - 48,
            win.y + gui::theme::TITLE_H + 108 + 24,
        );
        s.run_actions();
        for _ in 0..16 {
            s.key(gui::input::Key::Down);
        }
        s.move_to(
            win.right() - 60,
            win.y + gui::theme::TITLE_H + 108 + 48 + 36 * 3 + 18,
        );
        shoot(&mut s, &format!("desktop-security-{tag}.png"));
    }
}

/// How long drawing takes (run with `--ignored --nocapture` in release mode).
#[test]
#[ignore]
fn timing() {
    let mut s = Scene::new(1280, 800, Fake::new());
    s.open(App::Security);
    s.open(App::Terminal);
    let t = std::time::Instant::now();
    let mut px = vec![0u32; 1280 * 800];
    let n = 20;
    for _ in 0..n {
        let all = Rect::new(0, 0, 1280, 800);
        let mut cv = Canvas::new(&mut px, 1280, Point::new(0, 0), all);
        s.desktop().render(&mut cv);
    }
    println!("full frame with two windows: {:?}", t.elapsed() / n);
    let empty = Scene::new(1280, 800, Fake::new());
    let t = std::time::Instant::now();
    for _ in 0..n {
        let all = Rect::new(0, 0, 1280, 800);
        let mut cv = Canvas::new(&mut px, 1280, Point::new(0, 0), all);
        empty.desktop().render(&mut cv);
    }
    println!("full frame, empty desktop: {:?}", t.elapsed() / n);
    let t = std::time::Instant::now();
    for _ in 0..n {
        s.type_text("x");
    }
    println!("typing a character: {:?}", t.elapsed() / n);
    let t = std::time::Instant::now();
    let win = s.desktop().window(App::Terminal).unwrap();
    s.press_at(win.x + 100, win.y + 10);
    for k in 0..n {
        s.move_to(win.x + 100 + k as i32 * 5, win.y + 10 + k as i32 * 3);
    }
    s.release();
    println!("dragging a window, per step: {:?}", t.elapsed() / n);
}
