//! The desktop's behaviour, driven like the desktop process drives it, against
//! a fake system: what mouse and keyboard do, what is logged (the lines the
//! QEMU tests read, `docs/DESKTOP.md`), and that drawing only what changed
//! always gives the same picture as drawing everything.

mod fake;
mod scene;

use fake::Fake;
use gui::apps::App;
use gui::input::Key;
use gui::theme;
use kcore::abi::input::{key, modifier};
use scene::Scene;

const W: i32 = 1280;
const H: i32 = 800;

fn scene() -> Scene {
    Scene::new(W, H, Fake::new())
}

/// Drawing what changed gives the same picture as drawing everything.
fn assert_consistent(s: &mut Scene) {
    let incremental = s.frame().to_vec();
    let fresh = s.fresh();
    if let Some(i) = incremental.iter().zip(&fresh).position(|(a, b)| a != b) {
        let (x, y) = (i as i32 % W, i as i32 / W);
        panic!(
            "stale pixel at {x},{y}: drawn {:06x}, should be {:06x}",
            incremental[i], fresh[i]
        );
    }
}

/// `open <App> at x,y size wxh`: the frame.
fn opened(line: &str, app: &str) -> (i32, i32, i32, i32) {
    let rest = line
        .strip_prefix(&format!("open {app} at "))
        .unwrap_or_else(|| panic!("not an open line: {line}"));
    let (at, size) = rest.split_once(" size ").unwrap();
    let (x, y) = at.split_once(',').unwrap();
    let (w, h) = size.split_once('x').unwrap();
    (
        x.parse().unwrap(),
        y.parse().unwrap(),
        w.parse().unwrap(),
        h.parse().unwrap(),
    )
}

fn ctrl_alt_t(s: &mut Scene) {
    s.chord(0x14, b't', modifier::CTRL | modifier::ALT);
}

fn windows_key(s: &mut Scene) {
    s.key_event(key::LEFT_GUI, true, 0, modifier::GUI);
    s.key_event(key::LEFT_GUI, false, 0, 0);
}

fn alt_tab(s: &mut Scene) {
    s.key_event(key::LEFT_ALT, true, 0, modifier::ALT);
    s.chord(key::TAB, b'\t', modifier::ALT);
    s.key_event(key::LEFT_ALT, false, 0, 0);
}

fn alt_f4(s: &mut Scene) {
    s.key_event(key::LEFT_ALT, true, 0, modifier::ALT);
    s.chord(key::F4, 0, modifier::ALT);
    s.key_event(key::LEFT_ALT, false, 0, 0);
}

#[test]
fn start_menu_by_mouse_and_keyboard() {
    let mut s = scene();
    assert!(s.log().is_empty());
    let start = s.desktop().start_button();
    let dock = s.desktop().dock();
    assert_eq!(start.bottom(), dock.bottom() - (dock.h - start.h) / 2);
    assert!(dock.bottom() <= H && (dock.center_x() - W / 2).abs() <= 1);
    // Pinned at 0,0 first, like the QEMU test.
    s.move_to(-5000, -5000);
    assert_eq!((s.desktop().pointer().x, s.desktop().pointer().y), (0, 0));
    s.click(start.center_x(), start.center_y());
    assert_eq!(s.log(), ["menu open"]);
    assert_consistent(&mut s);
    s.key(Key::Escape);
    assert_eq!(s.log(), ["menu close"]);
    // Ctrl+Esc and the Windows key toggle it.
    s.chord(key::ESCAPE, 0x1b, modifier::CTRL);
    assert_eq!(s.log(), ["menu open"]);
    s.chord(key::ESCAPE, 0x1b, modifier::CTRL);
    assert_eq!(s.log(), ["menu close"]);
    windows_key(&mut s);
    assert_eq!(s.log(), ["menu open"]);
    windows_key(&mut s);
    assert_eq!(s.log(), ["menu close"]);
    // Not when the Windows key was part of a chord.
    s.key_event(key::LEFT_GUI, true, 0, modifier::GUI);
    s.chord(0x20, b'd', modifier::GUI);
    s.key_event(key::LEFT_GUI, false, 0, 0);
    assert!(s.log().is_empty());
    // A click elsewhere closes it, and still does what it does there.
    s.click(start.center_x(), start.center_y());
    s.click(W / 2, H / 3);
    assert_eq!(s.log(), ["menu open", "menu close"]);
    assert!(!s.desktop().menu_open());
    assert_consistent(&mut s);
}

#[test]
fn menu_entries_open_apps() {
    let mut s = scene();
    windows_key(&mut s);
    // Terminal is selected first: Down, Enter opens the Task Manager.
    s.key(Key::Down);
    s.key(Key::Enter);
    let log = s.log();
    assert_eq!(log.len(), 3, "{log:?}");
    assert_eq!(log[0], "menu open");
    assert_eq!(log[1], "menu close");
    let (x, y, w, h) = opened(&log[2], "Task Manager");
    let frame = s.desktop().window(App::TaskManager).unwrap();
    assert_eq!((frame.x, frame.y, frame.w, frame.h), (x, y, w, h));
    assert_eq!(s.desktop().focus(), Some(App::TaskManager));
    // Enter at once opens the Terminal.
    windows_key(&mut s);
    s.key(Key::Enter);
    let log = s.log();
    assert_eq!(log[..2], ["menu open", "menu close"]);
    opened(&log[2], "Terminal");
    assert_eq!(log.len(), 3);
    // A click on an entry; the pointer chooses like the arrow keys.
    let start = s.desktop().start_button();
    s.click(start.center_x(), start.center_y());
    assert_eq!(s.desktop().menu_selected(), Some(0));
    let item = s.desktop().menu_item(App::About.index());
    s.move_to(item.center_x(), item.center_y());
    assert_eq!(s.desktop().menu_selected(), Some(App::About.index()));
    assert_consistent(&mut s);
    s.click(item.center_x(), item.center_y());
    let log = s.log();
    assert_eq!(log[..2], ["menu open", "menu close"]);
    opened(&log[2], "About Kalkan");
    // Opening an open app focuses it.
    windows_key(&mut s);
    s.key(Key::Down);
    s.key(Key::Enter);
    assert_eq!(s.log(), ["menu open", "menu close", "focus Task Manager"]);
    assert_consistent(&mut s);
}

#[test]
fn shut_down_from_the_menu() {
    let mut s = scene();
    windows_key(&mut s);
    s.key(Key::Up);
    s.key(Key::Enter);
    assert_eq!(s.log(), ["menu open", "menu close", "shutdown"]);
    assert!(s.sys().shut_down);
    // The desktop says so on the screen, and takes no more input.
    assert_consistent(&mut s);
    windows_key(&mut s);
    assert!(s.log().is_empty());
}

#[test]
fn terminal_commands() {
    let mut s = scene();
    ctrl_alt_t(&mut s);
    let log = s.log();
    assert_eq!(log.len(), 1, "{log:?}");
    opened(&log[0], "Terminal");
    s.type_line("  ps ");
    assert_eq!(s.log(), ["terminal: ps"]);
    s.type_line("spin");
    s.type_line("ps");
    s.type_line("kill 1");
    s.type_line("kill 1");
    assert_eq!(
        s.log(),
        [
            "terminal: spin",
            "terminal: ps",
            "terminal: kill 1",
            "terminal: kill 1"
        ]
    );
    let text: Vec<String> = s
        .desktop()
        .terminal()
        .lines()
        .map(|(_, l)| l.to_string())
        .collect();
    assert!(
        text.contains(&"job 1 started: it runs until you kill it".to_string()),
        "{text:?}"
    );
    assert!(
        text.iter().any(|l| l.starts_with("  job 1    spin")),
        "{text:?}"
    );
    assert!(text.contains(&"job 1 killed: its memory is back with the kernel".to_string()));
    assert!(text.contains(&"usage: kill <job>, with a job number from \"ps\"".to_string()));
    // An attack: the result is logged as the shell words it.
    s.type_line("attack 5");
    assert_eq!(
        s.log(),
        [
            "terminal: attack 5",
            "attack 5: killed: page fault at 0xffffffff80105000, error 0x5"
        ]
    );
    let last = s.desktop().terminal().lines().last().unwrap().1.to_string();
    assert_eq!(
        last,
        "result: killed: page fault at 0xffffffff80105000, error 0x5"
    );
    s.type_line("attack 55");
    s.type_line("attack x");
    s.type_line("bogus");
    assert_eq!(
        s.log(),
        [
            "terminal: attack 55",
            "terminal: attack x",
            "terminal: bogus"
        ]
    );
    let last = s.desktop().terminal().lines().last().unwrap().1.to_string();
    assert_eq!(last, "unknown command \"bogus\": type \"help\"");
    // Nothing is logged for an empty line.
    s.type_line("   ");
    assert!(s.log().is_empty());
    for command in ["help", "attacks", "caps", "mem", "clear"] {
        s.type_line(command);
    }
    assert_eq!(s.log().len(), 5);
    assert_consistent(&mut s);
    assert_eq!(s.desktop().terminal().lines().count(), 0);
    s.type_line("exit");
    assert_eq!(s.log(), ["terminal: exit", "shutdown"]);
    assert!(s.sys().shut_down);
}

#[test]
fn attacks_need_a_test_kernel_on_a_release_kernel() {
    let mut fake = Fake::new();
    fake.info.test_kernel = false;
    let mut s = Scene::new(W, H, fake);
    ctrl_alt_t(&mut s);
    s.log();
    s.type_line("attack 1");
    assert_eq!(s.log(), ["terminal: attack 1"]);
    assert!(s.sys().attacks_run.is_empty());
    let last = s.desktop().terminal().lines().last().unwrap().1.to_string();
    assert_eq!(
        last,
        "this attack needs to know where the kernel is: only a test kernel tells"
    );
}

#[test]
fn terminal_line_editing() {
    let mut s = scene();
    ctrl_alt_t(&mut s);
    s.type_text("hlp");
    s.key(Key::Left);
    s.key(Key::Left);
    s.type_text("e");
    assert_eq!(s.desktop().terminal().input(), "help");
    s.key(Key::Home);
    s.key(Key::Delete);
    s.key(Key::End);
    s.key(Key::Backspace);
    assert_eq!(s.desktop().terminal().input(), "el");
    s.key(Key::Escape);
    assert_eq!(s.desktop().terminal().input(), "");
    // Arrow keys from a serial terminal.
    s.type_text("mem\x1b[D\x1b[D\x1b[3~");
    assert_eq!(s.desktop().terminal().input(), "mm");
    s.key(Key::Escape);
    // History.
    s.type_line("help");
    s.type_line("mem");
    s.type_text("draft");
    s.key(Key::Up);
    assert_eq!(s.desktop().terminal().input(), "mem");
    s.key(Key::Up);
    assert_eq!(s.desktop().terminal().input(), "help");
    s.key(Key::Up);
    assert_eq!(s.desktop().terminal().input(), "help");
    s.key(Key::Down);
    s.key(Key::Down);
    assert_eq!(s.desktop().terminal().input(), "draft");
    // Tab completes a command.
    s.key(Key::Escape);
    s.type_text("att");
    s.key(Key::Tab);
    assert_eq!(s.desktop().terminal().input(), "att");
    s.type_text("acks");
    s.key(Key::Escape);
    s.type_text("sp");
    s.key(Key::Tab);
    assert_eq!(s.desktop().terminal().input(), "spin");
    // Ctrl+U clears the line, Ctrl+L the window.
    s.chord(0x16, b'u', modifier::CTRL);
    assert_eq!(s.desktop().terminal().input(), "");
    s.chord(0x26, b'l', modifier::CTRL);
    assert_eq!(s.desktop().terminal().lines().count(), 0);
    // Long lines wrap and scroll; the input stays bounded.
    for _ in 0..300 {
        s.type_text("x");
    }
    assert_eq!(s.desktop().terminal().input().len(), 100);
    s.key(Key::Enter);
    for i in 0..300 {
        s.type_line(&format!("echo {i}"));
    }
    assert!(s.desktop().terminal().lines().count() <= 240);
    s.key(Key::PageUp);
    assert_consistent(&mut s);
    s.key(Key::PageDown);
    assert_consistent(&mut s);
}

#[test]
fn dragging_a_window() {
    let mut s = scene();
    ctrl_alt_t(&mut s);
    let (x, y, w, _) = opened(&s.log()[0], "Terminal");
    s.drag((x + 100, y + 10), (x + 220, y + 70));
    assert_eq!(
        s.log(),
        [format!("move Terminal to {},{}", x + 120, y + 60)]
    );
    assert_consistent(&mut s);
    // A click on the title bar is not a drag.
    s.click(x + 200, y + 70);
    assert!(s.log().is_empty());
    // The title bar stays on the screen above the taskbar.
    let f = s.desktop().window(App::Terminal).unwrap();
    s.drag((f.x + 50, f.y + 10), (f.x + 50 + 2000, f.y + 10 + 2000));
    assert_eq!(
        s.log(),
        [format!(
            "move Terminal to {},{}",
            W - w,
            H - theme::TASKBAR_H - theme::TITLE_H
        )]
    );
    let f = s.desktop().window(App::Terminal).unwrap();
    s.drag((f.x + 50, f.y + 10), (f.x + 50 - 3000, f.y + 10 - 3000));
    assert_eq!(s.log(), ["move Terminal to 0,0"]);
    assert_consistent(&mut s);
}

#[test]
fn windows_and_focus() {
    let mut s = scene();
    let tray = s.desktop().tray();
    s.click(tray.center_x(), tray.center_y());
    ctrl_alt_t(&mut s);
    windows_key(&mut s);
    s.key(Key::End);
    s.key(Key::Up);
    s.key(Key::Enter);
    let log = s.log();
    opened(&log[0], "Security Center");
    opened(&log[1], "Terminal");
    assert_eq!(log[2..4], ["menu open", "menu close"]);
    opened(&log[4], "About Kalkan");
    // Only one window per app: the Terminal again just gets the focus.
    ctrl_alt_t(&mut s);
    assert_eq!(s.log(), ["focus Terminal"]);
    ctrl_alt_t(&mut s);
    assert_eq!(s.log(), ["focus Terminal"]);
    alt_tab(&mut s);
    assert_eq!(s.log(), ["focus About Kalkan"]);
    assert_eq!(s.desktop().focus(), Some(App::About));
    // Alt+Tab goes back to the window that had the focus before.
    alt_tab(&mut s);
    assert_eq!(s.log(), ["focus Terminal"]);
    alt_tab(&mut s);
    assert_eq!(s.log(), ["focus About Kalkan"]);
    // With Alt held, each Tab goes one window further back; Shift+Tab
    // comes forward again.
    ctrl_alt_t(&mut s);
    s.log();
    s.key_event(key::LEFT_ALT, true, 0, modifier::ALT);
    s.chord(key::TAB, b'\t', modifier::ALT);
    s.chord(key::TAB, b'\t', modifier::ALT);
    s.chord(key::TAB, b'\t', modifier::ALT | modifier::SHIFT);
    s.key_event(key::LEFT_ALT, false, 0, 0);
    assert_eq!(
        s.log(),
        [
            "focus About Kalkan",
            "focus Security Center",
            "focus About Kalkan"
        ]
    );
    alt_tab(&mut s);
    assert_eq!(s.log(), ["focus Terminal"]);
    let close = s.desktop().title_button(App::Security, 2);
    s.click(close.center_x(), close.center_y());
    assert_eq!(s.log(), ["close Security Center"]);
    // A click on a window behind focuses it.
    assert_eq!(s.desktop().focus(), Some(App::Terminal));
    let a = s.desktop().window(App::About).unwrap();
    s.click(a.x + 5, a.bottom() - 20);
    assert_eq!(s.log(), ["focus About Kalkan"]);
    assert_eq!(s.desktop().order().last(), Some(&App::About));
    assert_consistent(&mut s);
    // Alt+F4 closes the focused window; the other one gets the focus.
    alt_f4(&mut s);
    assert_eq!(s.log(), ["close About Kalkan", "focus Terminal"]);
    assert!(!s.desktop().is_open(App::About));
    assert_consistent(&mut s);
    // The close button.
    let close = s.desktop().title_button(App::Terminal, 2);
    s.click(close.center_x(), close.center_y());
    assert_eq!(s.log(), ["close Terminal"]);
    assert_eq!(s.desktop().focus(), None);
    assert_consistent(&mut s);
    // Alt+F4 with nothing open does nothing.
    alt_f4(&mut s);
    alt_tab(&mut s);
    assert!(s.log().is_empty());
}

#[test]
fn minimize_maximize_restore() {
    let mut s = scene();
    ctrl_alt_t(&mut s);
    s.log();
    let min = s.desktop().title_button(App::Terminal, 0);
    s.click(min.center_x(), min.center_y());
    assert!(s.desktop().is_minimized(App::Terminal));
    assert_eq!(s.desktop().focus(), None);
    assert!(s.log().is_empty());
    assert_consistent(&mut s);
    // Its taskbar button restores it.
    let b = s.desktop().dock_button(App::Terminal);
    s.click(b.center_x(), b.center_y());
    assert_eq!(s.log(), ["focus Terminal"]);
    assert!(!s.desktop().is_minimized(App::Terminal));
    // ... and minimizes it again when it has the focus.
    s.click(b.center_x(), b.center_y());
    assert!(s.desktop().is_minimized(App::Terminal));
    // Ctrl+Alt+T restores it too.
    ctrl_alt_t(&mut s);
    assert_eq!(s.log(), ["focus Terminal"]);
    // Maximize with the button, restore with a double click on the title.
    let max = s.desktop().title_button(App::Terminal, 1);
    s.click(max.center_x(), max.center_y());
    assert!(s.desktop().is_maximized(App::Terminal));
    assert_eq!(s.desktop().window(App::Terminal), Some(s.desktop().work()));
    assert_consistent(&mut s);
    s.double_click(300, 10);
    assert!(!s.desktop().is_maximized(App::Terminal));
    assert_consistent(&mut s);
    // Resizing from the bottom right corner.
    let f = s.desktop().window(App::Terminal).unwrap();
    s.drag(
        (f.right() - 3, f.bottom() - 3),
        (f.right() + 97, f.bottom() + 47),
    );
    let g = s.desktop().window(App::Terminal).unwrap();
    assert_eq!((g.w, g.h), (f.w + 100, f.h + 50));
    s.drag((g.right() - 3, g.bottom() - 3), (g.x, g.y));
    let (min_w, min_h) = App::Terminal.min_size();
    let g = s.desktop().window(App::Terminal).unwrap();
    assert_eq!((g.w, g.h), (min_w, min_h));
    assert_consistent(&mut s);
}

#[test]
fn desktop_icons() {
    let mut s = scene();
    let cell = s.desktop().icon_cell(App::Security.index());
    s.click(cell.center_x(), cell.center_y());
    assert!(s.log().is_empty());
    s.click(cell.center_x(), cell.center_y());
    let log = s.log();
    opened(&log[0], "Security Center");
    // Two clicks far apart are no double click.
    let cell = s.desktop().icon_cell(App::About.index());
    s.click(cell.center_x(), cell.center_y());
    s.move_to(cell.center_x() + 300, cell.center_y());
    s.click(cell.center_x(), cell.center_y());
    assert!(s.log().is_empty());
    // The keyboard works on them too.
    s.key(Key::Up);
    s.key(Key::Enter);
    let log = s.log();
    assert_eq!(log, ["focus Security Center"]);
    assert_consistent(&mut s);
}

#[test]
fn security_center_runs_attacks() {
    let mut fake = Fake::new();
    fake.escapes.push(20);
    let mut s = Scene::new(W, H, fake);
    // The tray opens it.
    let tray = s.desktop().tray();
    s.click(tray.center_x(), tray.center_y());
    let log = s.log();
    let (x, y, w, _) = opened(&log[0], "Security Center");
    // "Run all" runs every attack in turn and logs each ending.
    s.click(x + w - 16 - 48, y + theme::TITLE_H + 108 + 24);
    let log = s.log();
    assert_eq!(log.len(), 54, "{log:?}");
    assert_eq!(
        log[0],
        "attack 1: killed: page fault at 0xffffffff80101000, error 0x5"
    );
    assert_eq!(log[19], "attack 20: NOT STOPPED");
    assert_eq!(log[48], "attack 49: exited with 0x600d");
    assert_eq!(log[53], "attack 54: killed: general protection fault");
    assert_eq!(s.sys().attacks_run.len(), 54);
    assert_consistent(&mut s);
    // A single attack with its Run button (row 1 is attack 2).
    s.sys().attacks_run.clear();
    s.click(
        x + w - 16 - 16 - 30,
        y + theme::TITLE_H + 108 + 48 + 36 + 18,
    );
    assert_eq!(
        s.log(),
        ["attack 2: killed: page fault at 0xffffffff80102000, error 0x5"]
    );
    assert_eq!(s.sys().attacks_run, [2]);
    // Keyboard: Down selects the next attack, Enter runs it.
    s.key(Key::Down);
    s.key(Key::Enter);
    assert_eq!(
        s.log(),
        ["attack 3: killed: page fault at 0xffffffff80103000, error 0x5"]
    );
    for _ in 0..60 {
        s.key(Key::Down);
    }
    assert_consistent(&mut s);
}

#[test]
fn task_manager_jobs() {
    let mut s = scene();
    windows_key(&mut s);
    s.key(Key::Down);
    s.key(Key::Enter);
    let log = s.log();
    let (x, y, w, h) = opened(&log[2], "Task Manager");
    let client_bottom = y + h - 1;
    // "New spinner" is the right-most button.
    let new = (x + w - 1 - 16 - 60, client_bottom - 28);
    s.click(new.0, new.1);
    assert_eq!(s.sys().jobs[0].kind, gui::system::JOB_SPIN);
    s.click(new.0, new.1);
    assert_eq!(s.sys().jobs[1].kind, gui::system::JOB_SPIN);
    // The new job is selected: Delete ends it.
    s.key(Key::Delete);
    assert_eq!(s.sys().jobs[1].kind, gui::system::JOB_NONE);
    assert_consistent(&mut s);
    // The Terminal's jobs show up in the Task Manager.
    ctrl_alt_t(&mut s);
    s.log();
    s.type_line("spin");
    assert_eq!(s.sys().jobs[1].kind, gui::system::JOB_SPIN);
    assert_consistent(&mut s);
    // All slots full.
    for _ in 0..8 {
        s.type_line("spin");
    }
    let last = s.desktop().terminal().lines().last().unwrap().1.to_string();
    assert_eq!(last, "all 8 job slots are in use: kill one first");
    assert!(s.log().iter().all(|l| l.starts_with("terminal: ")));
}

#[test]
fn tiny_and_odd_screens() {
    for (w, h) in [
        (320, 200),
        (321, 201),
        (640, 480),
        (1920, 1080),
        (4000, 300),
    ] {
        let mut s = Scene::new(w, h, Fake::new());
        ctrl_alt_t(&mut s);
        s.type_line("help");
        windows_key(&mut s);
        s.key(Key::Down);
        s.key(Key::Enter);
        windows_key(&mut s);
        s.key(Key::Down);
        s.key(Key::Down);
        s.key(Key::Enter);
        windows_key(&mut s);
        s.key(Key::Down);
        s.key(Key::Down);
        s.key(Key::Down);
        s.key(Key::Enter);
        s.move_to(-100_000, 100_000);
        s.move_to(100_000, -100_000);
        let f = s.desktop().window(App::About).unwrap();
        s.drag((f.x + 10, f.y + 10), (f.x - 100_000, f.y + 100_000));
        for k in [Key::Down, Key::PageDown, Key::End, Key::Up, Key::Home] {
            s.key(k);
        }
        let mut px = vec![0u32; (w * h) as usize];
        // Rendering into a canvas that covers only part of the screen.
        let mut cv = gui::Canvas::new(
            &mut px,
            w as usize,
            gui::Point::new(0, 0),
            gui::Rect::new(-50, h / 2, w + 100, 10),
        );
        s.desktop().render(&mut cv);
        let frame = s.frame().to_vec();
        assert_eq!(frame, s.fresh(), "{w}x{h}");
    }
}
