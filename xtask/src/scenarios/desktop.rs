//! The desktop, driven like a person would drive it: the mouse and the keyboard
//! through QMP, the desktop's serial log as the oracle (`docs/DESKTOP.md`,
//! "Serial log"), and screenshots, which also show the kernel's strip below the
//! desktop.

use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use super::{ACTION_TIMEOUT, SUITE_TIMEOUT, common_problems, with_cmdline};
use crate::qemu::{Machine, Session};
use crate::screenshot::{Image, Rect};
use crate::{Result, step, target_dir};

const LOG: &str = "kalkan-desktop.log";
/// The attack the Terminal starts: "write to kernel data", number 5 in the
/// list the `attacks` command prints (`selftest::PROBES`).
const ATTACK: u32 = 5;
/// A window's title bar is its top 28 pixels.
const TITLE_BAR: i64 = 28;
/// How far the Terminal is dragged by its title bar.
const DRAG: (i64, i64) = (120, 60);
/// Rows at the bottom of the desktop kept clear of the dragged Terminal: the
/// taskbar is there, and a desktop may hold windows back from it.
const TASKBAR_ROOM: i64 = 64;
/// The apps of the desktop.
const APPS: [&str; 4] = [
    "Terminal",
    "Task Manager",
    "Security Center",
    "About Kalkan",
];
/// Entries of the start menu tried, from the top, to find the one that shuts
/// the system down.
const MENU_ENTRIES: usize = 8;
/// How long an entry of the start menu may take to open its app; after this,
/// the entry counts as one that opens nothing.
const OPEN_TIMEOUT: Duration = Duration::from_secs(20);
/// Before each action the log must have been silent this long, so that the
/// lines after the action are the desktop's answer to it.
const QUIET: Duration = Duration::from_millis(300);
/// Time to finish drawing after the desktop has printed its answer.
const DRAW_PAUSE: Duration = Duration::from_secs(1);
/// Lines that end the scenario at once: the desktop failed, or it stopped and
/// the root task's shell took over (which would wait for commands forever).
const FAILURES: [&str; 4] = [
    "[desktop] error: ",
    "[fault] thread 'desktop' killed",
    "the desktop stopped: ",
    "Kalkan shell: type",
];

/// `wanted`, then the [`FAILURES`]: what to wait for.
fn or_failure<'a>(wanted: &[&'a str]) -> Vec<&'a str> {
    wanted.iter().chain(FAILURES.iter()).copied().collect()
}

/// The last line the desktop printed, as a hint in failure messages.
fn last_words(session: &Session) -> String {
    let line = session
        .boot()
        .log
        .iter()
        .rev()
        .find(|l| l.contains("[desktop] "));
    match line {
        Some(line) => format!("; the desktop's last line: `{}`", line.trim()),
        None => "; the desktop printed nothing".into(),
    }
}

/// The integers in `text`, in order: `10,20 size 640x400` gives 10, 20, 640, 400.
fn numbers(text: &str) -> Vec<i64> {
    text.split(|c: char| !c.is_ascii_digit() && c != '-')
        .filter_map(|n| n.parse().ok())
        .collect()
}

/// The integers after `marker` in `line`.
fn numbers_after(line: &str, marker: &str) -> Vec<i64> {
    line.split_once(marker)
        .map_or_else(Vec::new, |(_, rest)| numbers(rest))
}

/// The app in a line `open <App> at <x>,<y> size <w>x<h>`.
fn opened_app(line: &str) -> Option<&str> {
    let (_, rest) = line.split_once("[desktop] open ")?;
    rest.split_once(" at ").map(|(app, _)| app)
}

/// A rectangle of the screen (negative coordinates are cut off).
fn rect(x: i64, y: i64, w: i64, h: i64) -> Rect {
    let size = |v: i64| v.max(0) as usize;
    Rect::new(size(x), size(y), size(w + x.min(0)), size(h + y.min(0)))
}

/// The desktop under test, and what the test knows about it.
struct Desktop {
    session: Session,
    /// The part of the screen the desktop draws (`ready <W>x<H>`).
    area: Rect,
    /// The whole screen: the desktop's part and the kernel's strip below it.
    screen: Rect,
    /// Where the pointer is.
    pointer: (i64, i64),
    /// The index of the first log line after the last action.
    mark: usize,
    shots: usize,
    /// The name of the last screenshot.
    last_shot: Option<String>,
}

impl Desktop {
    /// A failure message that points at the log and at a screenshot of the
    /// moment.
    fn failure(&mut self, what: &str) -> String {
        let shot = match self.session.screenshot("kalkan-desktop-failed") {
            Ok(_) => ", target/kalkan-desktop-failed.png",
            Err(_) => "",
        };
        let hint = last_words(&self.session);
        format!("desktop: {what}{hint} (see target/{LOG}{shot})")
    }

    /// Waits for the line the desktop prints in answer to `action`.
    fn expect(&mut self, needle: &str, action: &str) -> Result<String> {
        match self
            .session
            .wait_any(&or_failure(&[needle]), ACTION_TIMEOUT)
        {
            Ok((0, line)) => Ok(line),
            Ok((_, line)) => Err(self.failure(&format!("{action}: `{}`", line.trim()))),
            Err(e) => Err(self.failure(&format!(
                "{action}: `{}` did not appear: {e}",
                needle.trim()
            ))),
        }
    }

    /// Like [`Desktop::expect`], for a line that must be exactly `wanted`
    /// (after the kernel's `[desktop] ` prefix).
    fn expect_exactly(&mut self, wanted: &str, action: &str) -> Result<()> {
        let line = self.expect(&format!("[desktop] {wanted}"), action)?;
        if line.trim_end().ends_with(&format!("[desktop] {wanted}")) {
            Ok(())
        } else {
            Err(self.failure(&format!(
                "{action}: expected `{wanted}`, got `{}`",
                line.trim()
            )))
        }
    }

    /// Like [`Desktop::expect`], for a line of the kernel's, which may come
    /// before or after the desktop's own lines about the same action: it may
    /// be anywhere after the action.
    fn expect_from_kernel(&mut self, needle: &str, action: &str) -> Result<String> {
        self.session.rewind(self.mark);
        self.expect(needle, action)
    }

    /// Waits until the desktop has answered the last action: the lines after
    /// this are the answer to the next one.
    fn calm(&mut self) {
        self.session.settle(QUIET, ACTION_TIMEOUT);
        self.mark = self.session.skip_seen();
    }

    /// `true` if a line since the last action contains `needle`.
    fn printed_since_action(&self, needle: &str) -> bool {
        self.session.boot().log[self.mark..]
            .iter()
            .any(|l| l.contains(needle))
    }

    /// Presses `keys` together (one key, or a combination).
    fn keys(&mut self, keys: &[&str]) -> Result<()> {
        self.calm();
        self.session.input(|qmp| qmp.chord(keys))
    }

    fn type_text(&mut self, text: &str) -> Result<()> {
        self.calm();
        self.session.input(|qmp| qmp.type_text(text))
    }

    /// Pins the pointer in the top left corner, wherever it was: it stops at
    /// the edges of the screen.
    fn home(&mut self) -> Result<()> {
        let (w, h) = (self.screen.w as i64, self.screen.h as i64);
        self.session
            .input(|qmp| qmp.move_mouse(-(w + 64), -(h + 64)))?;
        self.pointer = (0, 0);
        Ok(())
    }

    fn point_at(&mut self, (x, y): (i64, i64)) -> Result<()> {
        let (dx, dy) = (x - self.pointer.0, y - self.pointer.1);
        self.session.input(|qmp| qmp.move_mouse(dx, dy))?;
        self.pointer = (x, y);
        Ok(())
    }

    fn click(&mut self, at: (i64, i64)) -> Result<()> {
        self.point_at(at)?;
        self.calm();
        self.session.input(|qmp| qmp.click())
    }

    /// Presses the left button at `from`, moves the mouse by `by`, releases it.
    fn drag(&mut self, from: (i64, i64), by: (i64, i64)) -> Result<()> {
        self.point_at(from)?;
        self.calm();
        self.session.input(|qmp| {
            qmp.left_button(true)?;
            qmp.move_mouse(by.0, by.1)?;
            qmp.left_button(false)
        })?;
        self.pointer = (from.0 + by.0, from.1 + by.1);
        Ok(())
    }

    /// Takes the next screenshot: `target/kalkan-desktop-<n>-<what>.png`.
    fn shot(&mut self, what: &str) -> Result<Image> {
        thread::sleep(DRAW_PAUSE);
        self.shots += 1;
        let name = format!("kalkan-desktop-{}-{what}", self.shots);
        let image = self.session.screenshot(&name)?;
        self.last_shot = Some(name);
        Ok(image)
    }
}

/// Why the desktop never got ready, with the hints the log holds.
fn not_ready(session: &Session, why: &str) -> String {
    let log = &session.boot().log;
    let suite = if log.iter().any(|l| l.contains("KALKAN-TEST: PASS")) {
        "the security suite passed, but "
    } else {
        ""
    };
    let hint = last_words(session);
    format!("desktop: {suite}the desktop never reported `ready`: {why}{hint} (see target/{LOG})")
}

/// The scenario: everything `docs/DESKTOP.md` promises, from the first frame to
/// the shutdown from the start menu.
pub(super) fn scenario(esp: &Path) -> Result<()> {
    step("desktop: driven with mouse and keyboard through QMP, checked with screenshots");
    let dir = with_cmdline(esp, "desktop", "desktop")?;
    let mut session = Session::start(&dir, &Machine::default(), LOG, SUITE_TIMEOUT)?;

    // The suite runs first; then the root task starts the desktop.
    let ready = match session.wait_any(&or_failure(&["[desktop] ready "]), SUITE_TIMEOUT) {
        Ok((0, line)) => line,
        Ok((_, line)) => return Err(not_ready(&session, &format!("`{}`", line.trim()))),
        Err(e) => return Err(not_ready(&session, &e)),
    };
    let [width, height, bx, by, bw, bh] = numbers_after(&ready, "ready ")[..] else {
        return Err(format!(
            "desktop: cannot read `{}`: expected `ready <W>x<H>, start button <x>,<y> <w>x<h>` \
             (see target/{LOG})",
            ready.trim()
        ));
    };
    let on_screen = |at: i64, size: i64, limit: i64| at >= 0 && size > 0 && at + size <= limit;
    if !on_screen(bx, bw, width) || !on_screen(by, bh, height) {
        return Err(format!(
            "desktop: `{}`: the start button is not on the screen (see target/{LOG})",
            ready.trim()
        ));
    }
    let area = rect(0, 0, width, height);
    let mut d = Desktop {
        session,
        area,
        screen: area,
        pointer: (width / 2, height / 2),
        mark: 0,
        shots: 0,
        last_shot: None,
    };
    let mut problems = Vec::new();

    // The first frame, and the kernel's strip below it.
    let first = d.shot("ready")?;
    d.screen = first.bounds();
    let strip = Rect::new(0, area.h, area.w, first.height.saturating_sub(area.h));
    if first.width != area.w || first.height <= area.h {
        problems.push(format!(
            "the screen is {}x{}: no room for the kernel's strip below the desktop's {}x{}",
            first.width, first.height, area.w, area.h
        ));
    } else if first.is_uniform(strip) {
        problems.push("the kernel's strip below the desktop is blank".into());
    } else if first.dominant(strip) == first.dominant(d.area) {
        problems.push("the kernel's strip has the main colour of the desktop".into());
    }

    // The start button, with the mouse.
    d.home()?;
    let button = (bx + bw / 2, by + bh / 2);
    d.click(button)?;
    d.expect(
        "[desktop] menu open",
        &format!("clicking the start button at {},{}", button.0, button.1),
    )?;
    d.shot("start-menu")?;
    d.keys(&["esc"])?;
    d.expect("[desktop] menu close", "pressing Esc in the start menu")?;

    // A Terminal, with the keyboard.
    d.keys(&["ctrl", "alt", "t"])?;
    let open = d.expect("[desktop] open Terminal at ", "pressing Ctrl+Alt+T")?;
    let [x, y, w, h] = numbers_after(&open, " at ")[..] else {
        return Err(d.failure(&format!(
            "cannot read `{}`: expected `open Terminal at <x>,<y> size <w>x<h>`",
            open.trim()
        )));
    };
    d.type_text("ps\n")?;
    d.expect_exactly("terminal: ps", "typing `ps` and Enter in the Terminal")?;

    // Drag the Terminal by its title bar, in the direction that keeps it on the
    // screen and off the taskbar, so that nothing may hold it back.
    let away = |at: i64, size: i64, by: i64, limit: i64| {
        if at + size + by <= limit || at < by {
            by
        } else {
            -by
        }
    };
    let offset = (
        away(x, w, DRAG.0, width),
        away(y, h, DRAG.1, height - TASKBAR_ROOM),
    );
    let grab = (x + (w / 4).min(100), y + TITLE_BAR / 2);
    d.drag(grab, offset)?;
    d.expect_exactly(
        &format!("move Terminal to {},{}", x + offset.0, y + offset.1),
        &format!(
            "dragging the Terminal's title bar at {},{} by {:+},{:+}",
            grab.0, grab.1, offset.0, offset.1
        ),
    )?;
    let moved = d.shot("terminal")?;
    if !moved.differs(&first, rect(x + offset.0, y + offset.1, w, TITLE_BAR)) {
        problems.push("no title bar on the screen where the Terminal moved to".into());
    }

    // An attack on kernel data: the kernel kills the attacker and says so in
    // its strip, where no process can draw.
    d.type_text(&format!("attack {ATTACK}\n"))?;
    let attack = format!("typing `attack {ATTACK}` in the Terminal");
    d.expect_exactly(&format!("terminal: attack {ATTACK}"), &attack)?;
    let report = d.expect_from_kernel("killed: page fault (vector 14)", &attack)?;
    if !report.starts_with("[fault] thread '") {
        return Err(d.failure(&format!("{attack}: not the kernel's report: `{report}`")));
    }
    let outcome = d.expect(&format!("[desktop] attack {ATTACK}: "), &attack)?;
    if !outcome.contains("killed: page fault") {
        return Err(d.failure(&format!("{attack}: `{}`", outcome.trim())));
    }
    let attacked = d.shot("attack")?;
    if !attacked.differs(&moved, strip) {
        problems
            .push("the kernel's strip did not change when the kernel killed the attacker".into());
    }

    // A process that runs until it is killed.
    d.type_text("spin\n")?;
    d.expect_exactly("terminal: spin", "typing `spin` in the Terminal")?;
    let created = d.expect_from_kernel(
        "created from image 'sandbox'",
        "starting a process with `spin`",
    )?;
    let job = created.split('\'').nth(1).unwrap_or_default().to_string();
    d.type_text("kill 1\n")?;
    d.expect_exactly("terminal: kill 1", "typing `kill 1` in the Terminal")?;
    d.expect_from_kernel(
        &format!("[kernel] thread '{job}' killed"),
        &format!("killing job 1 (process '{job}')"),
    )?;

    // The start menu with the keyboard.
    d.keys(&["ctrl", "esc"])?;
    d.expect("[desktop] menu open", "pressing Ctrl+Esc")?;
    d.keys(&["esc"])?;
    d.expect("[desktop] menu close", "pressing Esc in the start menu")?;

    // Every entry of the start menu from the top: an app opens, takes turns
    // with the Terminal (Alt+Tab) and closes (Alt+F4), until an entry shuts
    // the system down.
    let mut apps = Vec::new();
    let mut shut_down = false;
    for entry in 0..MENU_ENTRIES {
        // The Windows key, pressed and released alone.
        d.keys(&["meta_l"])?;
        d.expect("[desktop] menu open", "pressing the Windows key")?;
        for _ in 0..entry {
            d.keys(&["down"])?;
        }
        d.keys(&["ret"])?;
        let chose = format!(
            "choosing entry {} of the start menu (Down {entry} times, Enter)",
            entry + 1
        );
        let needles = or_failure(&["[desktop] open ", "[desktop] shutdown"]);
        match d.session.wait_any(&needles, OPEN_TIMEOUT) {
            Ok((0, line)) => {
                let app = opened_app(&line).unwrap_or_default().to_string();
                if !APPS.contains(&app.as_str()) {
                    problems.push(format!("{chose}: unknown app in `{}`", line.trim()));
                }
                d.shot(&app.to_lowercase().replace(' ', "-"))?;
                d.keys(&["alt", "tab"])?;
                d.expect_exactly(
                    "focus Terminal",
                    &format!("pressing Alt+Tab with {app} and the Terminal open"),
                )?;
                d.keys(&["alt", "tab"])?;
                d.expect_exactly(&format!("focus {app}"), "pressing Alt+Tab again")?;
                d.keys(&["alt", "f4"])?;
                d.expect_exactly(
                    &format!("close {app}"),
                    &format!("pressing Alt+F4 in {app}"),
                )?;
                apps.push(app);
            }
            Ok((1, _)) => {
                shut_down = true;
                break;
            }
            Ok((_, line)) => return Err(d.failure(&format!("{chose}: `{}`", line.trim()))),
            Err(e) if d.session.has_exited() => {
                return Err(d.failure(&format!("{chose}: {e}")));
            }
            // This entry opens nothing (or nothing was chosen yet).
            Err(_) if d.printed_since_action("[desktop] menu close") => {}
            Err(_) => {
                d.keys(&["esc"])?;
                d.expect("[desktop] menu close", "pressing Esc in the start menu")?;
            }
        }
    }
    if !shut_down {
        return Err(d.failure(&format!(
            "none of the first {MENU_ENTRIES} entries of the start menu shut the system down \
             (apps opened: {})",
            apps.join(", ")
        )));
    }

    let last_shot = d.last_shot.take();
    let boot = d.session.finish(ACTION_TIMEOUT);
    common_problems(&boot, &mut problems);
    if let Some(line) = boot.log.iter().find(|l| l.contains("[desktop] error:")) {
        problems.push(format!("the desktop reported: {}", line.trim()));
    }
    // Between events the desktop sleeps on a notification: the CPU must idle.
    if !boot.has(" idle wake-ups") || boot.has(" 0 idle wake-ups") {
        problems.push("the kernel never idled while the desktop waited for input".into());
    }
    if !problems.is_empty() {
        return Err(format!(
            "desktop failed (see target/{LOG} and target/kalkan-desktop-*.png): {}",
            problems.join("; ")
        ));
    }
    // The last screenshot of the whole desktop, for the documentation.
    if let Some(name) = last_shot {
        let (from, to) = (
            target_dir().join(format!("{name}.png")),
            target_dir().join("kalkan-desktop.png"),
        );
        fs::copy(&from, &to).map_err(|e| format!("copying {}: {e}", from.display()))?;
    }
    println!(
        "    PASSED: {width}x{height} desktop above the kernel's strip; start button clicked; \
         Terminal (Ctrl+Alt+T): ps, dragged by {:+},{:+}, attack {ATTACK} killed by the kernel \
         (the strip changed), spin, kill 1; start menu by keyboard: {} (Alt+Tab, Alt+F4); \
         shut down from the start menu; screenshots in target/kalkan-desktop-*.png",
        offset.0,
        offset.1,
        apps.join(", ")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{numbers, numbers_after, opened_app, rect};
    use crate::screenshot::Rect;

    #[test]
    fn reads_the_desktop_log() {
        let ready = "[desktop] ready 1280x768, start button 0,740 96x28";
        assert_eq!(numbers_after(ready, "ready "), [1280, 768, 0, 740, 96, 28]);
        let open = "[desktop] open Task Manager at 120,-4 size 480x360";
        assert_eq!(opened_app(open), Some("Task Manager"));
        assert_eq!(numbers_after(open, " at "), [120, -4, 480, 360]);
        assert_eq!(opened_app("[desktop] menu open"), None);
        assert_eq!(numbers("a-b 7"), [7]);
        assert!(numbers_after("no marker here 5", "ready ").is_empty());
    }

    #[test]
    fn rectangles_lose_what_is_off_the_screen() {
        assert_eq!(rect(10, 20, 30, 40), Rect::new(10, 20, 30, 40));
        assert_eq!(rect(-10, 5, 30, 40), Rect::new(0, 5, 20, 40));
        assert_eq!(rect(-50, 5, 30, 40), Rect::new(0, 5, 0, 40));
    }
}
