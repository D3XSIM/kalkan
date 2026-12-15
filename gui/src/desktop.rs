//! The desktop: wallpaper and icons, windows, the taskbar and the start menu,
//! and what the mouse and the keyboard do to them.
//!
//! Every change marks the parts of the screen it affects as dirty;
//! [`Desktop::render`] draws any rectangle of the screen from the state alone.
//! What the desktop does is logged through [`System::log`] in the words of
//! `docs/DESKTOP.md`, which the tests read.

use kcore::abi::input::{Event, button, key, modifier};

use crate::apps::about::About;
use crate::apps::security::SecurityCenter;
use crate::apps::taskmgr::TaskManager;
use crate::apps::terminal::Terminal;
use crate::apps::{Action, App, Context, Control, Effects, Ui, View};
use crate::canvas::Canvas;
use crate::dirty::Dirty;
use crate::font::{self, Style};
use crate::geom::{Point, Rect};
use crate::icons::{self, Icon};
use crate::input::{self, Key, Press, Serial};
use crate::system::{System, SystemInfo};
use crate::text::Text;
use crate::theme::{
    self, BUTTON_W, Color, DOCK_H, GRIP, SHADOW, TASKBAR_H, TITLE_H, WINDOW_RADIUS,
};
use crate::wallpaper;

/// Side of a button of the dock (the start button and one for each app).
const TILE: i32 = 40;
/// Space between the dock's edge and its buttons.
const DOCK_PAD: i32 = 4;
/// Space between two buttons of the dock.
const DOCK_GAP: i32 = 4;
/// Room the divider between the start button and the apps takes.
const DOCK_SEP: i32 = 13;
/// How far above the taskbar the dock's shadow reaches.
const DOCK_SHADOW: i32 = 14;
/// Height of the tray's capsule.
const TRAY_H: i32 = 36;
/// Size of the start menu.
const MENU_W: i32 = 360;
const MENU_H: i32 = 400;
/// Entries of the start menu: the apps, then "Shut down".
const MENU_ITEMS: usize = 5;
const SHUT_DOWN: usize = 4;
/// A desktop icon's cell.
const CELL_W: i32 = 92;
const CELL_H: i32 = 96;
/// How far the pointer may move between the two clicks of a double click.
const DOUBLE_CLICK_SLOP: i32 = 4;
/// How far outside a window's right and bottom edges its resize area reaches.
const EDGE: i32 = 5;

const fn describe(app: App) -> &'static str {
    match app {
        App::Terminal => "The shell's commands",
        App::TaskManager => "Processes, jobs and memory",
        App::Security => "Attack the kernel, watch it hold",
        App::About => "Version and capabilities",
    }
}

/// A window (each app has one).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Window {
    open: bool,
    minimized: bool,
    maximized: bool,
    /// The outer frame, title bar included, when not maximized.
    frame: Rect,
}

impl Window {
    const CLOSED: Self = Self {
        open: false,
        minimized: false,
        maximized: false,
        frame: Rect::EMPTY,
    };
}

/// Which edge of a window a drag resizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edge {
    /// The right edge.
    Right,
    /// The bottom edge.
    Bottom,
    /// The bottom right corner.
    Corner,
}

/// What is under a point of the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// The wallpaper.
    None,
    /// A desktop icon.
    Icon(App),
    /// The start button.
    Start,
    /// A window's taskbar button.
    Task(App),
    /// The security status at the right end of the taskbar.
    Tray,
    /// The rest of the taskbar.
    Taskbar,
    /// An entry of the start menu.
    MenuItem(usize),
    /// The rest of the start menu.
    Menu,
    /// A title bar, left of its buttons.
    Title(App),
    /// A minimize button.
    Minimize(App),
    /// A maximize button.
    Maximize(App),
    /// A close button.
    Close(App),
    /// A window's resize area.
    Resize(App, Edge),
    /// The part of a window below its title bar.
    Client(App, Control),
}

/// What a held left button drags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Grab {
    None,
    Move {
        app: App,
        dx: i32,
        dy: i32,
        moved: bool,
    },
    Resize {
        app: App,
        edge: Edge,
        from: Point,
        start: Rect,
    },
    Thumb {
        app: App,
        dy: i32,
    },
}

/// Alt+Tab while Alt is held: the windows in the order they were when it
/// started, and the one switched to.
#[derive(Clone, Copy, Debug)]
struct Switch {
    apps: [App; 4],
    len: usize,
    index: usize,
}

/// The whole desktop.
pub struct Desktop {
    version: &'static str,
    screen: Rect,
    info: SystemInfo,
    pointer: Point,
    buttons: u8,
    windows: [Window; 4],
    /// Open windows, bottom to top.
    order: [App; 4],
    order_len: usize,
    /// Open windows, the one that had the focus last first (minimized ones
    /// last): the order Alt+Tab goes through.
    recent: [App; 4],
    recent_len: usize,
    focus: Option<App>,
    menu: bool,
    menu_selected: Option<usize>,
    hover: Target,
    pressed: Target,
    grab: Grab,
    last_click: Option<(Target, Point)>,
    selected_icon: Option<App>,
    gui_down: bool,
    gui_alone: bool,
    switch: Option<Switch>,
    serial: Serial,
    actions: [Option<Action>; 4],
    shutting_down: bool,
    dirty: Dirty,
    terminal: Terminal,
    taskmgr: TaskManager,
    security: SecurityCenter,
    about: About,
}

impl Desktop {
    /// A desktop for Kalkan `version`, not started yet.
    #[must_use]
    pub const fn new(version: &'static str) -> Self {
        Self {
            version,
            screen: Rect::EMPTY,
            info: SystemInfo {
                passed: 0,
                failed: 0,
                test_kernel: false,
            },
            pointer: Point::new(0, 0),
            buttons: 0,
            windows: [Window::CLOSED; 4],
            order: [App::Terminal; 4],
            order_len: 0,
            recent: [App::Terminal; 4],
            recent_len: 0,
            focus: None,
            menu: false,
            menu_selected: None,
            hover: Target::None,
            pressed: Target::None,
            grab: Grab::None,
            last_click: None,
            selected_icon: None,
            gui_down: false,
            gui_alone: false,
            switch: None,
            serial: Serial::new(),
            actions: [None; 4],
            shutting_down: false,
            dirty: Dirty::new(),
            terminal: Terminal::new(),
            taskmgr: TaskManager::new(),
            security: SecurityCenter::new(),
            about: About::new(version),
        }
    }

    /// Starts the desktop on a screen of `width` x `height` pixels; the whole
    /// screen is dirty.
    pub fn start(&mut self, width: i32, height: i32, info: SystemInfo, sys: &mut dyn System) {
        self.screen = Rect::new(0, 0, width.max(1), height.max(1));
        self.info = info;
        self.pointer = Point::new(self.screen.w / 2, self.screen.h / 2);
        self.security.load(sys);
        self.hover = self.target_at(self.pointer);
        self.dirty.clear();
        self.damage(self.screen);
    }

    // --- what the outside sees

    /// The screen.
    #[must_use]
    pub const fn screen(&self) -> Rect {
        self.screen
    }

    /// The rectangles that changed since [`Desktop::clear_dirty`].
    #[must_use]
    pub fn dirty(&self) -> &[Rect] {
        self.dirty.rects()
    }

    /// Forgets the dirty rectangles (they have been drawn).
    pub fn clear_dirty(&mut self) {
        self.dirty.clear();
    }

    /// The area windows live in: the screen above the taskbar.
    #[must_use]
    pub fn work(&self) -> Rect {
        Rect::new(0, 0, self.screen.w, (self.screen.h - TASKBAR_H).max(0))
    }

    /// The taskbar.
    #[must_use]
    pub fn taskbar(&self) -> Rect {
        Rect::new(0, self.screen.h - TASKBAR_H, self.screen.w, TASKBAR_H)
    }

    /// What the taskbar draws: its strip and the dock's shadow above it.
    fn taskbar_area(&self) -> Rect {
        let t = self.taskbar();
        Rect::new(t.x, t.y - DOCK_SHADOW, t.w, t.h + DOCK_SHADOW)
    }

    /// The dock: a capsule in the middle of the taskbar that holds the start
    /// button and a button for each app.
    #[must_use]
    pub fn dock(&self) -> Rect {
        let t = self.taskbar();
        let n = App::ALL.len() as i32;
        let w = (2 * DOCK_PAD + TILE + DOCK_SEP + n * TILE + (n - 1) * DOCK_GAP).min(t.w);
        Rect::new(t.x + (t.w - w) / 2, t.y + (t.h - DOCK_H) / 2, w, DOCK_H)
    }

    /// The start button.
    #[must_use]
    pub fn start_button(&self) -> Rect {
        let d = self.dock();
        Rect::new(d.x + DOCK_PAD, d.y + (d.h - TILE) / 2, TILE, TILE)
    }

    /// The pointer's position.
    #[must_use]
    pub const fn pointer(&self) -> Point {
        self.pointer
    }

    /// The window with the focus.
    #[must_use]
    pub const fn focus(&self) -> Option<App> {
        self.focus
    }

    /// `true` if the start menu is open.
    #[must_use]
    pub const fn menu_open(&self) -> bool {
        self.menu
    }

    /// The chosen start menu entry (0 is Terminal), if the menu is open.
    #[must_use]
    pub const fn menu_selected(&self) -> Option<usize> {
        if self.menu { self.menu_selected } else { None }
    }

    /// The outer frame of `app`'s window, if it is open and not minimized.
    #[must_use]
    pub fn window(&self, app: App) -> Option<Rect> {
        let w = self.windows[app.index()];
        (w.open && !w.minimized).then(|| self.frame(app))
    }

    /// `true` if `app`'s window is open (perhaps minimized).
    #[must_use]
    pub fn is_open(&self, app: App) -> bool {
        self.windows[app.index()].open
    }

    /// `true` if `app`'s window is minimized.
    #[must_use]
    pub fn is_minimized(&self, app: App) -> bool {
        self.windows[app.index()].minimized
    }

    /// `true` if `app`'s window is maximized.
    #[must_use]
    pub fn is_maximized(&self, app: App) -> bool {
        self.windows[app.index()].maximized
    }

    /// Open windows, bottom to top.
    #[must_use]
    pub fn order(&self) -> &[App] {
        &self.order[..self.order_len]
    }

    /// The Terminal.
    #[must_use]
    pub const fn terminal(&self) -> &Terminal {
        &self.terminal
    }

    /// The Security Center.
    #[must_use]
    pub const fn security(&self) -> &SecurityCenter {
        &self.security
    }

    /// What is under the pointer.
    #[must_use]
    pub const fn hover(&self) -> Target {
        self.hover
    }

    /// `true` while something waits to be done ([`Desktop::take_action`]).
    #[must_use]
    pub const fn busy(&self) -> bool {
        self.actions[0].is_some()
    }

    /// The next thing to do once the screen shows the state so far.
    pub fn take_action(&mut self) -> Option<Action> {
        let first = self.actions[0];
        self.actions.copy_within(1.., 0);
        self.actions[3] = None;
        first
    }

    // --- layout

    fn frame(&self, app: App) -> Rect {
        let w = self.windows[app.index()];
        if w.maximized { self.work() } else { w.frame }
    }

    fn radius(&self, app: App) -> i32 {
        if self.windows[app.index()].maximized {
            0
        } else {
            WINDOW_RADIUS
        }
    }

    /// The part of a window below its title bar.
    #[must_use]
    pub fn client(&self, app: App) -> Rect {
        let f = self.frame(app);
        Rect::new(f.x + 1, f.y + TITLE_H, f.w - 2, f.h - TITLE_H - 1)
    }

    /// Everything a window's drawing can touch, shadow included.
    fn outer(&self, app: App) -> Rect {
        // The shadow is thrown 8 pixels down.
        let f = self.frame(app);
        Rect::from_edges(
            f.x - SHADOW - 2,
            f.y - SHADOW - 2,
            f.right() + SHADOW + 2,
            f.bottom() + SHADOW + 10,
        )
    }

    /// Title bar button `i` of `app`'s window: 0 minimize, 1 maximize, 2 close.
    #[must_use]
    pub fn title_button(&self, app: App, i: i32) -> Rect {
        let f = self.frame(app);
        Rect::new(f.right() - (3 - i) * BUTTON_W, f.y, BUTTON_W, TITLE_H)
    }

    /// The desktop icon of app `i` (in [`App::ALL`] order).
    #[must_use]
    pub fn icon_cell(&self, i: usize) -> Rect {
        let w = self.work();
        Rect::new(w.x + 10, w.y + 10 + i as i32 * (CELL_H + 4), CELL_W, CELL_H)
    }

    /// The dock's button for `app`: it opens the app, or brings its window
    /// forward (or away, if it is in front already).
    #[must_use]
    pub fn dock_button(&self, app: App) -> Rect {
        let d = self.dock();
        let x = d.x + DOCK_PAD + TILE + DOCK_SEP + app.index() as i32 * (TILE + DOCK_GAP);
        Rect::new(x, d.y + (d.h - TILE) / 2, TILE, TILE)
    }

    fn tray_text(&self) -> Text<40> {
        let total = self.info.passed + self.info.failed;
        Text::format(format_args!("{}/{total} passed", self.info.passed))
    }

    /// The security status: a capsule at the right end of the taskbar.
    #[must_use]
    pub fn tray(&self) -> Rect {
        let t = self.taskbar();
        let w = 14 + 18 + 8 + font::width(self.tray_text().as_str(), Style::Regular) + 16;
        Rect::new(t.right() - 12 - w, t.y + (t.h - TRAY_H) / 2, w, TRAY_H)
    }

    fn menu_rect(&self) -> Rect {
        let d = self.dock();
        let h = MENU_H.min(d.y - 12);
        let w = MENU_W.min(self.screen.w - 12);
        Rect::new(self.screen.center_x() - w / 2, d.y - 12 - h, w, h)
    }

    /// Entry `i` of the start menu (the apps in [`App::ALL`] order, then
    /// "Shut down").
    #[must_use]
    pub fn menu_item(&self, i: usize) -> Rect {
        let m = self.menu_rect();
        if i == SHUT_DOWN {
            Rect::new(m.x + 8, m.bottom() - 8 - 44, m.w - 16, 44)
        } else {
            Rect::new(m.x + 8, m.y + 100 + i as i32 * 56, m.w - 16, 52)
        }
    }

    /// The part of a window nothing below it shows through.
    fn opaque(&self, app: App) -> Rect {
        self.frame(app).inset(0, self.radius(app))
    }

    fn visible(&self) -> impl DoubleEndedIterator<Item = App> + '_ {
        self.order()
            .iter()
            .copied()
            .filter(|&a| !self.windows[a.index()].minimized)
    }

    // --- hit testing

    /// What is at `p`.
    #[must_use]
    pub fn target_at(&self, p: Point) -> Target {
        if self.menu {
            let m = self.menu_rect();
            if m.contains_point(p) {
                return (0..MENU_ITEMS)
                    .find(|&i| self.menu_item(i).contains_point(p))
                    .map_or(Target::Menu, Target::MenuItem);
            }
        }
        if self.start_button().contains_point(p) {
            return Target::Start;
        }
        if self.tray().contains_point(p) {
            return Target::Tray;
        }
        if self.dock().contains_point(p) {
            return App::ALL
                .into_iter()
                .find(|&app| self.dock_button(app).contains_point(p))
                .map_or(Target::Taskbar, Target::Task);
        }
        for app in self.visible().rev() {
            let f = self.frame(app);
            let maximized = self.windows[app.index()].maximized;
            if !maximized {
                let corner = Rect::new(
                    f.right() - GRIP,
                    f.bottom() - GRIP,
                    GRIP + EDGE,
                    GRIP + EDGE,
                );
                if corner.contains_point(p) {
                    return Target::Resize(app, Edge::Corner);
                }
                let right = Rect::new(f.right() - 2, f.y + TITLE_H, EDGE + 2, f.h - TITLE_H);
                if right.contains_point(p) {
                    return Target::Resize(app, Edge::Right);
                }
                let bottom = Rect::new(f.x, f.bottom() - 2, f.w, EDGE + 2);
                if bottom.contains_point(p) {
                    return Target::Resize(app, Edge::Bottom);
                }
            }
            if !f.contains_point(p) {
                continue;
            }
            if p.y < f.y + TITLE_H {
                return match (p.x - (f.right() - 3 * BUTTON_W)) / BUTTON_W {
                    _ if p.x < f.right() - 3 * BUTTON_W => Target::Title(app),
                    0 => Target::Minimize(app),
                    1 => Target::Maximize(app),
                    _ => Target::Close(app),
                };
            }
            let client = self.client(app);
            return Target::Client(app, self.view(app).hit(client, p));
        }
        for (i, app) in App::ALL.into_iter().enumerate() {
            if self.icon_cell(i).contains_point(p) {
                return Target::Icon(app);
            }
        }
        Target::None
    }

    /// The part of the screen that shows `t` (to draw it again).
    fn target_rect(&self, t: Target) -> Rect {
        match t {
            Target::Icon(app) => self.icon_cell(app.index()),
            Target::Start => self.start_button(),
            Target::Task(app) => self.dock_button(app),
            Target::Tray => self.tray(),
            Target::MenuItem(i) => self.menu_item(i),
            Target::Title(app)
            | Target::Minimize(app)
            | Target::Maximize(app)
            | Target::Close(app) => {
                if self.window(app).is_some() {
                    self.frame(app).top_rows(TITLE_H)
                } else {
                    Rect::EMPTY
                }
            }
            Target::Client(app, c) if c != Control::None => {
                if self.window(app).is_some() {
                    self.client(app)
                } else {
                    Rect::EMPTY
                }
            }
            _ => Rect::EMPTY,
        }
    }

    fn view(&self, app: App) -> &dyn View {
        match app {
            App::Terminal => &self.terminal,
            App::TaskManager => &self.taskmgr,
            App::Security => &self.security,
            App::About => &self.about,
        }
    }

    fn view_mut(&mut self, app: App) -> &mut dyn View {
        match app {
            App::Terminal => &mut self.terminal,
            App::TaskManager => &mut self.taskmgr,
            App::Security => &mut self.security,
            App::About => &mut self.about,
        }
    }

    // --- changes

    fn damage(&mut self, r: Rect) {
        self.dirty.add(r, self.screen);
    }

    fn damage_window(&mut self, app: App) {
        if self.window(app).is_some() {
            self.damage(self.outer(app));
        }
    }

    fn damage_client(&mut self, app: App) {
        if self.window(app).is_some() {
            self.damage(self.client(app));
        }
    }

    fn damage_taskbar(&mut self) {
        self.damage(self.taskbar_area());
    }

    fn set_hover(&mut self) {
        let t = self.target_at(self.pointer);
        if t != self.hover {
            self.damage(self.target_rect(self.hover));
            self.damage(self.target_rect(t));
            self.hover = t;
        }
    }

    fn set_pressed(&mut self, t: Target) {
        self.damage(self.target_rect(self.pressed));
        self.damage(self.target_rect(t));
        self.pressed = t;
    }

    fn queue(&mut self, action: Action) {
        match action {
            Action::Attack { n, .. } => {
                self.security.started(n);
                self.damage_client(App::Security);
            }
            Action::Shutdown => {
                self.shutting_down = true;
                self.damage(self.screen);
            }
        }
        if let Some(slot) = self.actions.iter_mut().find(|a| a.is_none()) {
            *slot = Some(action);
        }
    }

    fn apply(&mut self, app: App, effects: Effects, sys: &mut dyn System) {
        if effects.redraw {
            self.damage_client(app);
        }
        if effects.jobs_changed && app != App::TaskManager && self.is_open(App::TaskManager) {
            self.taskmgr.refresh(sys);
            self.damage_client(App::TaskManager);
        }
        if let Some(action) = effects.action {
            self.queue(action);
        }
        if effects.close {
            self.close(app, sys);
        }
    }

    /// Lets `app` react, with a context, then carries out what it asks for.
    fn dispatch(
        &mut self,
        app: App,
        sys: &mut dyn System,
        f: impl FnOnce(&mut dyn View, Rect, &mut Context<'_>),
    ) {
        let client = self.client(app);
        let info = self.info;
        let effects = {
            let mut cx = Context {
                sys: &mut *sys,
                info,
                effects: Effects::default(),
            };
            f(self.view_mut(app), client, &mut cx);
            cx.effects
        };
        self.apply(app, effects, sys);
    }

    fn remove_from_order(&mut self, app: App) {
        if let Some(i) = self.order().iter().position(|&a| a == app) {
            self.order.copy_within(i + 1..self.order_len, i);
            self.order_len -= 1;
        }
    }

    fn forget_recent(&mut self, app: App) {
        if let Some(i) = self.recent[..self.recent_len]
            .iter()
            .position(|&a| a == app)
        {
            self.recent.copy_within(i + 1..self.recent_len, i);
            self.recent_len -= 1;
        }
    }

    /// Puts `app` first (`first`) or last in the Alt+Tab order.
    fn recent_at(&mut self, app: App, first: bool) {
        self.forget_recent(app);
        if first {
            self.recent.copy_within(0..self.recent_len, 1);
            self.recent[0] = app;
        } else {
            self.recent[self.recent_len] = app;
        }
        self.recent_len += 1;
    }

    /// Brings `app`'s window to the top and gives it the focus; logs
    /// `focus <App>` if `log` is set and the focus moved.
    fn raise(&mut self, app: App, sys: &mut dyn System, log: bool) {
        let top = self.order().last() == Some(&app);
        if !top {
            self.remove_from_order(app);
            self.order[self.order_len] = app;
            self.order_len += 1;
            self.damage_window(app);
        }
        // While Alt+Tab goes through the windows, their order stays: the
        // window it ends on goes first when Alt is let go.
        if self.switch.is_none() || !self.recent[..self.recent_len].contains(&app) {
            self.recent_at(app, true);
        }
        if self.focus != Some(app) {
            if let Some(old) = self.focus {
                self.damage_window(old);
            }
            self.focus = Some(app);
            self.damage_window(app);
            self.damage_taskbar();
            if log {
                sys.log(format_args!("focus {}", app.name()));
            }
        }
    }

    /// Gives the focus to the topmost window that shows, if any.
    fn focus_top(&mut self, sys: &mut dyn System) {
        if let Some(old) = self.focus {
            self.damage_window(old);
        }
        self.focus = None;
        if let Some(app) = self.visible().last() {
            self.raise(app, sys, true);
        }
        self.damage_taskbar();
    }

    fn unfocus(&mut self) {
        if let Some(old) = self.focus.take() {
            self.damage_window(old);
            self.damage_taskbar();
        }
    }

    /// Opens `app`'s window, or restores and focuses it if it is open.
    pub fn open(&mut self, app: App, sys: &mut dyn System) {
        let i = app.index();
        if self.windows[i].open {
            // Logged even if it had the focus: the app was asked for.
            self.show(app, sys, false);
            sys.log(format_args!("focus {}", app.name()));
            return;
        }
        self.end_switch();
        let work = self.work();
        let (w, h) = app.default_size();
        let (w, h) = (w.min(work.w), h.min(work.h));
        let k = self.order_len as i32;
        let x = (work.x + 132 + 32 * k).min(work.right() - w).max(work.x);
        let y = (work.y + 28 + 28 * k).min(work.bottom() - h).max(work.y);
        let frame = Rect::new(x, y, w, h);
        self.windows[i] = Window {
            open: true,
            minimized: false,
            maximized: false,
            frame,
        };
        match app {
            App::Terminal => self.terminal.reset(),
            App::TaskManager => self.taskmgr.reset(sys),
            App::Security => {}
            App::About => self.about.refresh(sys),
        }
        sys.log(format_args!(
            "open {} at {},{} size {}x{}",
            app.name(),
            frame.x,
            frame.y,
            frame.w,
            frame.h
        ));
        self.damage_window(app);
        self.damage_taskbar();
        // A new window has the focus without a `focus` line.
        self.raise(app, sys, false);
        self.set_hover();
    }

    /// Restores `app`'s open window if it is minimized and focuses it; logs
    /// `focus <App>` if `log` is set and the focus moved.
    fn show(&mut self, app: App, sys: &mut dyn System, log: bool) {
        let i = app.index();
        if self.windows[i].minimized {
            self.windows[i].minimized = false;
            self.damage_window(app);
        }
        self.raise(app, sys, log);
        self.set_hover();
    }

    /// Closes `app`'s window.
    pub fn close(&mut self, app: App, sys: &mut dyn System) {
        let i = app.index();
        if !self.windows[i].open {
            return;
        }
        self.end_switch();
        self.damage_window(app);
        self.windows[i] = Window::CLOSED;
        self.remove_from_order(app);
        self.forget_recent(app);
        if let Grab::Move { app: a, .. } | Grab::Resize { app: a, .. } | Grab::Thumb { app: a, .. } =
            self.grab
            && a == app
        {
            self.grab = Grab::None;
        }
        self.damage_taskbar();
        sys.log(format_args!("close {}", app.name()));
        if self.focus == Some(app) {
            self.focus = None;
            self.focus_top(sys);
        }
        self.set_hover();
    }

    fn minimize(&mut self, app: App, sys: &mut dyn System) {
        let i = app.index();
        if !self.windows[i].open || self.windows[i].minimized {
            return;
        }
        self.damage_window(app);
        self.windows[i].minimized = true;
        self.recent_at(app, false);
        self.damage_taskbar();
        if self.focus == Some(app) {
            self.focus = None;
            self.focus_top(sys);
        }
        self.set_hover();
    }

    fn toggle_maximize(&mut self, app: App) {
        self.damage_window(app);
        let w = &mut self.windows[app.index()];
        w.maximized = !w.maximized;
        self.damage_window(app);
        self.set_hover();
    }

    /// Where a window dropped at `(x, y)` goes: as near as possible, with its
    /// title bar on the screen above the taskbar.
    fn keep_title_bar(work: Rect, f: Rect, x: i32, y: i32) -> (i32, i32) {
        let x = x.min(work.right() - f.w).max(work.x);
        let y = y.min(work.bottom() - TITLE_H).max(work.y);
        (x, y)
    }

    fn open_menu(&mut self, sys: &mut dyn System) {
        if !self.menu {
            self.menu = true;
            // Terminal is selected when the menu opens.
            self.menu_selected = Some(0);
            self.damage(self.menu_rect().outset(SHADOW + 10));
            self.damage(self.start_button());
            sys.log(format_args!("menu open"));
            self.set_hover();
        }
    }

    fn close_menu(&mut self, sys: &mut dyn System) {
        if self.menu {
            self.menu = false;
            self.damage(self.menu_rect().outset(SHADOW + 10));
            self.damage(self.start_button());
            sys.log(format_args!("menu close"));
            self.set_hover();
        }
    }

    fn toggle_menu(&mut self, sys: &mut dyn System) {
        if self.menu {
            self.close_menu(sys);
        } else {
            self.open_menu(sys);
        }
    }

    /// Carries out start menu entry `i`.
    fn activate(&mut self, i: usize, sys: &mut dyn System) {
        self.close_menu(sys);
        if let Some(&app) = App::ALL.get(i) {
            self.open(app, sys);
        } else if i == SHUT_DOWN {
            self.queue(Action::Shutdown);
        }
    }

    /// Ends an Alt+Tab session: the window it ended on goes first.
    fn end_switch(&mut self) {
        if self.switch.take().is_some()
            && let Some(app) = self.focus
        {
            self.recent_at(app, true);
        }
    }

    /// Alt+Tab: switches to the window that had the focus before (with Alt
    /// held, each further Tab goes one window further back).
    fn switch(&mut self, back: bool, sys: &mut dyn System) {
        let mut s = match self.switch {
            Some(s) => s,
            None => {
                let mut s = Switch {
                    apps: self.recent,
                    len: self.recent_len,
                    index: 0,
                };
                // Without a focused window, the first Tab goes to the window
                // that had the focus last.
                if s.len > 0 && self.focus != Some(s.apps[0]) {
                    s.index = s.len - 1;
                }
                s
            }
        };
        if s.len == 0 {
            return;
        }
        s.index = if back {
            (s.index + s.len - 1) % s.len
        } else {
            (s.index + 1) % s.len
        };
        self.switch = Some(s);
        self.show(s.apps[s.index], sys, true);
    }

    // --- input

    /// Handles one input event.
    pub fn event(&mut self, e: Event, sys: &mut dyn System) {
        if self.shutting_down {
            return;
        }
        match e {
            Event::Key {
                code,
                pressed,
                ch,
                modifiers,
            } => self.key_event(code, pressed, ch, modifiers, sys),
            Event::Mouse { dx, dy, buttons } => {
                self.mouse(i32::from(dx), i32::from(dy), buttons, sys)
            }
        }
    }

    /// Called when no more input is waiting.
    pub fn input_done(&mut self, sys: &mut dyn System) {
        if let Some(k) = self.serial.flush() {
            self.press(Press::plain(k), sys);
        }
    }

    fn key_event(&mut self, code: u8, pressed: bool, ch: u8, modifiers: u8, sys: &mut dyn System) {
        if code == key::SERIAL {
            if pressed {
                for k in self.serial.feed(ch).into_iter().flatten() {
                    self.press(Press::plain(k), sys);
                }
            }
            return;
        }
        if code == key::LEFT_GUI || code == key::RIGHT_GUI {
            if pressed {
                if !self.gui_down {
                    self.gui_down = true;
                    self.gui_alone = true;
                }
            } else {
                let alone = self.gui_down && self.gui_alone;
                self.gui_down = false;
                self.gui_alone = false;
                if alone {
                    self.toggle_menu(sys);
                }
            }
            return;
        }
        if !pressed {
            if code == key::LEFT_ALT || code == key::RIGHT_ALT {
                self.end_switch();
            }
            return;
        }
        let is_modifier = matches!(
            code,
            key::LEFT_CTRL
                | key::RIGHT_CTRL
                | key::LEFT_ALT
                | key::RIGHT_ALT
                | key::LEFT_SHIFT
                | key::RIGHT_SHIFT
                | key::CAPS_LOCK
        );
        if is_modifier {
            return;
        }
        self.gui_alone = false;
        if modifiers & modifier::ALT == 0 {
            self.end_switch();
        }
        // Ctrl+Alt+T, whatever the keyboard layout makes of the letter.
        let ctrl_alt = modifier::CTRL | modifier::ALT;
        if modifiers & ctrl_alt == ctrl_alt && code == 0x14 {
            self.close_menu(sys);
            self.open(App::Terminal, sys);
            return;
        }
        self.press(
            Press {
                key: input::translate(code, ch),
                modifiers,
            },
            sys,
        );
    }

    /// Handles a key press.
    pub fn press(&mut self, p: Press, sys: &mut dyn System) {
        self.last_click = None;
        if p.key == Key::Other {
            return;
        }
        if p.ctrl() && p.key == Key::Escape {
            self.toggle_menu(sys);
            return;
        }
        if p.alt() && p.key == Key::Tab {
            self.close_menu(sys);
            self.switch(p.shift(), sys);
            return;
        }
        if p.alt() && p.key == Key::F4 {
            if self.menu {
                self.close_menu(sys);
            } else if let Some(app) = self.focus {
                self.close(app, sys);
            }
            return;
        }
        if p.ctrl() && p.alt() && matches!(p.key, Key::Char(b't' | b'T')) {
            self.close_menu(sys);
            self.open(App::Terminal, sys);
            return;
        }
        if self.menu {
            self.menu_key(p.key, sys);
        } else if let Some(app) = self.focus {
            self.dispatch(app, sys, |view, client, cx| view.key(client, p, cx));
        } else {
            self.desktop_key(p.key, sys);
        }
    }

    fn menu_key(&mut self, k: Key, sys: &mut dyn System) {
        let old = self.menu_selected;
        let new = match k {
            Key::Up => Some(old.map_or(MENU_ITEMS - 1, |i| (i + MENU_ITEMS - 1) % MENU_ITEMS)),
            Key::Down | Key::Tab => Some(old.map_or(0, |i| (i + 1) % MENU_ITEMS)),
            Key::Home => Some(0),
            Key::End => Some(MENU_ITEMS - 1),
            Key::Enter => {
                if let Some(i) = old {
                    self.activate(i, sys);
                }
                return;
            }
            Key::Escape => {
                self.close_menu(sys);
                return;
            }
            _ => return,
        };
        self.select_menu(new);
    }

    /// Selects start menu entry `i`.
    fn select_menu(&mut self, i: Option<usize>) {
        if i == self.menu_selected {
            return;
        }
        if let Some(old) = self.menu_selected {
            self.damage(self.menu_item(old));
        }
        if let Some(new) = i {
            self.damage(self.menu_item(new));
        }
        self.menu_selected = i;
    }

    fn desktop_key(&mut self, k: Key, sys: &mut dyn System) {
        let n = App::ALL.len();
        let old = self.selected_icon.map(App::index);
        let new = match k {
            Key::Up => old.map_or(n - 1, |i| i.saturating_sub(1)),
            Key::Down | Key::Tab => old.map_or(0, |i| (i + 1).min(n - 1)),
            Key::Home => 0,
            Key::End => n - 1,
            Key::Enter => {
                if let Some(app) = self.selected_icon {
                    self.open(app, sys);
                }
                return;
            }
            _ => return,
        };
        self.select_icon(Some(App::ALL[new]));
    }

    fn select_icon(&mut self, app: Option<App>) {
        if self.selected_icon != app {
            if let Some(old) = self.selected_icon {
                self.damage(self.icon_cell(old.index()));
            }
            if let Some(new) = app {
                self.damage(self.icon_cell(new.index()));
            }
            self.selected_icon = app;
        }
    }

    fn mouse(&mut self, dx: i32, dy: i32, buttons: u8, sys: &mut dyn System) {
        if dx != 0 || dy != 0 {
            let old = self.pointer;
            let x = old.x.saturating_add(dx).clamp(0, self.screen.w - 1);
            let y = old.y.saturating_add(dy).clamp(0, self.screen.h - 1);
            let new = Point::new(x, y);
            if new != old {
                self.damage(icons::pointer_rect(old.x, old.y));
                self.damage(icons::pointer_rect(x, y));
                self.pointer = new;
                self.moved();
            }
        }
        let left = buttons & button::LEFT != 0;
        let was = self.buttons & button::LEFT != 0;
        self.buttons = buttons;
        if left && !was {
            self.gui_alone = false;
            self.left_down(sys);
        } else if !left && was {
            self.left_up(sys);
        }
    }

    fn moved(&mut self) {
        let p = self.pointer;
        if let Some((_, at)) = self.last_click
            && ((p.x - at.x).abs() > DOUBLE_CLICK_SLOP || (p.y - at.y).abs() > DOUBLE_CLICK_SLOP)
        {
            self.last_click = None;
        }
        match self.grab {
            Grab::None => {}
            Grab::Move { app, dx, dy, .. } => {
                let i = app.index();
                let work = self.work();
                if self.windows[i].maximized {
                    // Dragging a maximized window restores it under the pointer.
                    self.damage_window(app);
                    self.windows[i].maximized = false;
                    let f = self.windows[i].frame;
                    let (x, _) = Self::keep_title_bar(work, f, p.x - f.w / 2, work.y);
                    self.windows[i].frame = f.at(x, work.y);
                    self.grab = Grab::Move {
                        app,
                        dx: p.x - x,
                        dy: p.y - work.y,
                        moved: true,
                    };
                    self.damage_window(app);
                    return;
                }
                let f = self.windows[i].frame;
                let (x, y) = Self::keep_title_bar(work, f, p.x - dx, p.y - dy);
                if (x, y) != (f.x, f.y) {
                    self.damage_window(app);
                    self.windows[i].frame = f.at(x, y);
                    self.damage_window(app);
                }
                self.grab = Grab::Move {
                    app,
                    dx,
                    dy,
                    moved: true,
                };
            }
            Grab::Resize {
                app,
                edge,
                from,
                start,
            } => {
                let work = self.work();
                let (min_w, min_h) = app.min_size();
                let mut w = start.w;
                let mut h = start.h;
                if edge != Edge::Bottom {
                    w = (start.w + p.x - from.x)
                        .clamp(min_w.min(work.w), (work.right() - start.x).max(min_w));
                }
                if edge != Edge::Right {
                    h = (start.h + p.y - from.y)
                        .clamp(min_h.min(work.h), (work.bottom() - start.y).max(min_h));
                }
                let i = app.index();
                let f = self.windows[i].frame;
                if (w, h) != (f.w, f.h) {
                    self.damage_window(app);
                    self.windows[i].frame = Rect::new(f.x, f.y, w, h);
                    self.damage_window(app);
                }
            }
            Grab::Thumb { app, dy } => {
                let client = self.client(app);
                if let Some(s) = self.view(app).scroll(client) {
                    let first = s.first_at(p.y - dy);
                    if first != s.first {
                        self.view_mut(app).scroll_to(client, first);
                        self.damage_client(app);
                    }
                }
            }
        }
        self.set_hover();
        // In the start menu the pointer chooses, like the arrow keys (only
        // when it moves: the menu opens with Terminal chosen).
        if self.menu
            && let Target::MenuItem(i) = self.hover
        {
            self.select_menu(Some(i));
        }
    }

    fn left_down(&mut self, sys: &mut dyn System) {
        self.end_switch();
        let t = self.target_at(self.pointer);
        if self.menu && !matches!(t, Target::Menu | Target::MenuItem(_) | Target::Start) {
            self.close_menu(sys);
        }
        // The menu may have covered something else.
        let t = self.target_at(self.pointer);
        let double = self.last_click.is_some_and(|(last, _)| last == t);
        self.last_click = if double {
            None
        } else {
            Some((t, self.pointer))
        };
        self.set_pressed(t);
        match t {
            Target::None => {
                self.select_icon(None);
                self.unfocus();
            }
            Target::Icon(app) => {
                self.select_icon(Some(app));
                self.unfocus();
                if double {
                    self.open(app, sys);
                }
            }
            Target::Start => self.toggle_menu(sys),
            Target::Task(app) => {
                let i = app.index();
                if !self.windows[i].open || self.windows[i].minimized {
                    self.open(app, sys);
                } else if self.focus == Some(app) {
                    self.minimize(app, sys);
                } else {
                    self.raise(app, sys, true);
                }
            }
            Target::Tray => self.open(App::Security, sys),
            Target::Title(app) => {
                self.raise(app, sys, true);
                if double {
                    self.toggle_maximize(app);
                } else {
                    let f = self.frame(app);
                    self.grab = Grab::Move {
                        app,
                        dx: self.pointer.x - f.x,
                        dy: self.pointer.y - f.y,
                        moved: false,
                    };
                }
            }
            Target::Resize(app, edge) => {
                self.raise(app, sys, true);
                self.grab = Grab::Resize {
                    app,
                    edge,
                    from: self.pointer,
                    start: self.frame(app),
                };
            }
            Target::Client(app, control) => {
                self.raise(app, sys, true);
                if control == Control::Thumb
                    && let Some(s) = self.view(app).scroll(self.client(app))
                {
                    self.grab = Grab::Thumb {
                        app,
                        dy: self.pointer.y - s.thumb().y,
                    };
                }
                self.dispatch(app, sys, |view, client, cx| view.press(client, control, cx));
            }
            Target::MenuItem(i) => self.select_menu(Some(i)),
            Target::Minimize(_)
            | Target::Maximize(_)
            | Target::Close(_)
            | Target::Menu
            | Target::Taskbar => {}
        }
    }

    fn left_up(&mut self, sys: &mut dyn System) {
        let pressed = self.pressed;
        self.set_pressed(Target::None);
        match self.grab {
            Grab::Move {
                app, moved: true, ..
            } => {
                let f = self.frame(app);
                sys.log(format_args!("move {} to {},{}", app.name(), f.x, f.y));
            }
            Grab::Resize { app, .. } => self.damage_window(app),
            _ => {}
        }
        self.grab = Grab::None;
        let now = self.target_at(self.pointer);
        if now != pressed {
            self.set_hover();
            return;
        }
        match pressed {
            Target::Minimize(app) => self.minimize(app, sys),
            Target::Maximize(app) => self.toggle_maximize(app),
            Target::Close(app) => self.close(app, sys),
            Target::MenuItem(i) => self.activate(i, sys),
            Target::Client(app, control) if control != Control::None => {
                self.dispatch(app, sys, |view, client, cx| view.click(client, control, cx));
            }
            _ => {}
        }
        self.set_hover();
    }

    // --- long work

    /// Does `action` (after the screen shows that it is about to happen).
    pub fn perform(&mut self, action: Action, sys: &mut dyn System) {
        match action {
            Action::Attack { n, terminal } => {
                let result = sys.attack(n);
                match result {
                    Ok(ending) => sys.log(format_args!("attack {n}: {ending}")),
                    Err(e) => sys.log(format_args!(
                        "error: attack {n} could not run: {}",
                        e.name()
                    )),
                }
                if terminal {
                    let info = self.info;
                    let mut cx = Context {
                        sys: &mut *sys,
                        info,
                        effects: Effects::default(),
                    };
                    self.terminal.attack_done(n, result, &mut cx);
                    self.damage_client(App::Terminal);
                }
                let next = self.security.finished(n, result, self.info);
                self.damage_client(App::Security);
                if self.is_open(App::TaskManager) {
                    self.taskmgr.refresh(sys);
                    self.damage_client(App::TaskManager);
                }
                if let Some(next) = next {
                    self.queue(next);
                }
            }
            Action::Shutdown => {
                sys.log(format_args!("shutdown"));
                if let Err(e) = sys.shutdown() {
                    sys.log(format_args!("error: shutdown refused: {}", e.name()));
                    self.shutting_down = false;
                    self.damage(self.screen);
                }
            }
        }
    }

    // --- drawing

    /// Draws everything inside the canvas's clip.
    pub fn render(&self, cv: &mut Canvas<'_>) {
        let clip = cv.clip();
        if clip.is_empty() {
            return;
        }
        // Start from the topmost window that hides everything below it.
        let mut shown = [App::Terminal; 4];
        let mut n = 0;
        for app in self.visible() {
            shown[n] = app;
            n += 1;
        }
        let first = (0..n)
            .rev()
            .find(|&i| self.opaque(shown[i]).contains_rect(clip));
        if first.is_none() {
            wallpaper::draw(cv, self.screen);
            self.draw_icons(cv);
        }
        for &app in &shown[first.unwrap_or(0)..n] {
            if self.outer(app).intersects(clip) {
                self.draw_window(cv, app);
            }
        }
        if self.taskbar_area().intersects(clip) {
            self.draw_taskbar(cv);
        }
        if self.menu && self.menu_rect().outset(SHADOW + 10).intersects(clip) {
            self.draw_menu(cv);
        }
        if self.shutting_down {
            self.draw_shutdown(cv);
        }
        icons::pointer(cv, self.pointer.x, self.pointer.y);
    }

    fn draw_icons(&self, cv: &mut Canvas<'_>) {
        for (i, app) in App::ALL.into_iter().enumerate() {
            let cell = self.icon_cell(i);
            if !cell.intersects(cv.clip()) {
                continue;
            }
            let selected = self.selected_icon == Some(app);
            let hover = self.hover == Target::Icon(app);
            if selected {
                cv.round_rect(cell, 10, theme::BLUE, 46);
                cv.round_frame(cell, 10, theme::BLUE, 120);
            } else if hover {
                cv.round_rect(cell, 10, theme::WHITE, 20);
                cv.round_frame(cell, 10, theme::WHITE, 30);
            }
            let s = 48;
            icons::draw(
                cv,
                app.icon(),
                Rect::new(cell.x + (cell.w - s) / 2, cell.y + 7, s, s),
            );
            // The name, on up to two lines, with a soft shadow.
            let name = app.name();
            let max = cell.w - 8;
            let (one, two) = match name.split_once(' ') {
                Some((a, b)) if font::width(name, Style::Regular) > max => (a, b),
                _ => (name, ""),
            };
            for (k, line) in [one, two].into_iter().enumerate() {
                if line.is_empty() {
                    continue;
                }
                let w = font::width(line, Style::Regular);
                let x = cell.x + (cell.w - w) / 2;
                let y = cell.y + 60 + k as i32 * 15;
                font::draw(cv, x, y + 1, line, 0x03050c, Style::Regular);
                font::draw(cv, x, y, line, theme::TEXT_BRIGHT, Style::Regular);
            }
        }
    }

    fn draw_window(&self, cv: &mut Canvas<'_>, app: App) {
        let f = self.frame(app);
        let radius = self.radius(app);
        let focused = self.focus == Some(app);
        if radius > 0 {
            cv.drop_shadow(f, 8, radius, SHADOW, if focused { 150 } else { 96 });
        }
        let view = self.view(app);
        cv.round_rect(f, radius, view.bottom(), 255);
        // The title bar, lit from above.
        let bar = f.top_rows(TITLE_H);
        let (lit, dim) = if focused {
            (0x1d2644, 0x151c32)
        } else {
            (0x131a2b, 0x0f1526)
        };
        {
            let mut t = cv.region(bar);
            t.round_paint(
                Rect::new(f.x, f.y, f.w, TITLE_H + radius + 1),
                radius,
                (lit, 255),
                (dim, 255),
            );
            t.blend(
                Rect::new(f.x + 1, f.y + TITLE_H - 1, f.w - 2, 1),
                theme::BLACK,
                80,
            );
        }
        let text_color = if focused {
            theme::TEXT_BRIGHT
        } else {
            theme::TEXT_DIM
        };
        icons::draw(cv, app.icon(), Rect::new(f.x + 12, f.y + 7, 18, 18));
        let buttons_x = f.right() - 3 * BUTTON_W;
        font::draw_fitted(
            cv,
            f.x + 38,
            f.y + (TITLE_H - font::CELL_H) / 2,
            app.name(),
            buttons_x - f.x - 46,
            text_color,
            Style::Bold,
        );
        for i in 0..3 {
            self.draw_title_button(cv, app, i, focused, radius);
        }
        // The app, clipped so that the bottom corners stay round.
        let client = self.client(app);
        let ui = Ui {
            focused,
            hover: match self.hover {
                Target::Client(a, c) if a == app => c,
                _ => Control::None,
            },
            pressed: match self.pressed {
                Target::Client(a, c) if a == app => c,
                _ => Control::None,
            },
            info: self.info,
        };
        let r = radius.min(client.h);
        let body = Rect::new(client.x, client.y, client.w, client.h - r);
        let corner_band = Rect::new(client.x + r, client.bottom() - r, client.w - 2 * r, r);
        for part in [body, corner_band] {
            if part.intersects(cv.clip()) {
                let mut c = cv.region(part);
                view.render(&mut c, client, &ui);
            }
        }
        // A hairline of light around it all.
        if radius > 0 {
            cv.round_frame(f, radius, theme::WHITE, if focused { 56 } else { 26 });
        }
    }

    fn draw_title_button(&self, cv: &mut Canvas<'_>, app: App, i: i32, focused: bool, radius: i32) {
        let r = self.title_button(app, i);
        if !r.intersects(cv.clip()) {
            return;
        }
        let target = match i {
            0 => Target::Minimize(app),
            1 => Target::Maximize(app),
            _ => Target::Close(app),
        };
        let hover = self.hover == target;
        let pressed = self.pressed == target && hover;
        let bg: Option<(Color, u8)> = match (i, hover, pressed) {
            (2, true, true) => Some((0xb52a3f, 255)),
            (2, true, false) => Some((theme::CLOSE_HOVER, 255)),
            (_, true, true) => Some((theme::WHITE, 14)),
            (_, true, false) => Some((theme::WHITE, 26)),
            _ => None,
        };
        if let Some((bg, a)) = bg {
            let mut c = cv.region(r);
            if i == 2 {
                // Follow the window's round top right corner.
                c.round_rect(
                    Rect::new(r.x - radius, r.y, r.w + radius, r.h + radius),
                    radius,
                    bg,
                    a,
                );
            } else {
                c.blend(r, bg, a);
            }
        }
        let color = if i == 2 && hover {
            theme::WHITE
        } else if focused {
            theme::TEXT
        } else {
            theme::TEXT_FAINT
        };
        let (cx, cy) = (r.x + r.w / 2, r.y + r.h / 2);
        let one = crate::sdf::ONE;
        let px = crate::sdf::px;
        match i {
            0 => cv.fill(Rect::new(cx - 5, cy, 10, 1), color),
            1 => {
                if self.windows[app.index()].maximized {
                    cv.round_frame(Rect::new(cx - 5, cy - 3, 8, 8), 2, color, 255);
                    cv.fill(Rect::new(cx - 2, cy - 5, 6, 1), color);
                    cv.fill(Rect::new(cx + 4, cy - 5, 1, 6), color);
                } else {
                    cv.round_frame(Rect::new(cx - 5, cy - 5, 10, 10), 2, color, 255);
                }
            }
            _ => {
                let w = one + one / 8;
                cv.line(
                    (px(cx - 5), px(cy - 5)),
                    (px(cx + 5), px(cy + 5)),
                    w,
                    color,
                    255,
                );
                cv.line(
                    (px(cx + 5), px(cy - 5)),
                    (px(cx - 5), px(cy + 5)),
                    w,
                    color,
                    255,
                );
            }
        }
    }

    fn draw_taskbar(&self, cv: &mut Canvas<'_>) {
        let clip = cv.clip();
        let dock = self.dock();
        if dock.outset(DOCK_SHADOW + GLASS_DROP).intersects(clip) {
            glass(cv, dock, 16, DOCK_SHADOW);
            // The start button.
            let s = self.start_button();
            let start = if self.menu {
                Some((theme::BLUE, 60))
            } else if self.pressed == Target::Start {
                Some((theme::WHITE, 14))
            } else if self.hover == Target::Start {
                Some((theme::WHITE, 26))
            } else {
                None
            };
            if let Some((c, a)) = start {
                cv.round_rect(s, 12, c, a);
            }
            icons::draw(cv, Icon::Kalkan, Rect::new(s.x + 7, s.y + 7, 26, 26));
            cv.blend(
                Rect::new(s.right() + DOCK_SEP / 2 - 1, dock.y + 13, 1, DOCK_H - 26),
                theme::WHITE,
                40,
            );
            // A button for each app, with a mark under it while it runs.
            for app in App::ALL {
                let r = self.dock_button(app);
                let w = self.windows[app.index()];
                let focused = w.open && !w.minimized && self.focus == Some(app);
                let target = Target::Task(app);
                if self.pressed == target && self.hover == target {
                    cv.round_rect(r, 12, theme::WHITE, 12);
                } else if focused {
                    cv.round_rect(r, 12, theme::WHITE, 24);
                } else if self.hover == target {
                    cv.round_rect(r, 12, theme::WHITE, 18);
                }
                icons::draw(cv, app.icon(), Rect::new(r.x + 6, r.y + 4, 28, 28));
                if w.open {
                    let (mark, color, a) = if focused {
                        (16, theme::BLUE, 255)
                    } else if w.minimized {
                        (4, theme::TEXT_FAINT, 200)
                    } else {
                        (5, theme::TEXT_DIM, 255)
                    };
                    cv.round_rect(
                        Rect::new(r.x + (r.w - mark) / 2, r.bottom() - 5, mark, 3),
                        1,
                        color,
                        a,
                    );
                }
            }
        }
        // The security status.
        let tray = self.tray();
        if tray.outset(DOCK_SHADOW + GLASS_DROP).intersects(clip) {
            glass(cv, tray, 12, DOCK_SHADOW);
            if self.hover == Target::Tray {
                cv.round_rect(tray, 12, theme::WHITE, 18);
            }
            let ok = self.info.failed == 0 && self.info.passed > 0;
            let icon = if ok { Icon::ShieldOk } else { Icon::ShieldFail };
            icons::draw(cv, icon, Rect::new(tray.x + 14, tray.y + 9, 18, 18));
            let color = if ok { theme::GREEN } else { theme::RED };
            font::draw(
                cv,
                tray.x + 40,
                tray.y + (tray.h - font::CELL_H) / 2,
                self.tray_text().as_str(),
                color,
                Style::Regular,
            );
        }
    }

    fn draw_menu(&self, cv: &mut Canvas<'_>) {
        let m = self.menu_rect();
        cv.drop_shadow(m, 8, 18, SHADOW, 170);
        cv.round_rect(m, 18, theme::GLASS, 246);
        cv.round_paint(m, 18, (theme::WHITE, 16), (theme::WHITE, 3));
        cv.round_frame(m, 18, theme::WHITE, 46);
        // On a small screen the menu is cut short.
        let cv = &mut cv.region(m.inset(1, 1));
        // The header: who we are.
        icons::draw(cv, Icon::Kalkan, Rect::new(m.x + 22, m.y + 20, 38, 38));
        font::draw(
            cv,
            m.x + 74,
            m.y + 22,
            "Kalkan",
            theme::TEXT_BRIGHT,
            Style::Bold,
        );
        let version = Text::<48>::format(format_args!("version {}", self.version));
        font::draw(
            cv,
            m.x + 74,
            m.y + 41,
            version.as_str(),
            theme::TEXT_DIM,
            Style::Regular,
        );
        cv.blend(Rect::new(m.x + 20, m.y + 72, m.w - 40, 1), theme::WHITE, 24);
        font::draw(
            cv,
            m.x + 22,
            m.y + 78,
            "Apps",
            theme::TEXT_FAINT,
            Style::Regular,
        );
        for i in 0..MENU_ITEMS {
            let r = self.menu_item(i);
            if !r.intersects(cv.clip()) {
                continue;
            }
            let selected = self.menu_selected == Some(i);
            let pressed = self.pressed == Target::MenuItem(i);
            if selected {
                if i == SHUT_DOWN {
                    cv.round_rect(r, 10, theme::RED_STRONG, if pressed { 90 } else { 64 });
                } else {
                    cv.round_rect(r, 10, theme::WHITE, if pressed { 14 } else { 24 });
                    cv.round_rect(
                        Rect::new(r.x + 2, r.y + 14, 3, r.h - 28),
                        1,
                        theme::BLUE,
                        255,
                    );
                }
            }
            if let Some(&app) = App::ALL.get(i) {
                icons::draw(cv, app.icon(), Rect::new(r.x + 14, r.y + 8, 36, 36));
                font::draw(
                    cv,
                    r.x + 62,
                    r.y + 9,
                    app.name(),
                    theme::TEXT_BRIGHT,
                    Style::Bold,
                );
                font::draw_fitted(
                    cv,
                    r.x + 62,
                    r.y + 28,
                    describe(app),
                    r.w - 70,
                    theme::TEXT_DIM,
                    Style::Regular,
                );
            } else {
                icons::draw(cv, Icon::Power, Rect::new(r.x + 17, r.y + 10, 24, 24));
                font::draw(
                    cv,
                    r.x + 62,
                    r.y + 14,
                    "Shut down",
                    theme::TEXT_BRIGHT,
                    Style::Bold,
                );
            }
        }
        let sep = self.menu_item(SHUT_DOWN).y - 8;
        cv.blend(Rect::new(m.x + 20, sep, m.w - 40, 1), theme::WHITE, 24);
    }

    fn draw_shutdown(&self, cv: &mut Canvas<'_>) {
        cv.blend(self.screen, 0x02040a, 190);
        let card = Rect::new(
            self.screen.center_x() - 180,
            self.screen.center_y() - 64,
            360,
            128,
        );
        if card.outset(SHADOW + GLASS_DROP).intersects(cv.clip()) {
            glass(cv, card, 18, SHADOW);
            icons::draw(
                cv,
                Icon::Kalkan,
                Rect::new(card.x + 30, card.y + 34, 60, 60),
            );
            font::draw(
                cv,
                card.x + 112,
                card.y + 42,
                "Shutting down ...",
                theme::TEXT_BRIGHT,
                Style::Bold,
            );
            font::draw(
                cv,
                card.x + 112,
                card.y + 66,
                "Stopping every process",
                theme::TEXT_DIM,
                Style::Regular,
            );
        }
    }
}

/// How far below a panel of glass its shadow is thrown.
const GLASS_DROP: i32 = 4;

/// A panel of glass: a deep tint over what is behind it, lit from above, with
/// a hairline of light around it and a soft shadow `blur` pixels wide.
fn glass(cv: &mut Canvas<'_>, r: Rect, radius: i32, blur: i32) {
    cv.drop_shadow(r, GLASS_DROP, radius, blur, 120);
    cv.round_rect(r, radius, theme::GLASS, 218);
    cv.round_paint(r, radius, (theme::WHITE, 22), (theme::WHITE, 4));
    cv.round_frame(r, radius, theme::WHITE, 42);
}
