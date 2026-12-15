//! Colours and metrics of the desktop: Kalkan's dark palette (the kernel
//! console's colours) and the sizes every part of the desktop agrees on.

/// A colour as `0x00RRGGBB`.
pub type Color = u32;

/// Builds a colour from its channels.
#[must_use]
pub const fn rgb(r: u8, g: u8, b: u8) -> Color {
    (r as u32) << 16 | (g as u32) << 8 | b as u32
}

/// The red channel.
#[must_use]
pub const fn red(c: Color) -> u32 {
    (c >> 16) & 0xff
}

/// The green channel.
#[must_use]
pub const fn green(c: Color) -> u32 {
    (c >> 8) & 0xff
}

/// The blue channel.
#[must_use]
pub const fn blue(c: Color) -> u32 {
    c & 0xff
}

/// `src` over `dst` with opacity `a` (0 = only `dst`, 256 = only `src`).
#[inline]
#[must_use]
pub const fn blend(dst: Color, src: Color, a: u32) -> Color {
    let a = if a > 256 { 256 } else { a };
    let na = 256 - a;
    let rb = (((src & 0x00ff_00ff) * a + (dst & 0x00ff_00ff) * na) >> 8) & 0x00ff_00ff;
    let g = (((src & 0x0000_ff00) * a + (dst & 0x0000_ff00) * na) >> 8) & 0x0000_ff00;
    rb | g
}

/// Converts an 8-bit opacity (0..=255) to the 0..=256 scale of [`blend`].
#[inline]
#[must_use]
pub const fn alpha(a: u8) -> u32 {
    a as u32 + (a as u32 >> 7)
}

/// The colour `t`/256 of the way from `a` to `b`.
#[must_use]
pub const fn mix(a: Color, b: Color, t: u32) -> Color {
    blend(a, b, t)
}

// --- the palette (the kernel console's colours and their neighbours)

/// Deepest background.
pub const BG: Color = 0x0d1117;
/// Raised surfaces: windows, menus.
pub const SURFACE: Color = 0x161b22;
/// Controls on a surface.
pub const CONTROL: Color = 0x21262d;
/// A control under the pointer.
pub const CONTROL_HOVER: Color = 0x30363d;
/// A control being pressed.
pub const CONTROL_DOWN: Color = 0x282e36;
/// Hairlines and borders.
pub const BORDER: Color = 0x30363d;
/// Subtle separators.
pub const SEPARATOR: Color = 0x21262d;
/// Body text.
pub const TEXT: Color = 0xc9d1d9;
/// Secondary text.
pub const TEXT_DIM: Color = 0x8b949e;
/// Disabled text, faint labels.
pub const TEXT_FAINT: Color = 0x6e7681;
/// Headings and text on accent colours.
pub const TEXT_BRIGHT: Color = 0xf0f6fc;
/// The accent: links, selection, focus.
pub const BLUE: Color = 0x58a6ff;
/// A deeper accent for filled controls.
pub const BLUE_STRONG: Color = 0x1f6feb;
/// Success.
pub const GREEN: Color = 0x3fb950;
/// A deeper success colour for filled shapes.
pub const GREEN_STRONG: Color = 0x238636;
/// Failure.
pub const RED: Color = 0xff7b72;
/// A deeper failure colour for filled shapes.
pub const RED_STRONG: Color = 0xda3633;
/// Warnings and work in progress.
pub const YELLOW: Color = 0xd29922;
/// Black (outlines, shadows).
pub const BLACK: Color = 0x000000;
/// White.
pub const WHITE: Color = 0xffffff;

/// Title bar of the focused window.
pub const TITLE_FOCUSED: Color = 0x1c2129;
/// Title bar of other windows.
pub const TITLE_UNFOCUSED: Color = 0x13171d;
/// The close button under the pointer.
pub const CLOSE_HOVER: Color = 0xc42b1c;
/// The terminal's background.
pub const TERMINAL_BG: Color = 0x0a0d12;

// --- metrics

/// Height of a window's title bar (the top rows of its frame).
pub const TITLE_H: i32 = 28;
/// Width of a title bar button.
pub const BUTTON_W: i32 = 44;
/// Corner radius of windows.
pub const WINDOW_RADIUS: i32 = 8;
/// Width of the soft shadow around windows and menus.
pub const SHADOW: i32 = 16;
/// Height of the taskbar.
pub const TASKBAR_H: i32 = 40;
/// Side of the area at a window's bottom right corner that resizes it.
pub const GRIP: i32 = 14;
/// Line height of text.
pub const LINE_H: i32 = 16;
