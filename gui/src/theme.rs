//! Colours and metrics of the desktop: Kalkan's palette, a midnight indigo
//! with a blue-to-violet accent, and the sizes every part of the desktop agrees on.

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

// --- the palette: midnight indigo, lit from above by a blue-to-violet accent

/// Deepest background.
pub const BG: Color = 0x080c18;
/// Raised surfaces: windows, menus.
pub const SURFACE: Color = 0x0f1525;
/// Cards on a surface.
pub const CARD: Color = 0x141b2f;
/// Controls on a surface.
pub const CONTROL: Color = 0x1a2238;
/// A control under the pointer.
pub const CONTROL_HOVER: Color = 0x253050;
/// A control being pressed.
pub const CONTROL_DOWN: Color = 0x1f2842;
/// Hairlines and borders.
pub const BORDER: Color = 0x2a3453;
/// Subtle separators.
pub const SEPARATOR: Color = 0x1a2238;
/// Body text.
pub const TEXT: Color = 0xd3d9ea;
/// Secondary text.
pub const TEXT_DIM: Color = 0x8d97b4;
/// Disabled text, faint labels.
pub const TEXT_FAINT: Color = 0x5e698a;
/// Headings and text on accent colours.
pub const TEXT_BRIGHT: Color = 0xf5f7fd;
/// The accent: links, selection, focus.
pub const BLUE: Color = 0x7ea6ff;
/// A deeper accent for filled controls.
pub const BLUE_STRONG: Color = 0x4d79f6;
/// The accent's violet end.
pub const VIOLET: Color = 0x9a7dff;
/// A deeper violet.
pub const VIOLET_STRONG: Color = 0x6a4df0;
/// Top of a primary control's gradient.
pub const PRIMARY_TOP: Color = 0x6e95ff;
/// Bottom of a primary control's gradient.
pub const PRIMARY_BOTTOM: Color = 0x5470f0;
/// Success.
pub const GREEN: Color = 0x45e0a0;
/// A deeper success colour for filled shapes.
pub const GREEN_STRONG: Color = 0x1ea974;
/// Failure.
pub const RED: Color = 0xff7088;
/// A deeper failure colour for filled shapes.
pub const RED_STRONG: Color = 0xe0364f;
/// Warnings and work in progress.
pub const YELLOW: Color = 0xffc857;
/// Black (outlines, shadows).
pub const BLACK: Color = 0x000000;
/// White.
pub const WHITE: Color = 0xffffff;

/// Title bar of the focused window.
pub const TITLE_FOCUSED: Color = 0x151c31;
/// Title bar of other windows.
pub const TITLE_UNFOCUSED: Color = 0x0e1424;
/// The close button under the pointer.
pub const CLOSE_HOVER: Color = 0xe0364f;
/// The terminal's background.
pub const TERMINAL_BG: Color = 0x090e1b;
/// Glass (the dock, the start menu): a deep tint laid over what is behind it.
pub const GLASS: Color = 0x0b1122;

// --- metrics

/// Height of a window's title bar (the top rows of its frame).
pub const TITLE_H: i32 = 32;
/// Width of a title bar button.
pub const BUTTON_W: i32 = 46;
/// Corner radius of windows.
pub const WINDOW_RADIUS: i32 = 10;
/// Width of the soft shadow around windows and menus.
pub const SHADOW: i32 = 24;
/// Height of the band along the bottom of the screen that holds the dock and
/// the tray (no window goes there).
pub const TASKBAR_H: i32 = 64;
/// Height of the dock and of the tray's capsule.
pub const DOCK_H: i32 = 48;
/// Side of the area at a window's bottom right corner that resizes it.
pub const GRIP: i32 = 14;
/// Line height of text.
pub const LINE_H: i32 = 16;
