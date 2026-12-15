//! Text console on the bootloader's linear framebuffer.
//!
//! Everything the kernel log prints on the serial port is mirrored here, so that
//! Kalkan can be watched on machines without a serial port.
//!
//! * The console keeps the text in a character grid (`WANTED`) and remembers what
//!   is on the screen (`SHOWN`). [`flush`] draws only the cells that differ. The
//!   framebuffer itself is never read: reading video memory is slow, and scrolling
//!   becomes a move inside the grid. A full screen scrolls by a quarter at once,
//!   so that most lines cost only their own characters.
//! * Every drawn pixel row is bounds-checked against the size of the mapping, so
//!   a mistake in the geometry cannot turn into a write outside the framebuffer.
//! * During early boot the console draws through the bootloader's mapping. While
//!   the kernel switches to its own page tables it is [`suspend`]ed (text is still
//!   recorded), and [`resume`] continues on the kernel's own mapping: supervisor
//!   only, never executable, at a random address.
//! * Colour comes from the few ANSI sequences the kernel itself prints (output of
//!   user processes reaches the log sanitised, without escape characters).
//! * The bottom of the screen is the kernel's **strip**: at least one text row
//!   that a screen capability never maps ([`user_part`]). While a process has
//!   the screen mapped, the console is [`confine`]d to the strip: it wipes its
//!   text off the process's part once (the process could read it back), then
//!   shows the kernel's latest line in the strip, behind a `kernel` badge, and
//!   writes nothing anywhere else — every write is checked against the first
//!   pixel after the process's part. Only the kernel's own lines reach the
//!   strip, never the output of a user process ([`untrusted`]): whatever a
//!   process draws above it, the strip speaks for the kernel alone. When the
//!   last mapping goes, the console takes the whole screen back and redraws it.

use core::ptr;

use kcore::abi;

use super::Racy;
use super::font;

/// A framebuffer as described by the bootloader.
#[derive(Clone, Copy, Debug)]
pub struct Mode {
    /// Virtual address of the pixels in the bootloader's address space.
    pub address: u64,
    pub width: u64,
    pub height: u64,
    /// Bytes per row of pixels.
    pub pitch: u64,
    /// `(bits, shift)` of each colour channel inside a 32-bit pixel.
    pub red: (u8, u8),
    pub green: (u8, u8),
    pub blue: (u8, u8),
}

impl Mode {
    /// Size of the pixel memory in bytes.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.pitch * self.height
    }

    /// `true` if the description is sane enough to draw on.
    fn valid(&self) -> bool {
        let channel = |(bits, shift): (u8, u8)| (1..=8).contains(&bits) && shift <= 24;
        self.address != 0
            && self.address.is_multiple_of(4096)
            && (320..=16384).contains(&self.width)
            && (200..=16384).contains(&self.height)
            && self.pitch >= self.width * 4
            && self.pitch.is_multiple_of(4)
            && self.bytes() <= MAX_BYTES
            && channel(self.red)
            && channel(self.green)
            && channel(self.blue)
    }
}

/// Largest framebuffer the console accepts (and the kernel maps).
pub const MAX_BYTES: u64 = 256 << 20;

const MAX_COLS: usize = 192;
const MAX_ROWS: usize = 96;
const CELLS: usize = MAX_COLS * MAX_ROWS;
/// A character cell: glyph plus one pixel of spacing to the right and below.
const CELL_W: usize = font::WIDTH + 1;
const CELL_H: usize = font::HEIGHT + 1;

/// Colours as `(red, green, blue)`: background, then the eight text colours
/// (default, red, green, yellow, blue, magenta, cyan, white).
const BACKGROUND: (u8, u8, u8) = (0x0d, 0x11, 0x17);
const COLOURS: [(u8, u8, u8); 8] = [
    (0xc9, 0xd1, 0xd9),
    (0xff, 0x7b, 0x72),
    (0x3f, 0xb9, 0x50),
    (0xd2, 0x99, 0x22),
    (0x58, 0xa6, 0xff),
    (0xbc, 0x8c, 0xff),
    (0x39, 0xc5, 0xcf),
    (0xf0, 0xf6, 0xfc),
];

/// A blank cell in the default colour.
const BLANK: u16 = b' ' as u16;

/// Height of the strip in font pixels: an accent line, two rows of space, one
/// text cell (whose last row is space too) and one more row of space.
const STRIP_UNITS: usize = 14;
/// Where the strip's text starts below its top, in font pixels.
const STRIP_TEXT: usize = 3;
/// The strip's background, and the colour of its accent line and badge.
const STRIP_BACKGROUND: (u8, u8, u8) = (0x2b, 0x21, 0x0a);
const ACCENT: (u8, u8, u8) = (0xd2, 0x99, 0x22);
/// The badge in front of the strip's line (one cell from the left edge; the
/// line starts one cell after it).
const BADGE: &[u8] = b" kernel ";
const PAGE: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Escape {
    None,
    /// Saw `ESC`.
    Start,
    /// Inside `ESC [ ...`, collecting one numeric parameter.
    Csi(u16),
}

struct State {
    /// Address of the pixels, or 0 while there is no usable mapping.
    base: u64,
    /// Geometry in pixels (`stride` is the length of a pixel row in memory).
    width: usize,
    height: usize,
    stride: usize,
    /// Size of a font pixel in screen pixels.
    scale: usize,
    cols: usize,
    rows: usize,
    /// Top-left corner of the text area.
    origin: (usize, usize),
    cursor: (usize, usize),
    colour: u8,
    escape: Escape,
    background: u32,
    palette: [u32; 8],
    /// Pixel format word (`abi::screen`).
    format: u64,
    /// Bytes at the start of the framebuffer that a screen capability maps:
    /// whole pages, all above the strip.
    user_bytes: usize,
    /// First pixel row that lies entirely in the strip.
    strip_top: usize,
    /// The console is confined to its strip.
    confined: bool,
    /// First pixel (index into the mapping) the console may write: the first
    /// one after the part a process has mapped while confined, 0 otherwise.
    floor: usize,
    /// What [`write`] records now comes from a user process.
    untrusted: bool,
    strip_background: u32,
    accent: u32,
    /// The kernel's line being written, and its latest complete line.
    line: [u16; MAX_COLS],
    line_len: usize,
    latest: [u16; MAX_COLS],
    latest_len: usize,
    /// The line of the strip as it is on the screen.
    strip_shown: [u16; MAX_COLS],
}

static STATE: Racy<State> = Racy::new(State {
    base: 0,
    width: 0,
    height: 0,
    stride: 0,
    scale: 1,
    cols: 0,
    rows: 0,
    origin: (0, 0),
    cursor: (0, 0),
    colour: 0,
    escape: Escape::None,
    background: 0,
    palette: [0; 8],
    format: 0,
    user_bytes: 0,
    strip_top: 0,
    confined: false,
    floor: 0,
    untrusted: false,
    strip_background: 0,
    accent: 0,
    line: [BLANK; MAX_COLS],
    line_len: 0,
    latest: [BLANK; MAX_COLS],
    latest_len: 0,
    strip_shown: [BLANK; MAX_COLS],
});
/// The text that should be on the screen: low byte character, high byte colour.
static WANTED: Racy<[u16; CELLS]> = Racy::new([BLANK; CELLS]);
/// The text that is on the screen.
static SHOWN: Racy<[u16; CELLS]> = Racy::new([BLANK; CELLS]);

/// The three statics, borrowed for one console operation.
///
/// # Safety
///
/// Single CPU, and the kernel is never interrupted while it runs — except by a
/// panic or NMI message, which may re-enter in the middle of an operation. All
/// state is plain data and every index is checked, so the worst outcome of that
/// is a garbled screen.
unsafe fn borrow() -> (
    &'static mut State,
    &'static mut [u16; CELLS],
    &'static mut [u16; CELLS],
) {
    // SAFETY: see above.
    unsafe { (&mut *STATE.get(), &mut *WANTED.get(), &mut *SHOWN.get()) }
}

fn pack(mode: &Mode, (r, g, b): (u8, u8, u8)) -> u32 {
    let channel = |value: u8, (bits, shift): (u8, u8)| (u32::from(value) >> (8 - bits)) << shift;
    channel(r, mode.red) | channel(g, mode.green) | channel(b, mode.blue)
}

/// Starts the console on the bootloader's mapping of `mode` and clears the
/// screen. Returns `false` (and stays off) if the mode cannot be used.
pub fn init(mode: &Mode) -> bool {
    if !mode.valid() {
        return false;
    }
    // SAFETY: see `borrow`.
    let (s, _, _) = unsafe { borrow() };
    s.width = mode.width as usize;
    s.height = mode.height as usize;
    s.stride = (mode.pitch / 4) as usize;
    // Aim for a little over 100 columns on any screen.
    s.scale = (s.width / 600).clamp(1, 8);
    s.cols = (s.width / (CELL_W * s.scale)).min(MAX_COLS);
    s.rows = (s.height / (CELL_H * s.scale)).min(MAX_ROWS);
    s.origin = (
        (s.width - s.cols * CELL_W * s.scale) / 2,
        (s.height - s.rows * CELL_H * s.scale) / 2,
    );
    s.cursor = (0, 0);
    s.background = pack(mode, BACKGROUND);
    for (slot, colour) in s.palette.iter_mut().zip(COLOURS) {
        *slot = pack(mode, colour);
    }
    s.strip_background = pack(mode, STRIP_BACKGROUND);
    s.accent = pack(mode, ACCENT);
    s.format = abi::screen::format(mode.red, mode.green, mode.blue);
    // A screen capability gets whole pages and leaves at least the strip: the
    // strip starts on a page boundary, and no page of it can ever be mapped.
    let pitch = s.stride * 4;
    s.user_bytes = (s.height.saturating_sub(STRIP_UNITS * s.scale) * pitch) & !(PAGE - 1);
    s.strip_top = s.user_bytes.div_ceil(pitch);
    s.base = mode.address;
    // SAFETY: `valid` checked the geometry; the bootloader maps `pitch * height`
    // bytes of pixels at `address`.
    unsafe {
        let pixels = s.base as *mut u32;
        for i in 0..s.stride * s.height {
            ptr::write_volatile(pixels.add(i), s.background);
        }
    }
    true
}

/// Stops drawing (the mapping is about to disappear). Text is still recorded.
pub fn suspend() {
    // SAFETY: see `borrow`.
    unsafe { borrow() }.0.base = 0;
}

/// Continues drawing through `base`, the kernel's own mapping of the same
/// framebuffer, and brings the screen up to date.
pub fn resume(base: u64) {
    // SAFETY: see `borrow`.
    let (s, _, _) = unsafe { borrow() };
    if s.cols != 0 {
        s.base = base;
    }
    flush();
}

/// `(width, height, columns, rows)` of the console, if there is one.
#[must_use]
pub fn geometry() -> Option<(usize, usize, usize, usize)> {
    // SAFETY: see `borrow`.
    let (s, _, _) = unsafe { borrow() };
    (s.cols != 0).then_some((s.width, s.height, s.cols, s.rows))
}

/// The part of the framebuffer a screen capability hands out.
#[derive(Clone, Copy, Debug)]
pub struct UserPart {
    /// Pixels per row.
    pub width: u64,
    /// Whole rows of pixels inside the part.
    pub height: u64,
    /// Bytes per row.
    pub pitch: u64,
    /// Pixel format (`abi::screen`).
    pub format: u64,
    /// Size of the part: whole pages from the start of the framebuffer, every
    /// one of them above the strip.
    pub bytes: u64,
    /// Size of the whole framebuffer, strip included, in whole pages.
    pub span: u64,
}

/// Everything above the strip, if there is a console to keep the strip.
#[must_use]
pub fn user_part() -> Option<UserPart> {
    // SAFETY: see `borrow`.
    let (s, _, _) = unsafe { borrow() };
    let pitch = s.stride * 4;
    let rows = s.user_bytes.checked_div(pitch).unwrap_or(0);
    (s.cols != 0 && rows != 0).then(|| UserPart {
        width: s.width as u64,
        height: rows as u64,
        pitch: pitch as u64,
        format: s.format,
        bytes: s.user_bytes as u64,
        span: (pitch * s.height).next_multiple_of(PAGE) as u64,
    })
}

/// Confines the console to its strip (`true`: a process has mapped the screen)
/// or gives it the whole screen back (`false`: the last mapping is gone, or no
/// process will ever run again). Either way the screen is brought up to date.
pub fn confine(on: bool) {
    // SAFETY: see `borrow`.
    let (s, _, shown) = unsafe { borrow() };
    if s.cols == 0 || s.confined == on {
        return;
    }
    s.confined = on;
    if on {
        // The process can read the pixels it maps: wipe the log off them first
        // (it does not run before this call returns).
        fill_rows(s, 0, s.strip_top, s.background);
        // From now on nothing before the strip is written.
        s.floor = s.user_bytes / 4;
        paint_strip(s);
    } else {
        s.floor = 0;
        // Whatever the process drew is still there: start from a blank screen.
        fill_rows(s, 0, s.height, s.background);
        shown.fill(BLANK);
    }
    flush();
}

/// `true` while the console is confined to its strip.
#[must_use]
pub fn confined() -> bool {
    // SAFETY: see `borrow`.
    unsafe { borrow() }.0.confined
}

/// Marks what [`write`] records from now on as output of a user process
/// (`true`) or as the kernel's own (`false`). Only the kernel's own lines reach
/// the strip.
pub fn untrusted(on: bool) {
    // SAFETY: see `borrow`.
    unsafe { borrow() }.0.untrusted = on;
}

fn newline(s: &mut State, wanted: &mut [u16; CELLS]) {
    s.cursor.0 = 0;
    if s.cursor.1 + 1 < s.rows {
        s.cursor.1 += 1;
        return;
    }
    // The screen is full. Scrolling redraws most of it, so scroll by a quarter
    // of the screen at once instead of line by line: the freed rows then fill
    // up cheaply. Rows move inside the grid; the framebuffer is not read.
    let jump = (s.rows / 4).max(1);
    for row in jump..s.rows {
        let (from, to) = (row * MAX_COLS, (row - jump) * MAX_COLS);
        wanted.copy_within(from..from + s.cols, to);
    }
    for row in s.rows - jump..s.rows {
        if let Some(cells) = wanted.get_mut(row * MAX_COLS..row * MAX_COLS + s.cols) {
            cells.fill(BLANK);
        }
    }
    s.cursor.1 = s.rows - jump;
}

/// Keeps track of the kernel's own lines, for the strip.
fn note(s: &mut State, byte: u8) {
    fn push(s: &mut State, byte: u8) {
        if let Some(cell) = s.line.get_mut(s.line_len) {
            *cell = u16::from(byte) | (u16::from(s.colour) << 8);
            s.line_len += 1;
        }
    }
    match byte {
        b'\n' => {
            if s.line_len > 0 {
                s.latest = s.line;
                s.latest_len = s.line_len;
                s.line_len = 0;
            }
        }
        b'\r' => {}
        0x08 => s.line_len = s.line_len.saturating_sub(1),
        b'\t' => {
            for _ in 0..8 - s.line_len % 8 {
                push(s, b' ');
            }
        }
        _ => push(s, byte),
    }
}

fn put(s: &mut State, wanted: &mut [u16; CELLS], byte: u8) {
    if s.cursor.0 >= s.cols {
        newline(s, wanted);
    }
    if let Some(cell) = wanted.get_mut(s.cursor.1 * MAX_COLS + s.cursor.0) {
        *cell = u16::from(byte) | (u16::from(s.colour) << 8);
    }
    s.cursor.0 += 1;
}

/// Applies one parameter of an ANSI "select graphic rendition" sequence.
fn select_colour(s: &mut State, parameter: u16) {
    match parameter {
        0 | 39 => s.colour = 0,
        31..=37 => s.colour = (parameter - 30) as u8,
        _ => {} // bold and everything else: no effect
    }
}

/// Records `bytes` as console text. Nothing is drawn before [`flush`].
pub fn write(bytes: &[u8]) {
    // SAFETY: see `borrow`.
    let (s, wanted, _) = unsafe { borrow() };
    if s.cols == 0 {
        return;
    }
    for &byte in bytes {
        s.escape = match (s.escape, byte) {
            (Escape::None, 0x1b) => Escape::Start,
            (Escape::Start, b'[') => Escape::Csi(0),
            (Escape::Start, _) => Escape::None,
            (Escape::Csi(n), b'0'..=b'9') => {
                Escape::Csi(n.saturating_mul(10).saturating_add(u16::from(byte - b'0')))
            }
            (Escape::Csi(n), b';') => {
                select_colour(s, n);
                Escape::Csi(0)
            }
            (Escape::Csi(n), _) => {
                if byte == b'm' {
                    select_colour(s, n);
                }
                Escape::None
            }
            (Escape::None, _) => {
                if !s.untrusted {
                    note(s, byte);
                }
                match byte {
                    b'\n' => newline(s, wanted),
                    b'\r' => {}
                    // Backspace: the caller overwrites the character with a space.
                    0x08 => s.cursor.0 = s.cursor.0.saturating_sub(1),
                    b'\t' => {
                        for _ in 0..8 - s.cursor.0 % 8 {
                            put(s, wanted, b' ');
                        }
                    }
                    _ => put(s, wanted, byte),
                }
                Escape::None
            }
        };
    }
}

/// Draws character `byte` in `ink` on `paper`, in a cell whose top-left corner
/// is the pixel `(x0, y0)`.
fn draw_at(s: &State, x0: usize, y0: usize, byte: u8, ink: u32, paper: u32) {
    let glyph = font::glyph(byte);
    let (width, height) = (CELL_W * s.scale, CELL_H * s.scale);
    let pixels = s.base as *mut u32;
    for y in 0..height {
        let bits = glyph.get(y / s.scale).copied().unwrap_or(0);
        let start = (y0 + y) * s.stride + x0;
        // Never write outside the mapping, nor into the part a process has
        // mapped, whatever the geometry says.
        if s.base == 0
            || x0 + width > s.width
            || start < s.floor
            || start + width > s.stride * s.height
        {
            return;
        }
        for x in 0..width {
            let column = x / s.scale;
            let set = column < font::WIDTH && bits & (1 << (font::WIDTH - 1 - column)) != 0;
            // SAFETY: `start + x` is inside the `stride * height` pixels mapped at
            // `base`, and not before `floor` (checked above).
            unsafe { ptr::write_volatile(pixels.add(start + x), if set { ink } else { paper }) };
        }
    }
}

/// Draws one cell of the character grid.
fn draw(s: &State, col: usize, row: usize, cell: u16) {
    let ink = s.palette[usize::from(cell >> 8) % s.palette.len()];
    let (width, height) = (CELL_W * s.scale, CELL_H * s.scale);
    let (x0, y0) = (s.origin.0 + col * width, s.origin.1 + row * height);
    draw_at(s, x0, y0, cell as u8, ink, s.background);
}

/// Paints pixels `x0..x1` of pixel row `y`, except any that lie outside the
/// screen or before `floor`.
fn fill_span(s: &State, y: usize, x0: usize, x1: usize, colour: u32) {
    let x1 = x1.min(s.width);
    if s.base == 0 || y >= s.height || x0 >= x1 {
        return;
    }
    let pixels = s.base as *mut u32;
    for i in (y * s.stride + x0).max(s.floor)..y * s.stride + x1 {
        // SAFETY: `x1 <= width <= stride` and `y < height`, so `i` is inside the
        // `stride * height` pixels mapped at `base`, and not before `floor`.
        unsafe { ptr::write_volatile(pixels.add(i), colour) };
    }
}

/// Paints the pixel rows `top..bottom` (see [`fill_span`]).
fn fill_rows(s: &State, top: usize, bottom: usize, colour: u32) {
    for y in top..bottom.min(s.height) {
        fill_span(s, y, 0, s.width, colour);
    }
}

/// Paints the strip: its background, the accent line along its top and the
/// badge. The line itself follows in [`draw_strip`].
fn paint_strip(s: &mut State) {
    let pitch = s.stride * 4;
    // If the process's part ends inside a pixel row, the rest of that row is
    // part of the strip.
    let partial = s.user_bytes / pitch;
    if partial < s.strip_top {
        let x = s.user_bytes % pitch / 4;
        fill_span(s, partial, x, s.width, s.strip_background);
    }
    fill_rows(s, s.strip_top, s.strip_top + s.scale, s.accent);
    fill_rows(s, s.strip_top + s.scale, s.height, s.strip_background);
    let unit = CELL_W * s.scale;
    let y = s.strip_top + STRIP_TEXT * s.scale;
    for (i, &byte) in BADGE.iter().enumerate() {
        draw_at(s, (1 + i) * unit, y, byte, s.background, s.accent);
    }
    // Nothing of the line is on the screen yet.
    s.strip_shown.fill(u16::MAX);
}

/// Brings the line in the strip up to date: the kernel's line being written,
/// or else its latest complete one.
fn draw_strip(s: &mut State) {
    let unit = CELL_W * s.scale;
    let left = (BADGE.len() + 2) * unit;
    let y = s.strip_top + STRIP_TEXT * s.scale;
    let columns = (s.width.saturating_sub(left) / unit).min(MAX_COLS);
    let (text, len) = if s.line_len > 0 {
        (&s.line, s.line_len)
    } else {
        (&s.latest, s.latest_len)
    };
    for col in 0..columns {
        let want = if col < len {
            text.get(col).copied().unwrap_or(BLANK)
        } else {
            BLANK
        };
        if s.strip_shown.get(col) != Some(&want) {
            let ink = s.palette[usize::from(want >> 8) % s.palette.len()];
            draw_at(s, left + col * unit, y, want as u8, ink, s.strip_background);
            if let Some(shown) = s.strip_shown.get_mut(col) {
                *shown = want;
            }
        }
    }
}

/// Brings the screen up to date with the recorded text.
pub fn flush() {
    // SAFETY: see `borrow`.
    let (s, wanted, shown) = unsafe { borrow() };
    if s.base == 0 {
        return;
    }
    if s.confined {
        draw_strip(s);
        return;
    }
    for row in 0..s.rows {
        for col in 0..s.cols {
            let index = row * MAX_COLS + col;
            let (Some(&want), Some(have)) = (wanted.get(index), shown.get_mut(index)) else {
                return;
            };
            if want != *have {
                draw(s, col, row, want);
                *have = want;
            }
        }
    }
}
