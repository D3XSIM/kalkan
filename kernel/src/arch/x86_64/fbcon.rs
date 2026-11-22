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

use core::ptr;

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

/// Draws one character cell.
fn draw(s: &State, col: usize, row: usize, cell: u16) {
    let glyph = font::glyph(cell as u8);
    let ink = s.palette[usize::from(cell >> 8) % s.palette.len()];
    let (width, height) = (CELL_W * s.scale, CELL_H * s.scale);
    let (x0, y0) = (s.origin.0 + col * width, s.origin.1 + row * height);
    let pixels = s.base as *mut u32;
    for y in 0..height {
        let bits = glyph.get(y / s.scale).copied().unwrap_or(0);
        let start = (y0 + y) * s.stride + x0;
        // Never write outside the mapping, whatever the geometry says.
        if x0 + width > s.width || start + width > s.stride * s.height {
            return;
        }
        for x in 0..width {
            let column = x / s.scale;
            let set = column < font::WIDTH && bits & (1 << (font::WIDTH - 1 - column)) != 0;
            // SAFETY: `start + x` is inside the `stride * height` pixels mapped at
            // `base` (checked above).
            unsafe {
                ptr::write_volatile(pixels.add(start + x), if set { ink } else { s.background })
            };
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
