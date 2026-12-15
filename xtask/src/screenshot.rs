//! Screenshots: QEMU's `screendump` writes the machine's screen as a PPM file;
//! the scenarios look at its pixels and keep it as a PNG file for people.
//!
//! The PNG writer stores the pixels uncompressed (deflate's stored blocks): no
//! third-party code, and nothing that could get the picture wrong.

use crate::Result;
use crate::dist::crc32;

/// A colour: red, green, blue.
pub type Rgb = [u8; 3];

/// A rectangle of pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

impl Rect {
    pub const fn new(x: usize, y: usize, w: usize, h: usize) -> Self {
        Self { x, y, w, h }
    }
}

/// An RGB picture with 8 bits per channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub width: usize,
    pub height: usize,
    /// Rows from top to bottom, left to right, three bytes per pixel.
    rgb: Vec<u8>,
}

/// Largest width or height accepted from a file.
const MAX_SIDE: usize = 16384;

impl Image {
    pub fn new(width: usize, height: usize, rgb: Vec<u8>) -> Result<Image> {
        if width == 0 || height == 0 || width > MAX_SIDE || height > MAX_SIDE {
            return Err(format!("unusable picture size {width}x{height}"));
        }
        if rgb.len() != width * height * 3 {
            return Err(format!(
                "{width}x{height} pixels need {} bytes, not {}",
                width * height * 3,
                rgb.len()
            ));
        }
        Ok(Image { width, height, rgb })
    }

    /// Reads a binary PPM file (`P6`, 8 bits per channel), as `screendump`
    /// writes it.
    pub fn from_ppm(data: &[u8]) -> Result<Image> {
        let mut at = 0;
        if !data.starts_with(b"P6") {
            return Err("not a binary PPM file (no `P6`)".into());
        }
        at += 2;
        let mut fields = [0usize; 3];
        for field in &mut fields {
            // Whitespace and `#` comments may separate the header fields.
            loop {
                match data.get(at) {
                    Some(b' ' | b'\t' | b'\n' | b'\r') => at += 1,
                    Some(b'#') => {
                        while data.get(at).is_some_and(|&b| b != b'\n') {
                            at += 1;
                        }
                    }
                    _ => break,
                }
            }
            let start = at;
            while data.get(at).is_some_and(u8::is_ascii_digit) && at - start < 6 {
                at += 1;
            }
            *field = std::str::from_utf8(&data[start..at])
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or("malformed PPM header")?;
        }
        let [width, height, maxval] = fields;
        if maxval != 255 {
            return Err(format!(
                "PPM with maximum value {maxval} (only 255 is supported)"
            ));
        }
        // Exactly one whitespace character ends the header.
        if !data.get(at).is_some_and(u8::is_ascii_whitespace) {
            return Err("malformed PPM header".into());
        }
        at += 1;
        let size = width
            .checked_mul(height)
            .and_then(|n| n.checked_mul(3))
            .ok_or("PPM size overflows")?;
        let pixels = data
            .get(at..at + size)
            .ok_or_else(|| format!("PPM file truncated: {width}x{height} needs {size} bytes"))?;
        Image::new(width, height, pixels.to_vec())
    }

    /// The whole picture.
    pub const fn bounds(&self) -> Rect {
        Rect::new(0, 0, self.width, self.height)
    }

    pub fn pixel(&self, x: usize, y: usize) -> Rgb {
        let at = (y * self.width + x) * 3;
        [self.rgb[at], self.rgb[at + 1], self.rgb[at + 2]]
    }

    /// The part of `r` inside the picture.
    fn clip(&self, r: Rect) -> Rect {
        let x = r.x.min(self.width);
        let y = r.y.min(self.height);
        let w = r.w.min(self.width - x);
        let h = r.h.min(self.height - y);
        Rect::new(x, y, w, h)
    }

    /// The pixels of `r` (clipped to the picture), row by row.
    fn pixels(&self, r: Rect) -> impl Iterator<Item = Rgb> + '_ {
        let r = self.clip(r);
        (r.y..r.y + r.h).flat_map(move |y| (r.x..r.x + r.w).map(move |x| self.pixel(x, y)))
    }

    /// `true` if every pixel of `r` has the same colour.
    pub fn is_uniform(&self, r: Rect) -> bool {
        let mut pixels = self.pixels(r);
        let first = pixels.next();
        pixels.all(|p| Some(p) == first)
    }

    /// `true` if `other` (a picture of the same size) differs from this one
    /// anywhere in `r`.
    pub fn differs(&self, other: &Image, r: Rect) -> bool {
        self.width != other.width
            || self.height != other.height
            || self.pixels(r).zip(other.pixels(r)).any(|(a, b)| a != b)
    }

    /// The most frequent colour in `r` (`None` if `r` holds no pixel).
    pub fn dominant(&self, r: Rect) -> Option<Rgb> {
        let mut counts = std::collections::HashMap::new();
        for p in self.pixels(r) {
            *counts.entry(p).or_insert(0usize) += 1;
        }
        // Ties go to the smaller colour, so the answer does not depend on the
        // hash map's order.
        counts
            .into_iter()
            .max_by(|(a, m), (b, n)| m.cmp(n).then(b.cmp(a)))
            .map(|(colour, _)| colour)
    }

    /// The picture as a PNG file: 8-bit RGB, not interlaced, unfiltered rows in
    /// stored deflate blocks.
    pub fn to_png(&self) -> Vec<u8> {
        let stride = self.width * 3;
        let mut rows = Vec::with_capacity((stride + 1) * self.height);
        for row in self.rgb.chunks_exact(stride) {
            rows.push(0); // filter type: none
            rows.extend_from_slice(row);
        }
        let mut header = Vec::with_capacity(13);
        header.extend_from_slice(&(self.width as u32).to_be_bytes());
        header.extend_from_slice(&(self.height as u32).to_be_bytes());
        // Bit depth 8, colour type 2 (RGB), compression 0 (deflate), filter
        // method 0, no interlace.
        header.extend_from_slice(&[8, 2, 0, 0, 0]);
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        chunk(&mut png, b"IHDR", &header);
        chunk(&mut png, b"IDAT", &zlib_stored(&rows));
        chunk(&mut png, b"IEND", &[]);
        png
    }
}

/// Appends a PNG chunk: length, type, data and the CRC-32 of type and data.
fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// A zlib stream (RFC 1950) holding `data` in stored deflate blocks (RFC 1951).
fn zlib_stored(data: &[u8]) -> Vec<u8> {
    // Deflate with a 32 KiB window, no preset dictionary; 0x7801 is a multiple
    // of 31, as the header check requires.
    let mut out = vec![0x78, 0x01];
    let mut blocks = data.chunks(0xffff).peekable();
    if blocks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]); // one empty final block
    }
    while let Some(block) = blocks.next() {
        // BFINAL in bit 0, BTYPE 00 (stored); the rest of the byte is padding.
        out.push(u8::from(blocks.peek().is_none()));
        let len = block.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(block);
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

/// Adler-32 (RFC 1950), the checksum of a zlib stream.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let (mut a, mut b) = (1u32, 0u32);
    // 5552 bytes is the most that cannot overflow `b` before the reduction.
    for block in data.chunks(5552) {
        for &byte in block {
            a += u32::from(byte);
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

#[cfg(test)]
mod tests {
    use super::{Image, Rect, adler32};
    use crate::dist::crc32;

    fn be32(bytes: &[u8]) -> u32 {
        u32::from_be_bytes(bytes[..4].try_into().unwrap())
    }

    /// Reads a PNG written by `to_png` back, checking every structure on the way.
    fn decode(png: &[u8]) -> Image {
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        let mut at = 8;
        let mut chunks = Vec::new();
        while at < png.len() {
            let len = be32(&png[at..]) as usize;
            let body = &png[at + 4..at + 8 + len];
            assert_eq!(crc32(body), be32(&png[at + 8 + len..]), "chunk CRC");
            chunks.push((body[..4].to_vec(), body[4..].to_vec()));
            at += 12 + len;
        }
        assert_eq!(at, png.len());
        let kinds: Vec<&[u8]> = chunks.iter().map(|(k, _)| k.as_slice()).collect();
        assert_eq!(kinds, [b"IHDR".as_slice(), b"IDAT", b"IEND"]);
        let header = &chunks[0].1;
        let (width, height) = (be32(header) as usize, be32(&header[4..]) as usize);
        assert_eq!(&header[8..], [8, 2, 0, 0, 0]);

        let zlib = &chunks[1].1;
        assert_eq!(((u16::from(zlib[0]) << 8) | u16::from(zlib[1])) % 31, 0);
        assert_eq!(zlib[0] & 0x0f, 8, "deflate");
        let mut raw = Vec::new();
        let mut at = 2;
        loop {
            let last = zlib[at] & 1 == 1;
            assert_eq!((zlib[at] >> 1) & 3, 0, "stored block");
            let len = u16::from_le_bytes([zlib[at + 1], zlib[at + 2]]);
            let nlen = u16::from_le_bytes([zlib[at + 3], zlib[at + 4]]);
            assert_eq!(len, !nlen);
            raw.extend_from_slice(&zlib[at + 5..at + 5 + usize::from(len)]);
            at += 5 + usize::from(len);
            if last {
                break;
            }
        }
        assert_eq!(adler32(&raw), be32(&zlib[at..]));
        assert_eq!(at + 4, zlib.len());

        let stride = width * 3;
        assert_eq!(raw.len(), (stride + 1) * height);
        let mut rgb = Vec::new();
        for row in raw.chunks_exact(stride + 1) {
            assert_eq!(row[0], 0, "filter type");
            rgb.extend_from_slice(&row[1..]);
        }
        Image::new(width, height, rgb).unwrap()
    }

    fn gradient(width: usize, height: usize) -> Image {
        let mut rgb = Vec::new();
        for y in 0..height {
            for x in 0..width {
                rgb.extend_from_slice(&[x as u8, y as u8, (x ^ y) as u8]);
            }
        }
        Image::new(width, height, rgb).unwrap()
    }

    #[test]
    fn adler32_matches_known_values() {
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        // Long enough to need the reduction many times.
        let bytes = vec![0xffu8; 100_000];
        let (mut a, mut b) = (1u64, 0u64);
        for &byte in &bytes {
            a = (a + u64::from(byte)) % 65_521;
            b = (b + a) % 65_521;
        }
        assert_eq!(adler32(&bytes), ((b << 16) | a) as u32);
    }

    #[test]
    fn png_round_trip() {
        for (w, h) in [(1, 1), (3, 2), (200, 120)] {
            // 200x120 needs more than one stored block (64 KiB each).
            let image = gradient(w, h);
            assert_eq!(decode(&image.to_png()), image);
        }
    }

    #[test]
    fn reads_ppm() {
        let mut ppm = b"P6\n# written by a test\n3 2\n255\n".to_vec();
        ppm.extend((0..18).map(|i| i as u8 * 10));
        let image = Image::from_ppm(&ppm).unwrap();
        assert_eq!((image.width, image.height), (3, 2));
        assert_eq!(image.pixel(0, 0), [0, 10, 20]);
        assert_eq!(image.pixel(2, 1), [150, 160, 170]);
        // QEMU's own header layout.
        let mut qemu = b"P6\n2 1\n255\n".to_vec();
        qemu.extend([1, 2, 3, 4, 5, 6]);
        assert_eq!(Image::from_ppm(&qemu).unwrap().pixel(1, 0), [4, 5, 6]);

        for bad in [
            b"P3\n1 1\n255\n\x00\x00\x00".as_slice(),
            b"P6\n1 1\n65535\n\x00\x00\x00\x00\x00\x00",
            b"P6\n2 2\n255\n\x00\x00\x00",
            b"P6\n0 1\n255\n",
            b"P6\nx 1\n255\n\x00\x00\x00",
            b"P6\n1 1\n255",
        ] {
            assert!(Image::from_ppm(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn region_helpers() {
        let mut rgb = vec![7u8; 4 * 3 * 3];
        // One different pixel at (3, 2).
        rgb[(2 * 4 + 3) * 3] = 9;
        let image = Image::new(4, 3, rgb).unwrap();
        assert!(image.is_uniform(Rect::new(0, 0, 4, 2)));
        assert!(!image.is_uniform(image.bounds()));
        // Clipped to the picture: the different pixel is inside.
        assert!(!image.is_uniform(Rect::new(2, 1, 100, 100)));
        assert!(image.is_uniform(Rect::new(9, 9, 2, 2)));
        assert_eq!(image.dominant(image.bounds()), Some([7, 7, 7]));
        assert_eq!(image.dominant(Rect::new(3, 2, 1, 1)), Some([9, 7, 7]));
        assert_eq!(image.dominant(Rect::new(4, 0, 1, 1)), None);

        let plain = Image::new(4, 3, vec![7u8; 36]).unwrap();
        assert!(image.differs(&plain, image.bounds()));
        assert!(!image.differs(&plain, Rect::new(0, 0, 3, 3)));
        assert!(image.differs(&gradient(2, 2), Rect::new(0, 0, 1, 1)));
    }
}
