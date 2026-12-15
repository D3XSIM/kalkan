//! A minimal PNG writer for the preview tests: 8-bit RGB, no filtering, and a
//! zlib stream of stored (uncompressed) deflate blocks. Test code only.

use std::fs;
use std::path::{Path, PathBuf};

fn crc32(data: &[&[u8]]) -> u32 {
    let mut table = [0u32; 256];
    for (n, entry) in table.iter_mut().enumerate() {
        let mut c = n as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *entry = c;
    }
    let mut crc = !0u32;
    for part in data {
        for &b in *part {
            crc = table[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    b << 16 | a
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32(&[kind, data]).to_be_bytes());
}

/// Encodes `pixels` (`0x00RRGGBB`, row by row) as a PNG file.
pub fn encode(width: usize, height: usize, pixels: &[u32]) -> Vec<u8> {
    assert_eq!(pixels.len(), width * height);
    let mut raw = Vec::with_capacity(height * (1 + width * 3));
    for row in pixels.chunks(width) {
        raw.push(0); // filter: none
        for &p in row {
            raw.extend_from_slice(&[(p >> 16) as u8, (p >> 8) as u8, p as u8]);
        }
    }
    let mut zlib = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = raw.chunks(65535).collect();
    for (i, block) in blocks.iter().enumerate() {
        zlib.push(u8::from(i + 1 == blocks.len()));
        let len = block.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(block);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header = Vec::new();
    header.extend_from_slice(&(width as u32).to_be_bytes());
    header.extend_from_slice(&(height as u32).to_be_bytes());
    header.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
    chunk(&mut out, b"IHDR", &header);
    chunk(&mut out, b"IDAT", &zlib);
    chunk(&mut out, b"IEND", &[]);
    out
}

/// The directory the previews go to: `gui-preview` in Cargo's target directory.
pub fn dir() -> PathBuf {
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let dir = tmp.parent().unwrap_or(tmp).join("gui-preview");
    fs::create_dir_all(&dir).expect("create the preview directory");
    dir
}

/// Writes a preview image and returns its path.
pub fn save(name: &str, width: usize, height: usize, pixels: &[u32]) -> PathBuf {
    let path = dir().join(name);
    fs::write(&path, encode(width, height, pixels)).expect("write the preview");
    path
}

/// Writes the part `crop` (x, y, w, h) of an image enlarged `zoom` times.
pub fn save_zoomed(
    name: &str,
    width: usize,
    pixels: &[u32],
    crop: (usize, usize, usize, usize),
    zoom: usize,
) -> PathBuf {
    let (cx, cy, cw, ch) = crop;
    let mut out = vec![0u32; cw * zoom * ch * zoom];
    for y in 0..ch * zoom {
        for x in 0..cw * zoom {
            out[y * cw * zoom + x] = pixels[(cy + y / zoom) * width + cx + x / zoom];
        }
    }
    save(name, cw * zoom, ch * zoom, &out)
}

#[test]
fn checksums() {
    assert_eq!(crc32(&[b"123456789"]), 0xcbf4_3926);
    assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
}
