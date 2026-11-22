//! `cargo xtask image`: a raw disk image that boots real machines from USB.
//!
//! The image is what UEFI firmware expects on a removable disk: a GUID partition
//! table with one EFI system partition, formatted FAT32, holding the files of the
//! boot partition. Both formats are written here, without third-party code, and
//! `cargo xtask test` boots the result in QEMU through the firmware's own FAT
//! driver.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use kcore::blake2b;

use crate::dist::crc32;
use crate::{Result, read};

const SECTOR: usize = 512;
/// First sector of the partition (1 MiB, the customary alignment).
const PART_START: u64 = 2048;
/// Data clusters of one sector each. FAT32 needs at least 65 525 of them.
const CLUSTERS: u32 = 66_000;
const RESERVED: u32 = 32;
const FAT_SECTORS: u32 = (CLUSTERS + 2).div_ceil(SECTOR as u32 / 4);
const PART_SECTORS: u64 = (RESERVED + 2 * FAT_SECTORS + CLUSTERS) as u64;
/// The partition table at the start, the partition, the backup table at the end.
const DISK_SECTORS: u64 = PART_START + PART_SECTORS + 34;
/// 1980-01-01, the earliest FAT date: fixed, so that images are reproducible.
const DATE: u16 = (1 << 5) | 1;
const END_OF_CHAIN: u32 = 0x0fff_ffff;

// What makes a FAT volume FAT32 is its number of clusters, and the table must
// have an entry for each of them.
const _: () =
    assert!(CLUSTERS >= 65_525 && FAT_SECTORS as usize * SECTOR / 4 >= CLUSTERS as usize + 2);

enum Node {
    File(Vec<u8>),
    Dir(BTreeMap<String, Node>),
}

fn load(dir: &Path) -> Result<Node> {
    let mut entries = BTreeMap::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("reading {}: {e}", dir.display()))? {
        let path = entry.map_err(|e| e.to_string())?.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("file name is not valid UTF-8")?
            .to_string();
        let node = if path.is_dir() {
            load(&path)?
        } else {
            Node::File(read(&path)?)
        };
        entries.insert(name, node);
    }
    Ok(Node::Dir(entries))
}

/// The 8.3 form of `name` if it has one as it stands (upper case, no long name).
fn plain_short_name(name: &str) -> Option<[u8; 11]> {
    let (base, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    let ok = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    };
    if base.is_empty() || base.len() > 8 || ext.len() > 3 || !ok(base) || !ok(ext) {
        return None;
    }
    let mut short = [b' '; 11];
    short[..base.len()].copy_from_slice(base.as_bytes());
    short[8..8 + ext.len()].copy_from_slice(ext.as_bytes());
    Some(short)
}

/// A generated 8.3 alias (`LIMINE~1.CON`) for a name that needs a long name.
fn alias(name: &str, serial: usize) -> [u8; 11] {
    let (base, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    let clean = |s: &str, max: usize| -> Vec<u8> {
        s.bytes()
            .filter(u8::is_ascii_alphanumeric)
            .map(|b| b.to_ascii_uppercase())
            .take(max)
            .collect()
    };
    let tail = format!("~{serial}");
    let mut short = [b' '; 11];
    let head = clean(base, 8 - tail.len());
    short[..head.len()].copy_from_slice(&head);
    short[head.len()..head.len() + tail.len()].copy_from_slice(tail.as_bytes());
    let ext = clean(ext, 3);
    short[8..8 + ext.len()].copy_from_slice(&ext);
    short
}

fn entry(short: &[u8; 11], attributes: u8, cluster: u32, size: u32) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(short);
    e[11] = attributes;
    for at in [16, 18, 24] {
        e[at..at + 2].copy_from_slice(&DATE.to_le_bytes());
    }
    e[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    e[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
    e
}

/// The long-name entries that precede the short entry of `name`.
fn long_name_entries(name: &str, short: &[u8; 11]) -> Vec<[u8; 32]> {
    let checksum = short
        .iter()
        .fold(0u8, |sum, &b| sum.rotate_right(1).wrapping_add(b));
    let mut units: Vec<u16> = name.encode_utf16().collect();
    let count = units.len().div_ceil(13);
    if !units.len().is_multiple_of(13) {
        units.push(0);
    }
    units.resize(count * 13, 0xffff);
    (0..count)
        .rev()
        .map(|i| {
            let mut e = [0u8; 32];
            e[0] = (i + 1) as u8 | if i + 1 == count { 0x40 } else { 0 };
            e[11] = 0x0f;
            e[13] = checksum;
            let places = (1..11)
                .step_by(2)
                .chain((14..26).step_by(2))
                .chain([28, 30]);
            for (at, unit) in places.zip(&units[i * 13..]) {
                e[at..at + 2].copy_from_slice(&unit.to_le_bytes());
            }
            e
        })
        .collect()
}

const DIRECTORY: u8 = 0x10;
const VOLUME_LABEL: u8 = 0x08;
const ARCHIVE: u8 = 0x20;

struct Fat32 {
    table: Vec<u32>,
    data: Vec<u8>,
}

impl Fat32 {
    /// Reserves a chain of clusters for `bytes` bytes; returns the first one.
    fn reserve(&mut self, bytes: usize) -> Result<u32> {
        let count = bytes.div_ceil(SECTOR).max(1) as u32;
        let first = self.table.len() as u32;
        if first + count > CLUSTERS + 2 {
            return Err("the boot files do not fit into the image".into());
        }
        for i in 1..count {
            self.table.push(first + i);
        }
        self.table.push(END_OF_CHAIN);
        Ok(first)
    }

    fn store(&mut self, cluster: u32, bytes: &[u8]) {
        let at = (cluster as usize - 2) * SECTOR;
        self.data[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// Writes the directory `entries` into the reserved chain at `own`.
    fn directory(
        &mut self,
        entries: &BTreeMap<String, Node>,
        own: u32,
        parent: Option<u32>,
    ) -> Result<()> {
        let mut out = Vec::new();
        match parent {
            // The root directory carries the volume label instead of `.`/`..`.
            None => out.extend(entry(b"KALKAN     ", VOLUME_LABEL, 0, 0)),
            Some(parent) => {
                out.extend(entry(b".          ", DIRECTORY, own, 0));
                out.extend(entry(b"..         ", DIRECTORY, parent, 0));
            }
        }
        let mut aliases = 0;
        for (name, node) in entries {
            let short = plain_short_name(name).unwrap_or_else(|| {
                aliases += 1;
                alias(name, aliases)
            });
            if plain_short_name(name).is_none() {
                out.extend(long_name_entries(name, &short).concat());
            }
            match node {
                Node::File(bytes) => {
                    let cluster = if bytes.is_empty() {
                        0
                    } else {
                        let cluster = self.reserve(bytes.len())?;
                        self.store(cluster, bytes);
                        cluster
                    };
                    out.extend(entry(&short, ARCHIVE, cluster, bytes.len() as u32));
                }
                Node::Dir(children) => {
                    let cluster = self.reserve(directory_size(children, false))?;
                    // In `..`, cluster 0 stands for the root directory.
                    self.directory(
                        children,
                        cluster,
                        Some(if parent.is_none() { 0 } else { own }),
                    )?;
                    out.extend(entry(&short, DIRECTORY, cluster, 0));
                }
            }
        }
        self.store(own, &out);
        Ok(())
    }
}

/// Size in bytes of a directory with these entries.
fn directory_size(entries: &BTreeMap<String, Node>, root: bool) -> usize {
    let own = if root { 1 } else { 2 };
    let children: usize = entries
        .keys()
        .map(|name| match plain_short_name(name) {
            Some(_) => 1,
            None => 1 + name.encode_utf16().count().div_ceil(13),
        })
        .sum();
    (own + children) * 32
}

/// The FAT32 file system holding the tree below `root`.
fn file_system(root: &BTreeMap<String, Node>) -> Result<Vec<u8>> {
    let mut fat = Fat32 {
        table: vec![0x0fff_fff8, END_OF_CHAIN],
        data: vec![0; CLUSTERS as usize * SECTOR],
    };
    let root_cluster = fat.reserve(directory_size(root, true))?;
    fat.directory(root, root_cluster, None)?;
    let used = fat.table.len() as u32 - 2;

    let mut fs = vec![0u8; PART_SECTORS as usize * SECTOR];
    let mut boot = [0u8; SECTOR];
    boot[..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
    boot[3..11].copy_from_slice(b"KALKAN  ");
    boot[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    boot[13] = 1; // sectors per cluster
    boot[14..16].copy_from_slice(&(RESERVED as u16).to_le_bytes());
    boot[16] = 2; // FATs
    boot[21] = 0xf8; // fixed disk
    boot[24..26].copy_from_slice(&63u16.to_le_bytes());
    boot[26..28].copy_from_slice(&255u16.to_le_bytes());
    boot[28..32].copy_from_slice(&(PART_START as u32).to_le_bytes());
    boot[32..36].copy_from_slice(&(PART_SECTORS as u32).to_le_bytes());
    boot[36..40].copy_from_slice(&FAT_SECTORS.to_le_bytes());
    boot[44..48].copy_from_slice(&root_cluster.to_le_bytes());
    boot[48..50].copy_from_slice(&1u16.to_le_bytes()); // FSInfo sector
    boot[50..52].copy_from_slice(&6u16.to_le_bytes()); // backup boot sector
    boot[64] = 0x80;
    boot[66] = 0x29;
    boot[67..71].copy_from_slice(&blake2b::hash(&fat.data)[..4]);
    boot[71..82].copy_from_slice(b"KALKAN     ");
    boot[82..90].copy_from_slice(b"FAT32   ");
    boot[510..].copy_from_slice(&[0x55, 0xaa]);

    let mut info = [0u8; SECTOR];
    info[..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
    info[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
    info[488..492].copy_from_slice(&(CLUSTERS - used).to_le_bytes());
    info[492..496].copy_from_slice(&(used + 2).to_le_bytes());
    info[508..].copy_from_slice(&0xaa55_0000u32.to_le_bytes());

    for (sector, block) in [(0, &boot), (1, &info), (6, &boot), (7, &info)] {
        fs[sector * SECTOR..(sector + 1) * SECTOR].copy_from_slice(block);
    }
    let table: Vec<u8> = fat.table.iter().flat_map(|e| e.to_le_bytes()).collect();
    for copy in 0..2 {
        let at = (RESERVED + copy * FAT_SECTORS) as usize * SECTOR;
        fs[at..at + table.len()].copy_from_slice(&table);
    }
    let data = (RESERVED + 2 * FAT_SECTORS) as usize * SECTOR;
    fs[data..].copy_from_slice(&fat.data);
    Ok(fs)
}

/// A version-4 style GUID in its on-disk form, derived from `seed`.
fn guid(seed: &[u8]) -> [u8; 16] {
    let mut g = [0u8; 16];
    g.copy_from_slice(&blake2b::hash(seed)[..16]);
    g[7] = (g[7] & 0x0f) | 0x40;
    g[8] = (g[8] & 0x3f) | 0x80;
    g
}

/// `EFI System Partition`, C12A7328-F81F-11D2-BA4B-00A0C93EC93B, as stored on disk.
const ESP_TYPE: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];

fn gpt_header(
    own: u64,
    other: u64,
    entries_at: u64,
    entries_crc: u32,
    disk: &[u8; 16],
) -> [u8; SECTOR] {
    let mut h = [0u8; SECTOR];
    h[..8].copy_from_slice(b"EFI PART");
    h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    h[12..16].copy_from_slice(&92u32.to_le_bytes());
    h[24..32].copy_from_slice(&own.to_le_bytes());
    h[32..40].copy_from_slice(&other.to_le_bytes());
    h[40..48].copy_from_slice(&34u64.to_le_bytes());
    h[48..56].copy_from_slice(&(DISK_SECTORS - 34).to_le_bytes());
    h[56..72].copy_from_slice(disk);
    h[72..80].copy_from_slice(&entries_at.to_le_bytes());
    h[80..84].copy_from_slice(&128u32.to_le_bytes());
    h[84..88].copy_from_slice(&128u32.to_le_bytes());
    h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let crc = crc32(&h[..92]);
    h[16..20].copy_from_slice(&crc.to_le_bytes());
    h
}

/// Builds the disk image for the boot partition in the directory `esp`.
pub fn build(esp: &Path) -> Result<Vec<u8>> {
    let Node::Dir(root) = load(esp)? else {
        return Err("the boot partition is not a directory".into());
    };
    let fs = file_system(&root)?;
    let mut disk = vec![0u8; DISK_SECTORS as usize * SECTOR];

    // Protective MBR: one partition of type 0xEE spanning the disk.
    disk[446 + 1..446 + 4].copy_from_slice(&[0x00, 0x02, 0x00]);
    disk[446 + 4] = 0xee;
    disk[446 + 5..446 + 8].copy_from_slice(&[0xff, 0xff, 0xff]);
    disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&((DISK_SECTORS - 1) as u32).to_le_bytes());
    disk[510..512].copy_from_slice(&[0x55, 0xaa]);

    let mut entries = vec![0u8; 128 * 128];
    entries[..16].copy_from_slice(&ESP_TYPE);
    entries[16..32].copy_from_slice(&guid(&fs));
    entries[32..40].copy_from_slice(&PART_START.to_le_bytes());
    entries[40..48].copy_from_slice(&(PART_START + PART_SECTORS - 1).to_le_bytes());
    for (i, unit) in "EFI System".encode_utf16().enumerate() {
        entries[56 + 2 * i..58 + 2 * i].copy_from_slice(&unit.to_le_bytes());
    }
    let entries_crc = crc32(&entries);
    let disk_guid = guid(&entries);

    let last = DISK_SECTORS - 1;
    let sector = |n: u64| n as usize * SECTOR;
    disk[sector(1)..sector(2)].copy_from_slice(&gpt_header(1, last, 2, entries_crc, &disk_guid));
    disk[sector(2)..sector(34)].copy_from_slice(&entries);
    disk[sector(PART_START)..sector(PART_START + PART_SECTORS)].copy_from_slice(&fs);
    disk[sector(last - 32)..sector(last)].copy_from_slice(&entries);
    disk[sector(last)..].copy_from_slice(&gpt_header(last, 1, last - 32, entries_crc, &disk_guid));
    Ok(disk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_names_and_aliases() {
        assert_eq!(plain_short_name("BOOTX64.EFI"), Some(*b"BOOTX64 EFI"));
        assert_eq!(plain_short_name("EFI"), Some(*b"EFI        "));
        assert_eq!(plain_short_name("boot"), None);
        assert_eq!(plain_short_name("limine.conf"), None);
        assert_eq!(&alias("limine.conf", 1), b"LIMINE~1CON");
        assert_eq!(&alias("kalkan", 2), b"KALKAN~2   ");
    }

    #[test]
    fn long_names_are_split_and_padded() {
        let short = alias("limine.conf", 1);
        let entries = long_name_entries("limine.conf", &short);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0][0], 0x41);
        assert_eq!(entries[0][11], 0x0f);
        assert_eq!(&entries[0][1..3], &[b'l', 0]);
        // Eleven characters, a terminator, one unit of padding.
        assert_eq!(&entries[0][28..32], &[0, 0, 0xff, 0xff]);
        assert_eq!(long_name_entries("exactly13char", &short).len(), 1);
        assert_eq!(long_name_entries("fourteen.chars", &short).len(), 2);
    }
}
