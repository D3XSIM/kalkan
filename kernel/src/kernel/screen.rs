//! The screen capability.
//!
//! A process with a screen capability can map the framebuffer — every row above
//! the kernel's strip, in whole pages — into an address space it holds with
//! `WRITE`, and draw there directly. The strip below stays the kernel's: no page
//! of it is ever mapped into user space, so the line it shows (the kernel's
//! latest message, see `arch::fbcon`) can be neither overwritten nor faked,
//! whatever a process draws above it.
//!
//! The pixels are device memory, not frames: a mapping allocates nothing but
//! page tables (within the address space's quota), the pixels are never freed
//! and never counted as frames, and the kernel never copies to or from them —
//! its direct map covers RAM only, and user copies refuse device pages.
//!
//! As with frames, each capability records where it mapped the screen, and a
//! derived copy starts out unmapped. A mapping ends with `screen_unmap`, with the
//! capability (delete, revoke, death of its holder) and with the address space.
//! The kernel counts the mappings that exist: the first one confines its console
//! to the strip, and when the last one goes the console takes the whole screen
//! back.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use kcore::abi::{self, Error};
use kcore::rights::Rights;

use super::Kernel;
use super::object::*;
use crate::arch::fbcon;
use crate::mm::PAGE_SIZE;
use crate::mm::paging::flags::{
    HUGE, NO_CACHE, NO_EXECUTE, PRESENT, USER, WRITABLE, WRITE_THROUGH,
};
use crate::mm::paging::{ADDR_MASK, MapError};

type SysResult = Result<(), Error>;

impl Kernel {
    /// `screen_info(screen) -> (width, height, pitch, format, bytes)`.
    pub(super) fn sys_screen_info(&mut self, t: ThreadId, cs: CSpaceId, slot: u64) -> SysResult {
        if !matches!(
            self.caps.lookup(cs, slot, Rights::READ)?.object,
            Object::Screen { .. }
        ) {
            return Err(Error::WrongType);
        }
        let s = self.screen.ok_or(Error::Dead)?;
        let th = self.threads.get_mut(t).ok_or(Error::Dead)?;
        [th.ctx.rdi, th.ctx.rsi, th.ctx.rdx, th.ctx.r10, th.ctx.r8] =
            [s.width, s.height, s.pitch, s.format, s.bytes];
        Ok(())
    }

    /// `screen_map(screen, vspace, vaddr)`: every page of the screen, or none.
    pub(super) fn sys_screen_map(
        &mut self,
        cs: CSpaceId,
        slot: u64,
        vs_slot: u64,
        vaddr: u64,
    ) -> SysResult {
        let mapped = match self.caps.lookup(cs, slot, Rights::WRITE)?.object {
            Object::Screen { mapped } => mapped,
            _ => return Err(Error::WrongType),
        };
        let vs = match self.caps.lookup(cs, vs_slot, Rights::WRITE)?.object {
            Object::VSpace(v) => v,
            _ => return Err(Error::WrongType),
        };
        let screen = self.screen.ok_or(Error::Dead)?;
        if !vaddr.is_multiple_of(PAGE_SIZE) || !abi::is_user_range(vaddr, screen.bytes) {
            return Err(Error::BadAddress);
        }
        // One mapping per capability. A record whose address space is gone
        // still counts until it is unmapped, as for frames.
        if mapped.is_some() {
            return Err(Error::AlreadyMapped);
        }
        let v = self.vspaces.get_mut(vs).ok_or(Error::Dead)?;
        v.space
            .map_device(vaddr, screen.phys, screen.bytes / PAGE_SIZE)
            .map_err(|e| match e {
                MapError::OutOfMemory => Error::OutOfMemory,
                _ => Error::AlreadyMapped,
            })?;
        v.screen_maps += 1;
        if let Object::Screen { mapped } = self.caps.object_mut(cs, slot)? {
            *mapped = Some(ScreenMapping { vspace: vs, vaddr });
        }
        self.count_screen_mappings(1, 0);
        Ok(())
    }

    /// `screen_unmap(screen)`.
    pub(super) fn sys_screen_unmap(&mut self, cs: CSpaceId, slot: u64) -> SysResult {
        let Object::Screen { mapped } = self.caps.object_mut(cs, slot)? else {
            return Err(Error::WrongType);
        };
        let m = mapped.take().ok_or(Error::InvalidState)?;
        self.unmap_screen(m);
        Ok(())
    }

    /// Removes a mapping made through a screen capability — unless its address
    /// space is gone, which took the mapping with it.
    pub(crate) fn unmap_screen(&mut self, m: ScreenMapping) {
        let Some(screen) = self.screen else {
            return;
        };
        if let Some(v) = self.vspaces.get_mut(m.vspace) {
            v.space.unmap_device(m.vaddr, screen.bytes / PAGE_SIZE);
            v.screen_maps -= 1;
            self.count_screen_mappings(0, 1);
        }
    }

    /// An address space with `count` screen mappings is gone, and its mappings
    /// with its page tables.
    pub(crate) fn screen_space_gone(&mut self, count: u32) {
        if count > 0 {
            self.count_screen_mappings(0, count);
        }
    }

    /// Updates the number of screen mappings. While there is one, the console
    /// keeps to its strip; when the last one goes, it takes the screen back.
    fn count_screen_mappings(&mut self, added: u32, removed: u32) {
        if let Some(s) = self.screen.as_mut() {
            s.mappings = s.mappings + added - removed;
            fbcon::confine(s.mappings > 0);
        }
    }

    // ------------------------------------------------------------ self-audit

    /// Self-audit of the screen, given the objects of every capability: the
    /// counters, the records and the console. Returns the mappings that exist
    /// (records whose address space exists), for the page-table walk.
    pub(super) fn audit_screen(&self, caps: &[Object]) -> Result<Vec<ScreenMapping>, String> {
        let live: Vec<ScreenMapping> = caps
            .iter()
            .filter_map(|o| match *o {
                Object::Screen { mapped: Some(m) } if self.vspaces.contains(m.vspace) => Some(m),
                _ => None,
            })
            .collect();
        let check = |ok: bool, msg: &dyn Fn() -> String| if ok { Ok(()) } else { Err(msg()) };
        for (id, v) in self.vspaces.iter() {
            let records = live.iter().filter(|m| m.vspace == id).count();
            check(v.screen_maps as usize == records, &|| {
                format!(
                    "vspace {id:?} counts {} screen mappings, the capabilities record {records}",
                    v.screen_maps
                )
            })?;
        }
        let Some(s) = self.screen else {
            return check(live.is_empty() && !fbcon::confined(), &|| {
                String::from("screen mappings without a screen")
            })
            .map(|()| live);
        };
        check(s.mappings as usize == live.len(), &|| {
            format!(
                "{} screen mappings counted, the capabilities record {}",
                s.mappings,
                live.len()
            )
        })?;
        // The part a capability maps: whole pages and whole rows, with at least
        // one page of the strip left over that is never mapped.
        check(
            s.bytes.is_multiple_of(PAGE_SIZE)
                && s.height > 0
                && s.height * s.pitch <= s.bytes
                && s.bytes + PAGE_SIZE <= s.span,
            &|| format!("screen geometry is inconsistent: {s:?}"),
        )?;
        for (i, m) in live.iter().enumerate() {
            check(
                m.vaddr.is_multiple_of(PAGE_SIZE) && abi::is_user_range(m.vaddr, s.bytes),
                &|| format!("screen mapping {m:?} is not inside user space"),
            )?;
            check(
                !live[..i].iter().any(|o| {
                    o.vspace == m.vspace
                        && o.vaddr < m.vaddr + s.bytes
                        && m.vaddr < o.vaddr + s.bytes
                }),
                &|| format!("screen mapping {m:?} overlaps another one"),
            )?;
            // The first and last page here; every page in the page-table walk.
            let Some(v) = self.vspaces.get(m.vspace) else {
                continue;
            };
            for offset in [0, s.bytes - PAGE_SIZE] {
                let t = v.space.translate(m.vaddr + offset);
                check(
                    t.is_some_and(|t| {
                        t.phys == s.phys + offset
                            && t.writable
                            && !t.executable
                            && t.user
                            && t.device
                    }),
                    &|| format!("page tables disagree with screen mapping {m:?}: {t:?}"),
                )?;
            }
        }
        check(fbcon::confined() == (s.mappings > 0), &|| {
            format!(
                "the console is {}confined to its strip with {} screen mappings",
                if fbcon::confined() { "" } else { "not " },
                s.mappings
            )
        })?;
        Ok(live)
    }

    /// Self-audit of a present user page of address space `vspace`: `None` if
    /// it is not a page of the framebuffer, otherwise whether one of the `live`
    /// screen mappings accounts for it — at its offset, never in the strip, with
    /// exactly the flags of `map_device`.
    pub(super) fn screen_page(
        &self,
        live: &[ScreenMapping],
        vspace: VSpaceId,
        vaddr: u64,
        entry: u64,
    ) -> Option<bool> {
        let s = self.screen?;
        let offset = (entry & ADDR_MASK)
            .checked_sub(s.phys)
            .filter(|o| *o < s.span)?;
        let checked = PRESENT | USER | WRITABLE | WRITE_THROUGH | NO_CACHE | HUGE | NO_EXECUTE;
        let wanted = PRESENT | USER | WRITABLE | WRITE_THROUGH | NO_EXECUTE;
        Some(
            offset < s.bytes
                && entry & checked == wanted
                && live
                    .iter()
                    .any(|m| m.vspace == vspace && vaddr.checked_sub(m.vaddr) == Some(offset)),
        )
    }
}
