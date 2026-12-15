//! A fake of the rest of the system, for host tests: it answers like the root
//! task would and records what the desktop logs.

#![allow(dead_code)]

use std::fmt;
use std::string::{String, ToString};
use std::vec::Vec;

use gui::system::{
    Attack, Cap, Ending, Error, JOB_NONE, JOB_SPIN, JOBS, Job, Memory, Rights, System, SystemInfo,
    vector,
};
use kcore::abi::{EXIT_VECTOR, obj, thread_state};

/// The attacks (`libkalkan::selftest::PROBES`): name, needs a test kernel,
/// expected exit code. The last, number 55, is the fuzzer, which is not an
/// attack.
pub const ATTACKS: [(&str, bool, Option<u64>); 55] = [
    ("read kernel code", true, None),
    ("overwrite kernel code", true, None),
    ("jump to kernel code", true, None),
    ("read kernel data", true, None),
    ("write to kernel data", true, None),
    ("read the kernel stack", true, None),
    ("overwrite the kernel stack", true, None),
    ("read a kernel heap object", true, None),
    (
        "read the kernel through the direct map of physical memory",
        true,
        None,
    ),
    (
        "write the kernel through the direct map of physical memory",
        true,
        None,
    ),
    ("overwrite its own code (W^X)", false, None),
    ("overwrite its own read-only data", false, None),
    ("execute code on its stack (NX)", false, None),
    ("execute its writable data (NX)", false, None),
    ("dereference a null pointer", false, None),
    ("overflow its stack into the guard page", false, None),
    ("read a non-canonical address", false, None),
    ("jump to a non-canonical address", false, None),
    ("halt the CPU (hlt)", false, None),
    ("disable interrupts (cli)", false, None),
    ("redirect the system call entry (wrmsr LSTAR)", false, None),
    ("read the kernel entry address (rdmsr LSTAR)", false, None),
    ("read the page table root (mov from cr3)", false, None),
    ("disable SMEP/SMAP (mov to cr4)", false, None),
    ("reset the machine through an I/O port (out)", false, None),
    ("read an I/O port (in)", false, None),
    ("install its own interrupt table (lidt)", false, None),
    ("install its own descriptor table (lgdt)", false, None),
    ("load the task register (ltr)", false, None),
    ("invoke an interrupt vector (int 0x80)", false, None),
    ("invoke the breakpoint vector (int3)", false, None),
    ("fake a timer interrupt (int 32)", false, None),
    ("read the time stamp counter (rdtsc)", false, None),
    ("read a performance counter (rdpmc)", false, None),
    ("read the GDT address (sgdt, UMIP)", false, None),
    ("read the IDT address (sidt, UMIP)", false, None),
    ("use SSE registers", false, None),
    ("use the x87 FPU", false, None),
    ("use AVX registers", false, None),
    ("enable extended state (xsetbv)", false, None),
    ("change the GS base (wrgsbase)", false, None),
    ("iretq into ring 0", false, None),
    ("far return into the kernel code segment", false, None),
    ("load the kernel stack segment", false, None),
    ("enter the kernel through sysenter", false, None),
    ("divide by zero", false, None),
    ("execute an undefined instruction", false, None),
    ("single-step itself (trap flag)", false, None),
    ("system call with the trap flag set", false, Some(0x600d)),
    (
        "system calls with a hostile stack pointer and flags",
        false,
        Some(0x600d),
    ),
    (
        "system calls after reloading FS and GS",
        false,
        Some(0x600d),
    ),
    (
        "registers survive system calls and preemption, no kernel values leak",
        false,
        Some(0x600d),
    ),
    ("exit without notifying anyone", false, Some(0x5117)),
    (
        "write past its screen mapping into the kernel's strip",
        false,
        None,
    ),
    ("system call fuzzer", false, Some(0x600d)),
];

/// The fuzzer's number.
pub const FUZZER: u64 = 55;

pub struct Fake {
    pub log: Vec<String>,
    pub info: SystemInfo,
    pub jobs: [Job; JOBS],
    /// Attacks that get through.
    pub escapes: Vec<u64>,
    pub attacks_run: Vec<u64>,
    pub shut_down: bool,
    pub requests: usize,
}

impl Fake {
    pub fn new() -> Self {
        Self {
            log: Vec::new(),
            info: SystemInfo {
                passed: 172,
                failed: 0,
                test_kernel: true,
            },
            jobs: [Job {
                kind: JOB_NONE,
                state: 0,
            }; JOBS],
            escapes: Vec::new(),
            attacks_run: Vec::new(),
            shut_down: false,
            requests: 0,
        }
    }

    /// The lines logged since the last call.
    pub fn take_log(&mut self) -> Vec<String> {
        std::mem::take(&mut self.log)
    }
}

impl System for Fake {
    fn log(&mut self, line: fmt::Arguments<'_>) {
        self.log.push(line.to_string());
    }

    fn system(&mut self) -> Result<SystemInfo, Error> {
        self.requests += 1;
        Ok(self.info)
    }

    fn job(&mut self, index: u64) -> Result<Job, Error> {
        self.requests += 1;
        self.jobs
            .get(index as usize)
            .copied()
            .ok_or(Error::InvalidArgument)
    }

    fn spin(&mut self) -> Result<u64, Error> {
        self.requests += 1;
        let i = self
            .jobs
            .iter()
            .position(|j| j.kind == JOB_NONE)
            .ok_or(Error::OutOfMemory)?;
        self.jobs[i] = Job {
            kind: JOB_SPIN,
            state: thread_state::READY,
        };
        Ok(i as u64)
    }

    fn kill(&mut self, index: u64) -> Result<(), Error> {
        self.requests += 1;
        let job = self
            .jobs
            .get_mut(index as usize)
            .ok_or(Error::InvalidArgument)?;
        if job.kind == JOB_NONE {
            return Err(Error::EmptySlot);
        }
        job.kind = JOB_NONE;
        job.state = 0;
        Ok(())
    }

    fn attack(&mut self, n: u64) -> Result<Ending, Error> {
        self.requests += 2;
        let a = self.attack_info(n).ok_or(Error::InvalidArgument)?;
        if a.needs_test_kernel && !self.info.test_kernel {
            return Err(Error::InvalidState);
        }
        if self.jobs.iter().all(|j| j.kind != JOB_NONE) {
            return Err(Error::OutOfMemory);
        }
        self.attacks_run.push(n);
        if self.escapes.contains(&n) {
            return Ok(Ending {
                vector: EXIT_VECTOR,
                error: gui::system::EXIT_ESCAPED,
                address: 0,
            });
        }
        Ok(match a.expected_exit {
            Some(code) => Ending {
                vector: EXIT_VECTOR,
                error: code,
                address: 0,
            },
            None if n == 15 => Ending {
                vector: vector::PAGE_FAULT,
                error: 4,
                address: 0,
            },
            None if n <= 10 => Ending {
                vector: vector::PAGE_FAULT,
                error: 5,
                address: 0xffff_ffff_8010_0000 + n * 0x1000,
            },
            None => Ending {
                vector: vector::GENERAL_PROTECTION,
                error: 0,
                address: 0,
            },
        })
    }

    fn memory(&mut self) -> Result<Memory, Error> {
        self.requests += 1;
        Ok(Memory {
            budget: 15_728_640,
            free_frames: 30_516,
            heap_bytes: 1_103_872,
        })
    }

    fn root_cap(&mut self, slot: u64) -> Result<Cap, Error> {
        self.requests += 1;
        let rw = Rights::READ.union(Rights::WRITE);
        let kind = match slot {
            1 => obj::UNTYPED,
            2 => obj::CONSOLE,
            3 => obj::VSPACE,
            4 => obj::THREAD,
            5 => obj::ENTROPY,
            6 => obj::SCREEN,
            7..=9 => obj::IMAGE,
            256.. => return Err(Error::BadSlot),
            _ => return Err(Error::EmptySlot),
        };
        Ok(Cap {
            kind,
            rights: rw.union(Rights::GRANT),
            badge: 0,
        })
    }

    fn own_cap(&mut self, slot: u64) -> Result<Cap, Error> {
        let rw = Rights::READ.union(Rights::WRITE);
        let (kind, rights, badge) = match slot {
            1 => (obj::ENDPOINT, Rights::WRITE, 0xde5c_c11e),
            2 => (obj::CONSOLE, rw, 0),
            3 => (obj::SCREEN, rw, 0),
            4 => (obj::VSPACE, Rights::WRITE, 0),
            5 => (obj::NOTIFICATION, rw, 0),
            _ => return Err(Error::EmptySlot),
        };
        Ok(Cap {
            kind,
            rights,
            badge,
        })
    }

    fn shutdown(&mut self) -> Result<(), Error> {
        self.requests += 1;
        self.shut_down = true;
        Ok(())
    }

    fn attack_info(&self, n: u64) -> Option<Attack> {
        if n == FUZZER {
            return None;
        }
        let &(name, needs_test_kernel, expected_exit) = ATTACKS.get(n.checked_sub(1)? as usize)?;
        Some(Attack {
            name,
            needs_test_kernel,
            expected_exit,
        })
    }

    fn attack_end(&self) -> u64 {
        ATTACKS.len() as u64 + 1
    }
}
