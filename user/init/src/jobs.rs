//! Jobs: processes the operator starts from the verified sandbox image, through
//! the shell or the desktop.
//!
//! Each job is a process of its own in one of [`JOBS`] slots, holding what every
//! sandbox instance holds — a badged send-only endpoint to the root task and a
//! write-only console. It reports to the root task's endpoint ([`ENDPOINT`]) with
//! the badges of its slot. The desktop talks to the root task through an endpoint
//! of its own, so no job can reach the desktop's, and supervising a job never
//! takes one of the desktop's requests.

use libkalkan::desktop::{self as contract, job};
use libkalkan::selftest::{self, Probe, Target, mode, slot as sb};
use libkalkan::{self as k, Error, KernelLayout, Rights, abi, abi::slot, println};

use super::{ENDPOINT, hello, serve, start_process};

/// Job slots: as many as the desktop may ask about.
pub const JOBS: usize = contract::JOBS as usize;
// Capability slots of the jobs' threads and address spaces.
const THREAD: u64 = 210;
const VSPACE: u64 = 220;
/// Badge index of job 0 (probes use the indices below `abi::PROBE_COUNT`).
const BADGE: u64 = 1000;

/// What a job does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// It runs until it is killed.
    Spin,
}

impl Kind {
    /// The name the shell's `ps` shows.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Spin => "spin",
        }
    }

    /// The kind the desktop's `JOB` request reports (`libkalkan::desktop::job`).
    pub const fn code(self) -> u64 {
        match self {
            Self::Spin => job::SPIN,
        }
    }
}

/// The capability slot of the thread of job `job`.
pub const fn thread(job: usize) -> u64 {
    THREAD + job as u64
}

/// Makes sure the root task's endpoint, which the jobs report to, exists.
pub fn endpoint() -> k::Result<()> {
    if k::cap_info(ENDPOINT).map(|info| info.obj_type) == Ok(abi::obj::ENDPOINT) {
        return Ok(());
    }
    k::retype(slot::UNTYPED, abi::obj::ENDPOINT, ENDPOINT)
}

/// Creates a process from the sandbox image in job slot `job` and starts it;
/// the process then waits to learn its role ([`Jobs::spin`], [`supervise`]).
/// A process that is to try `probe` also gets what that attack needs. If that
/// fails, says why and returns the error (`EDEAD` if the new process could not
/// be started: it is gone again).
pub fn launch(job: usize, probe: Option<&Probe>) -> k::Result<()> {
    let (t, v) = (thread(job), VSPACE + job as u64);
    if let Err(e) = k::process_spawn(slot::IMAGE_SANDBOX, t, v) {
        println!("cannot create a process: {}", e.name());
        return Err(e);
    }
    if probe.is_some_and(|p| p.mode == mode::WRITE_SCREEN_STRIP) {
        grant_screen(t, v);
    }
    if start_process(t, v, BADGE + job as u64, None, false) {
        return Ok(());
    }
    println!("cannot start the process");
    let _ = k::thread_kill(t);
    let _ = k::cap_delete(t);
    Err(Error::Dead)
}

/// Grants the process in `thread` and `vspace` the screen and the right to map
/// it into its own address space, as the boot-time suite does for the attack on
/// the kernel's strip. Without a screen the attack has nothing to attack, and
/// says so.
fn grant_screen(thread: u64, vspace: u64) {
    if k::cap_info(slot::SCREEN).map(|info| info.obj_type) == Ok(abi::obj::SCREEN) {
        let rw = Rights::READ.union(Rights::WRITE);
        let _ = k::thread_grant(thread, slot::SCREEN, sb::SCREEN, rw, 0)
            .and_then(|()| k::thread_grant(thread, vspace, sb::VSPACE, Rights::WRITE, 0));
    }
}

/// Attack `n` as the shell's `attacks` lists it, counted from 1 (the fuzzer is
/// not an attack).
pub fn probe(n: usize) -> Option<Probe> {
    selftest::PROBES
        .get(n.wrapping_sub(1))
        .filter(|p| p.mode != mode::FUZZ)
        .copied()
}

/// Where `probe` attacks the kernel: 0 if it attacks no kernel memory; `None`
/// if it needs to know where the kernel is and only a test kernel tells
/// (`layout`).
pub fn target(probe: &Probe, layout: Option<KernelLayout>) -> Option<u64> {
    match (probe.target, layout) {
        (Target::None, _) => Some(0),
        (_, None) => None,
        (Target::Code, Some(l)) => Some(l.text),
        (Target::Data, Some(l)) => Some(l.data),
        (Target::Stack, Some(l)) => Some(l.stack),
        (Target::Heap, Some(l)) => Some(l.heap),
        (Target::DirectMap, Some(l)) => Some(l.direct_map),
    }
}

/// Has the process [`launch`]ed in job slot `job` try `probe` (on the kernel
/// memory at `target`) and supervises it to its end: returns the kernel's final
/// report (`[vector, error, address, rip]`, or `abi::EXIT_VECTOR` and the exit
/// code). The slot is free again afterwards.
pub fn supervise(job: usize, probe: &Probe, target: u64) -> Option<[u64; 4]> {
    let index = BADGE + job as u64;
    let served = serve(
        selftest::PROBE_CLIENT_BADGE + index,
        selftest::PROBE_FAULT_BADGE + index,
        [probe.mode, target, 0, 0],
        false,
    );
    let _ = k::cap_delete(thread(job));
    if served.is_none() {
        println!("the process could not be supervised");
    }
    served.map(|served| served.end)
}

/// The jobs that run, by slot.
#[derive(Default)]
pub struct Jobs([Option<Kind>; JOBS]);

impl Jobs {
    /// What runs in slot `job`: `None` for a free slot or one that does not
    /// exist.
    pub fn get(&self, job: usize) -> Option<Kind> {
        self.0.get(job).copied().flatten()
    }

    /// The jobs that run, as `(slot, kind)`.
    pub fn iter(&self) -> impl Iterator<Item = (usize, Kind)> + '_ {
        self.0
            .iter()
            .enumerate()
            .filter_map(|(job, kind)| Some((job, (*kind)?)))
    }

    /// The first free slot.
    pub fn free(&self) -> Option<usize> {
        self.0.iter().position(Option::is_none)
    }

    /// Tells the process [`launch`]ed in slot `job` to spin until it is killed,
    /// and records it. A process that does not report in is killed again.
    pub fn spin(&mut self, job: usize) -> bool {
        let Some(free) = self.0.get_mut(job) else {
            return false;
        };
        if hello(BADGE + job as u64, mode::SPIN) {
            *free = Some(Kind::Spin);
            return true;
        }
        println!("the new process did not report in");
        let _ = k::thread_kill(thread(job));
        let _ = k::cap_delete(thread(job));
        false
    }

    /// Kills the job in slot `job` and frees the slot, also when the kill
    /// fails (a process that has died already cannot be killed: `EDEAD`).
    pub fn kill(&mut self, job: usize) -> k::Result<()> {
        let killed = k::thread_kill(thread(job));
        let _ = k::cap_delete(thread(job));
        if let Some(slot) = self.0.get_mut(job) {
            *slot = None;
        }
        killed
    }

    /// Kills every job.
    pub fn kill_all(&mut self) {
        for job in 0..JOBS {
            if self.get(job).is_some() {
                let _ = self.kill(job);
            }
        }
    }
}
