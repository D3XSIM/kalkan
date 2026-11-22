//! The interactive shell of the root task.
//!
//! Started after the test suite when the boot configuration asks for it
//! (`cmdline: shell`). It reads lines from the console — keystrokes, like
//! everything else, need a capability — and lets the operator start processes
//! from the verified sandbox image, watch them, attack the kernel with them and
//! kill them.

use libkalkan::selftest::{self, Target, mode};
use libkalkan::{self as k, KernelLayout, abi, abi::slot, println};

use super::{ENDPOINT, Outcome, StatsLine, hello, serve, start_process};

/// Processes the shell can have at the same time.
const JOBS: usize = 8;
// Capability slots of the jobs' threads and address spaces.
const JOB_THREAD: u64 = 210;
const JOB_VSPACE: u64 = 220;
/// Badge index of job 0 (probes use the indices below `abi::PROBE_COUNT`).
const JOB_BADGE: u64 = 1000;

/// What a running job does (for `ps`).
type Jobs = [Option<&'static str>; JOBS];

fn help() {
    println!("commands:");
    println!("  ps            the processes started from this shell");
    println!("  attacks       the attacks a process can try");
    println!("  attack <n>    start a process that tries attack <n>");
    println!("  spin          start a process that runs until it is killed");
    println!("  kill <job>    kill a process");
    println!("  caps          the capabilities of the root task");
    println!("  mem           memory budget and kernel counters");
    println!("  exit          shut down");
}

/// Creates a process from the sandbox image in job slot `job` and starts it.
fn launch(job: usize) -> bool {
    let (thread, vspace) = (JOB_THREAD + job as u64, JOB_VSPACE + job as u64);
    if let Err(e) = k::process_spawn(slot::IMAGE_SANDBOX, thread, vspace) {
        println!("cannot create a process: {}", e.name());
        return false;
    }
    if start_process(thread, vspace, JOB_BADGE + job as u64, None, false) {
        return true;
    }
    println!("cannot start the process");
    let _ = k::thread_kill(thread);
    let _ = k::cap_delete(thread);
    false
}

fn free_slot(jobs: &Jobs) -> Option<usize> {
    let free = jobs.iter().position(Option::is_none);
    if free.is_none() {
        println!("all {JOBS} job slots are in use: kill one first");
    }
    free
}

fn attacks() {
    for (n, probe) in selftest::PROBES.iter().enumerate() {
        if probe.mode != mode::FUZZ {
            println!("  {:>2}  {}", n + 1, probe.name);
        }
    }
}

fn attack(arg: &str, layout: Option<KernelLayout>, jobs: &Jobs) {
    let probe = arg
        .parse::<usize>()
        .ok()
        .and_then(|n| selftest::PROBES.get(n.wrapping_sub(1)))
        .filter(|p| p.mode != mode::FUZZ);
    let Some(probe) = probe else {
        println!("usage: attack <n>, with a number from \"attacks\"");
        return;
    };
    let target = match (probe.target, layout) {
        (Target::None, _) => 0,
        (_, None) => {
            println!("this attack needs to know where the kernel is: only a test kernel tells");
            return;
        }
        (Target::Code, Some(l)) => l.text,
        (Target::Data, Some(l)) => l.data,
        (Target::Stack, Some(l)) => l.stack,
        (Target::Heap, Some(l)) => l.heap,
        (Target::DirectMap, Some(l)) => l.direct_map,
    };
    let Some(job) = free_slot(jobs) else {
        return;
    };
    println!("a new process tries to {} ...", probe.name);
    if !launch(job) {
        return;
    }
    let index = JOB_BADGE + job as u64;
    let served = serve(
        selftest::PROBE_CLIENT_BADGE + index,
        selftest::PROBE_FAULT_BADGE + index,
        [probe.mode, target, 0, 0],
        false,
    );
    let _ = k::cap_delete(JOB_THREAD + job as u64);
    match served {
        Some(served) => println!("result: {}", Outcome(served.end)),
        None => println!("the process could not be supervised"),
    }
}

fn spin(jobs: &mut Jobs) {
    let Some(job) = free_slot(jobs) else {
        return;
    };
    if !launch(job) {
        return;
    }
    if hello(JOB_BADGE + job as u64, mode::SPIN) {
        jobs[job] = Some("spin");
        println!("job {} started: it runs until you kill it", job + 1);
    } else {
        println!("the new process did not report in");
        let _ = k::thread_kill(JOB_THREAD + job as u64);
        let _ = k::cap_delete(JOB_THREAD + job as u64);
    }
}

fn state_name(thread: u64) -> &'static str {
    match k::cap_info(thread).map(|info| info.detail) {
        Ok(abi::thread_state::INACTIVE) => "not started",
        Ok(abi::thread_state::READY) => "running",
        Ok(abi::thread_state::BLOCKED) => "waiting",
        _ => "dead",
    }
}

fn ps(jobs: &Jobs) {
    println!(
        "  init   root task (this shell)  {}",
        state_name(slot::SELF_THREAD)
    );
    for (job, what) in jobs.iter().enumerate() {
        if let Some(what) = what {
            println!(
                "  job {}  {what:<22}  {}",
                job + 1,
                state_name(JOB_THREAD + job as u64)
            );
        }
    }
}

fn kill(arg: &str, jobs: &mut Jobs) {
    let job = arg.parse::<usize>().ok().map(|n| n.wrapping_sub(1));
    let Some(job) = job.filter(|&j| jobs.get(j).is_some_and(Option::is_some)) else {
        println!("usage: kill <job>, with a job number from \"ps\"");
        return;
    };
    let thread = JOB_THREAD + job as u64;
    match k::thread_kill(thread) {
        Ok(()) => println!("job {} killed: its memory is back with the kernel", job + 1),
        Err(e) => println!("kill failed: {}", e.name()),
    }
    let _ = k::cap_delete(thread);
    jobs[job] = None;
}

fn caps() {
    let mut count = 0;
    for s in 1..abi::CSPACE_SLOTS as u64 {
        let Ok(info) = k::cap_info(s) else {
            continue;
        };
        let kind = match info.obj_type {
            abi::obj::UNTYPED => "memory budget",
            abi::obj::FRAME => "frame",
            abi::obj::VSPACE => "address space",
            abi::obj::THREAD => "thread",
            abi::obj::ENDPOINT => "endpoint",
            abi::obj::CONSOLE => "console",
            abi::obj::ENTROPY => "entropy",
            abi::obj::IMAGE => "boot image",
            _ => "?",
        };
        count += 1;
        if info.badge == 0 {
            println!("  slot {s:>3}  {kind:<14} {}", info.rights);
        } else {
            println!(
                "  slot {s:>3}  {kind:<14} {}  badge {:#x}",
                info.rights, info.badge
            );
        }
    }
    println!("{count} capabilities: everything the root task can do");
}

fn mem() {
    if let Ok(info) = k::cap_info(slot::UNTYPED) {
        println!("memory budget: {} bytes left", info.detail);
    }
    match k::kernel_stats(slot::CONSOLE) {
        Ok(stats) => println!("kernel: {}", StatsLine(stats)),
        Err(_) => println!("kernel counters: only a test kernel has them"),
    }
}

/// Runs the shell until the operator leaves it.
pub fn run(layout: Option<KernelLayout>) {
    // The jobs report to the root task's endpoint; make sure it exists.
    if k::cap_info(ENDPOINT).map(|info| info.obj_type) != Ok(abi::obj::ENDPOINT)
        && k::retype(slot::UNTYPED, abi::obj::ENDPOINT, ENDPOINT).is_err()
    {
        println!("the shell cannot start: no endpoint");
        return;
    }
    let mut jobs: Jobs = [None; JOBS];
    println!("Kalkan shell: type \"help\" for the commands.");
    loop {
        let line = match k::console_read(slot::CONSOLE) {
            Ok(Some(line)) => line,
            Ok(None) => {
                k::yield_now();
                continue;
            }
            Err(e) => {
                println!("no console input ({}): leaving the shell", e.name());
                break;
            }
        };
        let text = line.as_str().trim();
        let (command, arg) = text.split_once(' ').unwrap_or((text, ""));
        match command {
            "help" => help(),
            "ps" => ps(&jobs),
            "attacks" => attacks(),
            "attack" => attack(arg.trim(), layout, &jobs),
            "spin" => spin(&mut jobs),
            "kill" => kill(arg.trim(), &mut jobs),
            "caps" => caps(),
            "mem" => mem(),
            "exit" | "shutdown" => break,
            "" => {}
            _ => println!("unknown command \"{command}\": type \"help\""),
        }
    }
    for (job, what) in jobs.iter().enumerate() {
        if what.is_some() {
            let _ = k::thread_kill(JOB_THREAD + job as u64);
        }
    }
    println!("shell closed");
}
