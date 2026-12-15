//! Booting the assembled boot partition in QEMU.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use crate::qmp::{self, Qmp};
use crate::screenshot::Image;
use crate::{Result, read, step, target_dir, write};

/// QEMU exit status for `outl(0xf4, 0x10)`: `(0x10 << 1) | 1` — clean shutdown.
pub const EXIT_SUCCESS: i32 = 33;
/// QEMU exit status for `outl(0xf4, 0x11)` — the kernel stopped with an error.
pub const EXIT_FAILURE: i32 = 35;

/// The virtual machine a boot runs on.
#[derive(Clone, Copy, Debug)]
pub struct Machine<'a> {
    pub memory: &'a str,
    pub cpu: &'a str,
    /// Whether the machine has a graphics adapter (and so a framebuffer).
    pub graphics: bool,
}

impl Default for Machine<'_> {
    fn default() -> Self {
        Self {
            memory: "256M",
            cpu: "max",
            graphics: true,
        }
    }
}

fn find_qemu() -> Result<PathBuf> {
    if let Ok(p) = env::var("KALKAN_QEMU") {
        return Ok(PathBuf::from(p));
    }
    let exe = if cfg!(windows) {
        "qemu-system-x86_64.exe"
    } else {
        "qemu-system-x86_64"
    };
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let candidate = dir.join(exe);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    for dir in [
        r"C:\Program Files\qemu",
        "/opt/homebrew/bin",
        "/usr/local/bin",
    ] {
        let candidate = Path::new(dir).join(exe);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err("qemu-system-x86_64 not found (install QEMU or set KALKAN_QEMU)".into())
}

/// Locates UEFI firmware (code) and an optional variable store template.
fn find_ovmf(qemu: &Path) -> Result<(PathBuf, Option<PathBuf>)> {
    if let Ok(p) = env::var("KALKAN_OVMF") {
        return Ok((
            PathBuf::from(p),
            env::var("KALKAN_OVMF_VARS").ok().map(PathBuf::from),
        ));
    }
    let share = qemu.parent().map(|d| d.join("share")).unwrap_or_default();
    let pairs: [(PathBuf, PathBuf); 8] = [
        (
            share.join("edk2-x86_64-code.fd"),
            share.join("edk2-i386-vars.fd"),
        ),
        (
            "/usr/share/OVMF/OVMF_CODE_4M.fd".into(),
            "/usr/share/OVMF/OVMF_VARS_4M.fd".into(),
        ),
        (
            "/usr/share/OVMF/OVMF_CODE.fd".into(),
            "/usr/share/OVMF/OVMF_VARS.fd".into(),
        ),
        (
            "/usr/share/edk2/x64/OVMF_CODE.fd".into(),
            "/usr/share/edk2/x64/OVMF_VARS.fd".into(),
        ),
        (
            "/usr/share/edk2-ovmf/x64/OVMF_CODE.fd".into(),
            "/usr/share/edk2-ovmf/x64/OVMF_VARS.fd".into(),
        ),
        (
            "/usr/share/qemu/edk2-x86_64-code.fd".into(),
            "/usr/share/qemu/edk2-i386-vars.fd".into(),
        ),
        (
            "/opt/homebrew/share/qemu/edk2-x86_64-code.fd".into(),
            "/opt/homebrew/share/qemu/edk2-i386-vars.fd".into(),
        ),
        (
            "/usr/local/share/qemu/edk2-x86_64-code.fd".into(),
            "/usr/local/share/qemu/edk2-i386-vars.fd".into(),
        ),
    ];
    for (code, vars) in pairs {
        if code.is_file() {
            return Ok((code, vars.is_file().then_some(vars)));
        }
    }
    Err("UEFI firmware (OVMF) not found; set KALKAN_OVMF to an OVMF_CODE file".into())
}

/// Builds the QEMU command line for booting `esp` (a directory with the boot
/// partition's files, or a disk image, under `target/`).
/// What QEMU shows of the machine's screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    /// Nothing: tests read the serial line and, over QMP, take screenshots.
    Hidden,
    /// A window. QEMU keeps the mouse for itself once it is clicked, but the
    /// pointer can still slip out over the window's edges (and over the host's
    /// taskbar), and a click on the border takes the machine's pointer along.
    Window,
    /// The whole display: the pointer has no edge to slip over.
    FullScreen,
}

/// With a `view`, QEMU shows the machine's screen. With `qmp`, QEMU listens
/// for QMP connections on that TCP port of the loopback interface.
fn command(esp: &Path, machine: &Machine<'_>, view: View, qmp: Option<u16>) -> Result<Command> {
    let qemu = find_qemu()?;
    let (code, vars) = find_ovmf(&qemu)?;
    let target = target_dir();
    let esp_rel = esp
        .strip_prefix(&target)
        .map_err(|_| "ESP outside target dir")?;

    let mut cmd = Command::new(&qemu);
    if !machine.graphics {
        cmd.args(["-vga", "none"]);
    }
    cmd.current_dir(&target)
        .args([
            "-machine",
            "q35",
            "-cpu",
            machine.cpu,
            "-m",
            machine.memory,
            "-smp",
            "1",
        ])
        .args(["-no-reboot", "-serial", "stdio", "-monitor", "none"])
        .args(["-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"])
        .arg("-drive")
        .arg(format!(
            "if=pflash,format=raw,readonly=on,file={}",
            code.display()
        ));
    if let Some(vars) = vars {
        let local = target.join("ovmf-vars.fd");
        fs::copy(&vars, &local).map_err(|e| format!("copying OVMF vars: {e}"))?;
        cmd.args(["-drive", "if=pflash,format=raw,file=ovmf-vars.fd"]);
    }
    match view {
        View::Hidden => {
            cmd.args(["-display", "none"]);
        }
        View::Window => {}
        View::FullScreen => {
            cmd.arg("-full-screen");
        }
    }
    if let Some(port) = qmp {
        cmd.arg("-qmp")
            .arg(format!("tcp:127.0.0.1:{port},server=on,wait=off"));
    }
    // A relative path avoids drive-letter colons, which the vvfat syntax cannot take.
    let esp_arg = esp_rel.to_string_lossy().replace('\\', "/");
    // A directory is served as a FAT volume by QEMU; a file is a disk image.
    cmd.arg("-drive").arg(if esp.is_file() {
        format!("format=raw,file={esp_arg}")
    } else {
        format!("format=raw,file=fat:rw:{esp_arg}")
    });
    Ok(cmd)
}

/// Boots interactively with the serial console on stdout and, unless the
/// `view` is hidden, the machine's screen in a QEMU window or full screen.
pub fn run_interactive(esp: &Path, view: View) -> Result<()> {
    step("booting in QEMU");
    let st = command(esp, &Machine::default(), view, None)?
        .status()
        .map_err(|e| format!("starting QEMU: {e}"))?;
    match st.code() {
        Some(0 | EXIT_SUCCESS) => Ok(()),
        other => Err(format!("QEMU exited with {other:?}")),
    }
}

/// The outcome of a headless boot.
#[derive(Debug, Default)]
pub struct Boot {
    /// QEMU's exit status (`None` if it had to be killed).
    pub exit: Option<i32>,
    /// The serial log, one entry per line, exactly as the guest printed it.
    pub raw: Vec<String>,
    /// The serial log with terminal escape sequences removed.
    pub log: Vec<String>,
    /// The time limit was reached.
    pub timed_out: bool,
}

impl Boot {
    /// `true` if any log line contains `needle`.
    pub fn has(&self, needle: &str) -> bool {
        self.log.iter().any(|l| l.contains(needle))
    }

    /// The text following `marker` up to the next delimiter, in the first line
    /// that contains `marker`.
    pub fn value_after(&self, marker: &str) -> Option<String> {
        self.log.iter().find_map(|l| {
            let rest = &l[l.find(marker)? + marker.len()..];
            let end = rest.find([' ', ',', ')', ';']).unwrap_or(rest.len());
            Some(rest[..end].to_string())
        })
    }
}

/// Removes ANSI escape sequences (`ESC [ ... letter`) and carriage returns.
fn strip_escapes(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' if chars.peek() == Some(&'[') => {
                chars.next();
                for c in chars.by_ref() {
                    if c.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            '\r' => {}
            _ => out.push(c),
        }
    }
    out
}

/// Boots headless with a time limit.
///
/// The log is saved to `target/<log_name>`. With `echo` the guest's output is
/// also printed. If a line contains `stop_on`, QEMU is stopped right away.
pub fn boot(
    esp: &Path,
    machine: &Machine<'_>,
    log_name: &str,
    timeout: Duration,
    echo: bool,
    stop_on: Option<&str>,
) -> Result<Boot> {
    boot_with_input(esp, machine, log_name, timeout, echo, stop_on, &[])
}

/// Like [`boot`], and types on the guest's serial line: each step of `script` is
/// `(text to wait for in the output, text to send once it has appeared)`.
/// Returns the boot and the number of steps that were carried out.
pub fn boot_scripted(
    esp: &Path,
    machine: &Machine<'_>,
    log_name: &str,
    timeout: Duration,
    script: &[(&str, &str)],
) -> Result<(Boot, usize)> {
    let boot = boot_with_input(esp, machine, log_name, timeout, false, None, script)?;
    let done = script.iter().take_while(|(wait, _)| boot.has(wait)).count();
    Ok((boot, done))
}

/// How long the guest must have been silent before a script step types.
pub const TYPING_PAUSE: Duration = Duration::from_millis(500);

/// Hands QEMU's output (the guest's serial line) to the receiver line by line.
fn read_lines(stdout: ChildStdout) -> Receiver<String> {
    let (tx, rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        for line in BufReader::new(stdout)
            .split(b'\n')
            .map_while(std::result::Result::ok)
        {
            if tx
                .send(String::from_utf8_lossy(&line).into_owned())
                .is_err()
            {
                break;
            }
        }
    });
    rx
}

fn boot_with_input(
    esp: &Path,
    machine: &Machine<'_>,
    log_name: &str,
    timeout: Duration,
    echo: bool,
    stop_on: Option<&str>,
    script: &[(&str, &str)],
) -> Result<Boot> {
    let mut child = command(esp, machine, View::Hidden, None)?
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .stdin(if script.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .spawn()
        .map_err(|e| format!("starting QEMU: {e}"))?;
    let mut stdin = child.stdin.take();
    let mut step = 0;
    let rx = read_lines(child.stdout.take().ok_or("no QEMU stdout")?);

    let deadline = Instant::now() + timeout;
    let mut boot = Boot::default();
    let mut stopped = false;
    // The text a script step waits for has appeared (since `last_output`).
    let mut ready = false;
    let mut last_output = Instant::now();
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(line) => {
                last_output = Instant::now();
                if echo {
                    let mut out = std::io::stdout().lock();
                    let _ = out.write_all(line.as_bytes());
                    let _ = out.write_all(b"\n");
                }
                let clean = strip_escapes(&line);
                stopped = stop_on.is_some_and(|needle| clean.contains(needle));
                ready |= script
                    .get(step)
                    .is_some_and(|(wait, _)| clean.contains(wait));
                boot.raw.push(line);
                boot.log.push(clean);
                if stopped {
                    break;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        // Type like a person: only once the guest has finished answering, so
        // that it really waits for input (and its kernel can idle).
        if ready
            && last_output.elapsed() >= TYPING_PAUSE
            && let (Some((_, send)), Some(stdin)) = (script.get(step), stdin.as_mut())
        {
            let _ = stdin.write_all(send.as_bytes());
            let _ = stdin.flush();
            step += 1;
            ready = false;
        }
        if Instant::now() > deadline {
            boot.timed_out = true;
            break;
        }
    }
    if boot.timed_out || stopped {
        let _ = child.kill();
        let _ = child.wait();
    } else {
        boot.exit = child.wait().map_err(|e| e.to_string())?.code();
    }
    let _ = write(&target_dir().join(log_name), boot.raw.join("\n").as_bytes());
    Ok(boot)
}

/// How long QEMU may take to open its QMP port.
const QMP_START_TIMEOUT: Duration = Duration::from_secs(30);

/// A machine driven like a person would drive it: the scenario reads the serial
/// log as it arrives, waits for the lines it expects, and meanwhile presses
/// keys, moves the mouse and takes screenshots through QMP.
///
/// Dropping a session stops QEMU and saves the log: a scenario that fails half
/// way leaves no machine running.
pub struct Session {
    child: Child,
    lines: Receiver<String>,
    qmp: Qmp,
    boot: Boot,
    /// [`Session::wait_any`] has looked at the log lines before this index.
    seen: usize,
    /// When the guest last printed a line.
    last_output: Instant,
    /// QEMU's output has ended: it exited.
    ended: bool,
    /// The time limit of the whole boot.
    limit: Duration,
    deadline: Instant,
    log_name: String,
    stopped: bool,
}

impl Session {
    /// Boots `esp` headless with a time limit for the whole boot, and connects
    /// to QEMU's QMP server. The log is saved to `target/<log_name>`.
    pub fn start(
        esp: &Path,
        machine: &Machine<'_>,
        log_name: &str,
        limit: Duration,
    ) -> Result<Session> {
        let port = qmp::free_port()?;
        let mut child = command(esp, machine, View::Hidden, Some(port))?
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .stdin(Stdio::null())
            .spawn()
            .map_err(|e| format!("starting QEMU: {e}"))?;
        let lines = read_lines(child.stdout.take().ok_or("no QEMU stdout")?);
        let running = || matches!(child.try_wait(), Ok(None));
        let qmp = match Qmp::connect(port, QMP_START_TIMEOUT, running) {
            Ok(qmp) => qmp,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };
        Ok(Session {
            child,
            lines,
            qmp,
            boot: Boot::default(),
            seen: 0,
            last_output: Instant::now(),
            ended: false,
            limit,
            deadline: Instant::now() + limit,
            log_name: log_name.to_string(),
            stopped: false,
        })
    }

    /// The log so far.
    pub fn boot(&self) -> &Boot {
        &self.boot
    }

    /// Acts on the machine's keyboard and mouse through QMP. A failure counts
    /// only while the machine runs: an action can end it (the key that shuts it
    /// down), and the rest of the action then has nothing to act on. Whether
    /// the machine ended as it should is for the log to tell.
    pub fn input(&mut self, act: impl FnOnce(&mut Qmp) -> Result<()>) -> Result<()> {
        let Err(e) = act(&mut self.qmp) else {
            return Ok(());
        };
        // QEMU closes the connection as it exits; its output ends right after.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && self.pump(Duration::from_millis(100)) {}
        if self.ended { Ok(()) } else { Err(e) }
    }

    fn push(&mut self, line: String) {
        self.last_output = Instant::now();
        self.boot.log.push(strip_escapes(&line));
        self.boot.raw.push(line);
    }

    /// Takes the lines QEMU printed, waiting up to `wait` for the first one.
    /// `false` once QEMU's output has ended.
    fn pump(&mut self, wait: Duration) -> bool {
        if self.ended {
            return false;
        }
        match self.lines.recv_timeout(wait) {
            Ok(line) => {
                self.push(line);
                while let Ok(line) = self.lines.try_recv() {
                    self.push(line);
                }
                true
            }
            Err(RecvTimeoutError::Timeout) => true,
            Err(RecvTimeoutError::Disconnected) => {
                self.ended = true;
                false
            }
        }
    }

    /// QEMU's exit status once its output has ended (`None` if it does not
    /// exit within a few seconds after that).
    fn exit_status(&mut self) -> Option<i32> {
        for _ in 0..50 {
            if let Ok(Some(status)) = self.child.try_wait() {
                return status.code();
            }
            thread::sleep(Duration::from_millis(100));
        }
        None
    }

    /// `true` once QEMU has exited.
    pub fn has_exited(&self) -> bool {
        self.ended
    }

    /// Makes [`Session::wait_any`] skip every line that has arrived so far;
    /// returns their number (the index of the next line).
    pub fn skip_seen(&mut self) -> usize {
        self.seen = self.boot.log.len();
        self.seen
    }

    /// Makes [`Session::wait_any`] look at the lines from index `line` on again.
    pub fn rewind(&mut self, line: usize) {
        self.seen = line.min(self.boot.log.len());
    }

    /// Waits for the next log line (after the lines this has returned or
    /// skipped before) that contains one of `needles`; returns which one, and
    /// the line. The error says why none came.
    pub fn wait_any(&mut self, needles: &[&str], timeout: Duration) -> Result<(usize, String)> {
        let deadline = (Instant::now() + timeout).min(self.deadline);
        loop {
            while let Some(line) = self.boot.log.get(self.seen) {
                self.seen += 1;
                if let Some(which) = needles.iter().position(|n| line.contains(n)) {
                    return Ok((which, line.clone()));
                }
            }
            if self.ended {
                return Err(match self.exit_status() {
                    Some(status) => format!("QEMU exited first, with status {status}"),
                    None => "QEMU's output ended first".into(),
                });
            }
            let now = Instant::now();
            if now >= self.deadline {
                self.boot.timed_out = true;
                return Err(format!(
                    "the boot's time limit ({} s) was reached",
                    self.limit.as_secs()
                ));
            }
            if now >= deadline {
                return Err(format!("not within {} s", timeout.as_secs()));
            }
            self.pump((deadline - now).min(Duration::from_millis(100)));
        }
    }

    /// Waits for the next log line that contains `needle` (see
    /// [`Session::wait_any`]) and returns it.
    pub fn wait_for(&mut self, needle: &str, timeout: Duration) -> Result<String> {
        self.wait_any(&[needle], timeout)
            .map(|(_, line)| line)
            .map_err(|e| format!("`{}` did not appear: {e}", needle.trim()))
    }

    /// Waits until the guest has printed nothing for `quiet`, but no longer
    /// than `timeout`.
    pub fn settle(&mut self, quiet: Duration, timeout: Duration) {
        let deadline = (Instant::now() + timeout).min(self.deadline);
        while self.last_output.elapsed() < quiet
            && Instant::now() < deadline
            && self.pump(Duration::from_millis(50))
        {}
    }

    /// Takes a screenshot, keeps it as `target/<name>.png` and returns it.
    pub fn screenshot(&mut self, name: &str) -> Result<Image> {
        // QEMU's working directory is the target directory.
        let ppm = format!("{name}.ppm");
        self.qmp.screendump(&ppm)?;
        let path = target_dir().join(&ppm);
        let data = read(&path)?;
        let _ = fs::remove_file(&path);
        let image = Image::from_ppm(&data).map_err(|e| format!("{}: {e}", path.display()))?;
        write(&target_dir().join(format!("{name}.png")), &image.to_png())?;
        Ok(image)
    }

    /// Waits until QEMU exits by itself, at most `timeout` (then it is
    /// stopped), and returns the complete boot.
    pub fn finish(mut self, timeout: Duration) -> Boot {
        let deadline = (Instant::now() + timeout).min(self.deadline);
        while self.pump(Duration::from_millis(100)) {
            if Instant::now() >= deadline {
                self.boot.timed_out = true;
                break;
            }
        }
        self.stop();
        std::mem::take(&mut self.boot)
    }

    /// Stops QEMU if it still runs, records how it ended and saves the log.
    fn stop(&mut self) {
        if std::mem::replace(&mut self.stopped, true) {
            return;
        }
        if self.ended {
            self.boot.exit = self.exit_status();
        } else {
            // It had to be stopped: no exit status.
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        while let Ok(line) = self.lines.try_recv() {
            self.push(line);
        }
        let _ = write(
            &target_dir().join(&self.log_name),
            self.boot.raw.join("\n").as_bytes(),
        );
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop();
    }
}
