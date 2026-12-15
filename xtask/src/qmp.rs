//! A client for the QEMU Machine Protocol (QMP), QEMU's JSON control channel.
//!
//! The scenarios use it like a person at the machine: keys on the PS/2 keyboard,
//! moves and clicks of the PS/2 mouse, and screenshots. QEMU listens on a TCP
//! port on the loopback interface (`-qmp tcp:127.0.0.1:<port>,server=on,wait=off`);
//! every message is one line of JSON.

use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use crate::Result;
use crate::json::{Json, object};

/// How long QEMU may take to answer one command (a screenshot included).
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);
/// Pause after every key press and release. The kernel polls the keyboard
/// controller on its timer tick, and QEMU's PS/2 device holds 16 bytes: paced
/// like this, no key is ever dropped, and every key reaches the guest as a
/// press and, later, a release, like from a person.
const KEY_PAUSE: Duration = Duration::from_millis(40);
/// Longest mouse move per event and axis. A PS/2 packet carries at most 127
/// units; QEMU splits longer moves, but only while its 16-byte queue has room.
const MOVE_STEP: i64 = 100;
/// Pause after every mouse event, for the same reason as [`KEY_PAUSE`].
const MOVE_PAUSE: Duration = Duration::from_millis(30);
/// Pause after a mouse button changes.
const BUTTON_PAUSE: Duration = Duration::from_millis(150);

/// A TCP port on the loopback interface that nobody listens on right now (for
/// QEMU's QMP server).
pub fn free_port() -> Result<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| format!("finding a free TCP port: {e}"))?;
    let address = listener.local_addr().map_err(|e| e.to_string())?;
    Ok(address.port())
}

/// A QMP connection, ready for commands.
pub struct Qmp {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    /// Names of the asynchronous events QEMU sent (`SHUTDOWN`, `RESET`, ...).
    pub events: Vec<String>,
}

impl Qmp {
    /// Connects to the QMP server on `port` and negotiates capabilities. QEMU
    /// opens the port a moment after it starts, so the connection is retried
    /// until `timeout`, as long as `running` says that QEMU still runs.
    pub fn connect(port: u16, timeout: Duration, mut running: impl FnMut() -> bool) -> Result<Qmp> {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let deadline = Instant::now() + timeout;
        let stream = loop {
            match TcpStream::connect_timeout(&address, Duration::from_secs(1)) {
                Ok(stream) => break stream,
                Err(e) if !running() => {
                    return Err(format!(
                        "QEMU exited before its QMP server on port {port} answered ({e})"
                    ));
                }
                Err(e) if Instant::now() >= deadline => {
                    return Err(format!(
                        "no QMP server on port {port} after {} s ({e})",
                        timeout.as_secs()
                    ));
                }
                Err(_) => thread::sleep(Duration::from_millis(100)),
            }
        };
        let fail = |e: std::io::Error| format!("QMP connection: {e}");
        stream
            .set_read_timeout(Some(ANSWER_TIMEOUT))
            .map_err(fail)?;
        stream.set_nodelay(true).map_err(fail)?;
        let writer = stream.try_clone().map_err(fail)?;
        let mut qmp = Qmp {
            reader: BufReader::new(stream),
            writer,
            events: Vec::new(),
        };
        let greeting = qmp.receive().map_err(|e| format!("QMP greeting: {e}"))?;
        if greeting.get("QMP").is_none() {
            return Err(format!("not a QMP greeting: {greeting}"));
        }
        qmp.execute("qmp_capabilities", None)?;
        Ok(qmp)
    }

    /// Reads the next message.
    fn receive(&mut self) -> Result<Json> {
        let mut line = String::new();
        loop {
            line.clear();
            match self.reader.read_line(&mut line) {
                Ok(0) => return Err("QEMU closed the connection".into()),
                Ok(_) if line.trim().is_empty() => {}
                Ok(_) => return Json::parse(&line),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Err(format!(
                        "no answer from QEMU within {} s",
                        ANSWER_TIMEOUT.as_secs()
                    ));
                }
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    /// Runs `command` with `arguments` and returns QEMU's answer (the value of
    /// its `return` member). Events that arrive meanwhile are kept in
    /// [`Qmp::events`].
    pub fn execute(&mut self, command: &str, arguments: Option<Json>) -> Result<Json> {
        let mut message = vec![("execute".to_string(), Json::from(command))];
        if let Some(arguments) = arguments {
            message.push(("arguments".to_string(), arguments));
        }
        let text = format!("{}\n", Json::Object(message));
        self.writer
            .write_all(text.as_bytes())
            .map_err(|e| format!("QMP {command}: {e}"))?;
        loop {
            let answer = self.receive().map_err(|e| format!("QMP {command}: {e}"))?;
            if let Some(event) = answer.get("event") {
                self.events.push(event.as_str().unwrap_or("?").to_string());
            } else if let Some(value) = answer.get("return") {
                return Ok(value.clone());
            } else if let Some(error) = answer.get("error") {
                let field = |name| error.get(name).and_then(Json::as_str).unwrap_or("?");
                return Err(format!(
                    "QMP {command}: {}: {}",
                    field("class"),
                    field("desc")
                ));
            } else {
                return Err(format!("QMP {command}: unexpected answer {answer}"));
            }
        }
    }

    /// Writes the machine's screen to `file` as a PPM picture. A relative path
    /// is relative to QEMU's working directory.
    pub fn screendump(&mut self, file: &str) -> Result<()> {
        let arguments = object([("filename", file.into())]);
        self.execute("screendump", Some(arguments)).map(drop)
    }

    /// Sends input events, as if from the machine's keyboard and mouse.
    fn send(&mut self, events: Vec<Json>) -> Result<()> {
        let arguments = object([("events", events.into())]);
        self.execute("input-send-event", Some(arguments)).map(drop)
    }

    /// Presses (`down`) or releases a key, by its QEMU name (`QKeyCode`:
    /// `a`, `ret`, `shift`, `ctrl`, `alt`, `meta_l`, `esc`, `down`, `f4`, ...).
    pub fn key(&mut self, qcode: &str, down: bool) -> Result<()> {
        let key = object([("type", "qcode".into()), ("data", qcode.into())]);
        let data = object([("down", down.into()), ("key", key)]);
        self.send(vec![object([("type", "key".into()), ("data", data)])])?;
        thread::sleep(KEY_PAUSE);
        Ok(())
    }

    /// Presses `keys` in order and releases them in reverse order: one key, or
    /// a combination such as `["ctrl", "alt", "t"]`.
    pub fn chord(&mut self, keys: &[&str]) -> Result<()> {
        for key in keys {
            self.key(key, true)?;
        }
        for key in keys.iter().rev() {
            self.key(key, false)?;
        }
        Ok(())
    }

    /// Types `text` on a keyboard with the US layout (`\n` is Enter).
    pub fn type_text(&mut self, text: &str) -> Result<()> {
        for c in text.chars() {
            match key_for(c) {
                Some((key, false)) => self.chord(&[key])?,
                Some((key, true)) => self.chord(&["shift", key])?,
                None => return Err(format!("no key types {c:?}")),
            }
        }
        Ok(())
    }

    /// Moves the mouse `dx` units to the right and `dy` units down.
    pub fn move_mouse(&mut self, dx: i64, dy: i64) -> Result<()> {
        let (mut dx, mut dy) = (dx, dy);
        while dx != 0 || dy != 0 {
            let (x, y) = (
                dx.clamp(-MOVE_STEP, MOVE_STEP),
                dy.clamp(-MOVE_STEP, MOVE_STEP),
            );
            let mut events = Vec::new();
            for (axis, value) in [("x", x), ("y", y)] {
                if value != 0 {
                    let data = object([("axis", axis.into()), ("value", value.into())]);
                    events.push(object([("type", "rel".into()), ("data", data)]));
                }
            }
            self.send(events)?;
            thread::sleep(MOVE_PAUSE);
            (dx, dy) = (dx - x, dy - y);
        }
        Ok(())
    }

    /// Presses (`down`) or releases the left mouse button.
    pub fn left_button(&mut self, down: bool) -> Result<()> {
        let data = object([("down", down.into()), ("button", "left".into())]);
        self.send(vec![object([("type", "btn".into()), ("data", data)])])?;
        thread::sleep(BUTTON_PAUSE);
        Ok(())
    }

    /// Clicks the left mouse button.
    pub fn click(&mut self) -> Result<()> {
        self.left_button(true)?;
        self.left_button(false)
    }
}

/// The key (QEMU's `QKeyCode` name) that types `c` on a US keyboard, and
/// whether Shift must be held for it.
pub fn key_for(c: char) -> Option<(&'static str, bool)> {
    const LETTERS: [&str; 26] = [
        "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r",
        "s", "t", "u", "v", "w", "x", "y", "z",
    ];
    const DIGITS: [&str; 10] = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"];
    /// What the digit keys type with Shift, from 0 to 9.
    const SHIFTED_DIGITS: &str = ")!@#$%^&*(";
    /// Other keys: without Shift, with Shift, name.
    const PUNCTUATION: [(char, char, &str); 11] = [
        ('-', '_', "minus"),
        ('=', '+', "equal"),
        ('[', '{', "bracket_left"),
        (']', '}', "bracket_right"),
        (';', ':', "semicolon"),
        ('\'', '"', "apostrophe"),
        ('`', '~', "grave_accent"),
        ('\\', '|', "backslash"),
        (',', '<', "comma"),
        ('.', '>', "dot"),
        ('/', '?', "slash"),
    ];
    let index = |base: char| c as usize - base as usize;
    match c {
        'a'..='z' => Some((LETTERS[index('a')], false)),
        'A'..='Z' => Some((LETTERS[index('A')], true)),
        '0'..='9' => Some((DIGITS[index('0')], false)),
        ' ' => Some(("spc", false)),
        '\n' => Some(("ret", false)),
        '\t' => Some(("tab", false)),
        '\u{8}' => Some(("backspace", false)),
        _ => SHIFTED_DIGITS
            .find(c)
            .map(|digit| (DIGITS[digit], true))
            .or_else(|| {
                PUNCTUATION.iter().find_map(|&(plain, shifted, key)| {
                    (c == plain || c == shifted).then_some((key, c == shifted))
                })
            }),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::thread;
    use std::time::Duration;

    use super::{Qmp, key_for};
    use crate::json::Json;

    #[test]
    fn every_printable_character_has_a_key() {
        for c in (0x20u8..0x7f).map(char::from) {
            assert!(key_for(c).is_some(), "no key for {c:?}");
        }
        assert_eq!(key_for('a'), Some(("a", false)));
        assert_eq!(key_for('Q'), Some(("q", true)));
        assert_eq!(key_for('5'), Some(("5", false)));
        assert_eq!(key_for('%'), Some(("5", true)));
        assert_eq!(key_for(')'), Some(("0", true)));
        assert_eq!(key_for(' '), Some(("spc", false)));
        assert_eq!(key_for('\n'), Some(("ret", false)));
        assert_eq!(key_for('_'), Some(("minus", true)));
        assert_eq!(key_for('"'), Some(("apostrophe", true)));
        assert_eq!(key_for('/'), Some(("slash", false)));
        assert_eq!(key_for('é'), None);
        assert_eq!(key_for('\u{7f}'), None);
    }

    /// A QMP server that greets, answers the capabilities negotiation, sends
    /// an event before answering the next command, and refuses the one after.
    fn fake_qemu(listener: TcpListener) -> Vec<String> {
        let (stream, _) = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        let mut received = Vec::new();
        let mut answer = |text: &[u8]| {
            writer.write_all(text).unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            received.push(line);
        };
        answer(b"{\"QMP\": {\"version\": {}, \"capabilities\": [\"oob\"]}}\r\n");
        answer(b"{\"return\": {}}\r\n");
        answer(
            b"{\"event\": \"RESUME\", \"timestamp\": {\"seconds\": 1}}\r\n\r\n{\"return\": {}}\r\n",
        );
        writer
            .write_all(
                b"{\"error\": {\"class\": \"GenericError\", \"desc\": \"no such file\"}}\r\n",
            )
            .unwrap();
        received
    }

    #[test]
    fn talks_qmp() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || fake_qemu(listener));

        let mut qmp = Qmp::connect(port, Duration::from_secs(10), || true).unwrap();
        qmp.key("ctrl", true).unwrap();
        assert_eq!(qmp.events, ["RESUME"]);
        let error = qmp.screendump("x.ppm").unwrap_err();
        assert_eq!(error, "QMP screendump: GenericError: no such file");

        let received = server.join().unwrap();
        let parsed: Vec<Json> = received.iter().map(|l| Json::parse(l).unwrap()).collect();
        assert_eq!(parsed[0].to_string(), r#"{"execute":"qmp_capabilities"}"#);
        assert_eq!(
            parsed[1].to_string(),
            r#"{"execute":"input-send-event","arguments":{"events":[{"type":"key","data":{"down":true,"key":{"type":"qcode","data":"ctrl"}}}]}}"#
        );
        assert_eq!(
            parsed[2].to_string(),
            r#"{"execute":"screendump","arguments":{"filename":"x.ppm"}}"#
        );
    }

    #[test]
    fn gives_up_when_qemu_is_gone() {
        let port = super::free_port().unwrap();
        let error = Qmp::connect(port, Duration::from_secs(10), || false).err();
        assert!(error.is_some_and(|e| e.contains("QEMU exited")));
    }
}
