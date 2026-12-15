# The desktop

Kalkan boots into a graphical desktop when the boot configuration says
`cmdline: desktop` (`cargo xtask run --window`, the USB image): windows, a
a dock, a start menu and a few apps, driven by mouse and keyboard.

The desktop is **not part of the kernel**, and it is **not trusted**. It is an
ordinary process started from a verified boot image (`desktop`), holding exactly
five capabilities (`libkalkan::desktop::slot`):

| Slot | Capability | Rights | What it allows |
|---|---|---|---|
| 1 | the root task's desktop endpoint, badged | `-w--` | asking the root task for things ([requests](#requests)) |
| 2 | the console | `rw--` | keyboard and mouse events; lines for the serial log |
| 3 | the screen | `rw--` | drawing every pixel above the kernel's strip |
| 4 | its own address space | `-w--` | mapping the screen |
| 5 | a notification | `rw--` | sleeping until input arrives |

It has no memory budget, cannot create or reach any other process, and cannot
pass any of its capabilities on (none carries `GRANT`). A compromised desktop
can draw anything above the strip and read the keyboard — and nothing more. (On
a *test* kernel, `READ` on the console also answers the diagnostic calls
`kernel_stats` and `kernel_layout`: test kernels are built to be attacked. A
production kernel has neither.)

## The screen

```
+---------------------------------------------------------------+
|  wallpaper, desktop icons, windows                            |
|                                                               |
|                                                               |
|            ( Kalkan | Terminal  Tasks  Security  About )      |  the dock
|                                              [ 172/172 passed ]|  status capsule
+===============================================================+
| kernel | [kernel] process 'job03' killed: page fault ...      |  strip (kernel only)
+---------------------------------------------------------------+
```


* **The kernel's strip** at the bottom is drawn by the kernel alone. The screen
  capability maps every row *above* it, page-aligned, so the desktop cannot
  write a single pixel there: what appears in the strip really comes from the
  kernel, and a malicious program cannot fake a kernel message. While any
  screen mapping exists, the kernel's console shows its latest line in the
  strip; when the last mapping goes (the desktop exits or dies), the kernel's
  console takes the whole screen back.
* **The look.** A deep indigo wallpaper with a glass shield, windows with
  rounded corners, soft shadows and a lit title bar, and a floating dock and
  status capsule of glass: panels are a dark tint over what is behind them, a
  faint white gradient from above and a hairline of light around them. Every
  shape is drawn per pixel from a signed distance (rounded rectangles, circles,
  segments, a shield), in integers, so edges are smooth and nothing is stored
  but code. The icons are rounded tiles lit from above with a white glyph.
  Text is Roboto (the interface) and Roboto Mono (the terminal), baked into
  anti-aliased coverage maps by `gui/tools/bake_font.py`; both are Apache 2.0
  (see `gui/src/fontdata/NOTICE`).
* **The desktop** never reads video memory. It composes each changed rectangle
  in ordinary memory, a band of rows at a time, and copies the result to the
  screen, so nothing flickers and a full frame never needs a full-screen buffer.

## Input

The desktop switches console input to event mode (`input_mode`) and binds its
notification (`console_notify`); between events the CPU is halted. Keyboard,
PS/2 mouse and serial line all deliver events (`kcore::abi::input`). One mouse
unit moves the pointer by one pixel (no acceleration); the pointer starts in the
middle of the screen and stays on it.

| Keys | Action |
|---|---|
| Windows key (pressed and released alone), Ctrl+Esc | open or close the start menu |
| Up, Down, Enter, Esc | choose in the start menu, open, close it |
| Alt+Tab | switch to the window that had the focus before (Tab again, Alt still held: further back; with Shift: the other way) |
| Alt+F4 | close the focused window |
| Ctrl+Alt+T | open a Terminal |

* The start menu lists, from the top: Terminal, Task Manager, Security Center,
  About Kalkan and — below a separator — Shut down, which shuts down at once
  (no confirmation). When the menu opens, Terminal is selected. Enter or a click
  opens an entry and closes the menu; Esc, the Windows key, Ctrl+Esc or a click
  elsewhere closes it.
* Every app has one window: opening an app that is already open restores and
  focuses its window. A newly opened window has the focus.
* Alt+Tab switches to the window that had the focus before, as on Windows.
* A window stays where it is dropped as long as its title bar remains on the
  screen above the dock; the desktop pushes it back just enough otherwise.
* The Terminal numbers jobs like the shell: `job 1` is the first job slot.
* Beyond these, the dock's buttons open, restore, focus and minimize their windows,
  a double click on a title bar maximizes, windows resize from their right and
  bottom edges, the desktop icons open with a double click, and every app has
  keys of its own (the Terminal's `help` lists its commands; `shutdown` is the
  same as `exit`). There is no clock in user space: a double click is two
  presses on the same spot with nothing in between.

## Apps

| App | What it shows |
|---|---|
| **Terminal** | the shell's commands: `help`, `ps`, `attacks`, `attack <n>`, `spin`, `kill <job>`, `caps`, `mem`, `clear`, `exit` (shuts down) |
| **Task Manager** | the root task, the desktop and the jobs, with their states; start a spinning process, end a job |
| **Security Center** | the result of the boot-time security suite, and every attack with a button that runs it in a new process and shows how the kernel stopped it |
| **About Kalkan** | the version, and the desktop's own five capabilities, read with `cap_info` |

## Requests

Everything that needs authority is a request to the root task:
`call(ENDPOINT, [request, argument, 0, 0])`, answered with
`[status, result, result, result]`. The list, with the meaning of every word,
is `libkalkan::desktop::request`. The root task answers before it does anything
that could take long (it may not receive another message while it owes the
desktop an answer): a request that starts a process returns once the process
runs, and the next request waits until the root task is free. Unknown requests,
requests that come with a capability and job indices beyond the last are refused
with `EINVAL`. Once it has answered `SHUTDOWN`, the root task stops the jobs and
the desktop at once, so the desktop logs `shutdown` *before* it asks.

The desktop has an endpoint of its own (`user/init/src/desktop.rs`): the jobs it
starts report to the root task's endpoint like the shell's jobs, so no job can
send the root task a desktop request, and supervising a job never consumes one.
If the desktop faults or exits, the root task reports it, switches input back to
lines, stops the desktop's jobs and falls back to the text shell. A machine
without a screen gets the shell straight away.

## Serial log (what the tests read)

The desktop prints one line for every action to the serial log through its
console capability (the kernel prefixes `[desktop] `):

| Line | When |
|---|---|
| `ready <W>x<H>, start button <x>,<y> <w>x<h>` | the first frame is on the screen (`H`: rows the desktop draws) |
| `menu open` / `menu close` | the start menu opened / closed (for any reason, also when an entry is chosen: `menu close` comes first) |
| `open <App> at <x>,<y> size <w>x<h>` | a window opened (outer frame, title bar included) |
| `focus <App>` / `close <App>` | an open window got the focus (not printed for a window that just opened) / a window closed |
| `move <App> to <x>,<y>` | a window drag ended |
| `terminal: <line>` | a command was entered in a Terminal (the trimmed line, before it runs) |
| `attack <n>: <outcome>` | an attack process ended; `<outcome>` is exactly what the shell prints after `result: ` |
| `shutdown` | the user shut the system down, from the start menu or with the Terminal's `exit` (printed before the `SHUTDOWN` request) |
| `error: <text>` | something failed |

`<App>` is `Terminal`, `Task Manager`, `Security Center` or `About Kalkan`. A
window's title bar is its top 28 pixels; dragging it anywhere left of the
buttons moves the window.
