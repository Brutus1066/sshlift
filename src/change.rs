//! `fix`, `keep`, `undo` and `status`. Linux only.
//!
//! The whole change is one new file, so undoing it is removing that file and
//! reloading sshd. The order is what makes it safe:
//!
//! 1. Write down what will be done, and arm the undo twice: a timer for the
//!    deadline, and a unit that runs at boot before sshd starts.
//! 2. Only then create the file, let sshd check it, and reload.
//! 3. Disarm only after somebody has logged in again from another computer.
//!
//! Whatever happens in between (a crash, a closed window, a power cut), the
//! armed undo does not depend on this process, on SSH or on the network.

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{IsTerminal, Read, Seek, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::kex;
use crate::plan::{self, DROP_IN, Decision};
use crate::server::{self, Outcome, SERVICE, Stop, failed, systemctl};

const HOME: &str = "/var/lib/sshlift";
const UNITS: &str = "/etc/systemd/system";
const TIMER: &str = "sshlift-undo.timer";
const UNDO: &str = "sshlift-undo.service";
const BOOT: &str = "sshlift-undo-boot.service";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    /// The undo is armed. The file may or may not be there yet.
    Armed,
    /// In use, waiting for a new login.
    Waiting,
    Kept,
    Undone,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct State {
    schema_version: u32,
    phase: Phase,
    /// Exactly what we put in the file.
    contents: String,
    before: Vec<String>,
    after: Vec<String>,
    minutes: u32,
    /// When the deadline started. Hundredths of a second since boot, as below.
    #[serde(default)]
    armed_at: u64,
    /// Only later logins count.
    reloaded_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum By {
    You,
    Timer,
    Boot,
}

fn home(name: &str) -> PathBuf {
    Path::new(HOME).join(name)
}

/// A closed window must not stop us halfway, so writing to it may fail.
macro_rules! say {
    ($($arg:tt)*) => { let _ = writeln!(std::io::stdout(), $($arg)*); };
}

pub fn fix(minutes: u32, dry_run: bool) -> Outcome<()> {
    server::need_root()?;
    if let Some(state) = load()?
        && matches!(state.phase, Phase::Armed | Phase::Waiting)
    {
        return Err(Stop::Blocked(format!(
            "a change is still waiting. First run {HOME}/sshlift keep, or {HOME}/sshlift undo"
        )));
    }
    let found = server::inspect()?;
    let time = match minutes {
        1 => "1 minute".to_string(),
        _ => format!("{minutes} minutes"),
    };
    let list = match &found.decision {
        Decision::Nothing(has) => {
            say!(
                "Nothing to do. This server already offers {}.",
                has.join(", ")
            );
            return Ok(());
        }
        Decision::TooOld => {
            return Err(Stop::Blocked(
                "this sshd knows no post-quantum key exchange. Upgrade the operating system".into(),
            ));
        }
        Decision::Change(list) => list.clone(),
    };
    let contents = plan::contents(&list);
    say!("This server offers no post-quantum key exchange, but it can.\n");
    say!("New file   {DROP_IN}");
    for line in contents.lines() {
        say!("         + {line}");
    }
    say!("Then       reload {SERVICE}. Open sessions stay open");
    say!("Undo       by itself after {time}, or at a reboot, unless you confirm");
    say!("           with a new login from another computer");
    if dry_run {
        say!("\nDry run: nothing was changed.");
        return Ok(());
    }
    say!("\nKeep this window open. Have another way in, such as your host's console, in case.");
    if !std::io::stdin().is_terminal() {
        return Err(Stop::Blocked(
            "this needs somebody at a terminal to approve it. Nothing was changed".into(),
        ));
    }
    if !approved() {
        say!("Nothing was changed.");
        return Ok(());
    }

    prepare_home()?;
    let _lock = lock(By::You)?;
    // Time has passed since the plan was made.
    if server::inspect()? != found {
        return Err(Stop::Blocked(
            "the SSH settings changed in the meantime. Run fix again".into(),
        ));
    }
    let mut state = State {
        schema_version: 1,
        phase: Phase::Armed,
        contents,
        before: found.before,
        after: list,
        minutes,
        armed_at: 0,
        reloaded_at: 0,
    };
    if let Err(error) = arm(&mut state) {
        // Nothing has been changed yet, so nothing has to be undone.
        state.phase = Phase::Undone;
        let _ = save(&state);
        disarm();
        return Err(error);
    }
    if let Err(error) = apply(&mut state, &found.dump) {
        say!(
            "Something went wrong, so it is being undone: {}",
            error.text()
        );
        return match undo_locked(Some(state), By::You) {
            Ok(()) => Err(Stop::Failed("undone, SSH is as it was before".into())),
            Err(undo) => Err(Stop::NeedsYou(format!(
                "undoing it failed as well: {}. It will be tried again within {time}. \
                 Do not close this window",
                undo.text()
            ))),
        };
    }
    say!("\nThe change is in use. It will be undone in {time}.");
    say!("Now open a NEW window on your own computer, log in again, and run:\n");
    say!("    sudo {HOME}/sshlift keep\n");
    say!("If you cannot log in, do nothing. The old settings come back by themselves.");
    Ok(())
}

fn approved() -> bool {
    let mut out = std::io::stdout();
    let _ = write!(out, "Type yes to go ahead: ").and_then(|()| out.flush());
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).is_ok() && answer.trim() == "yes"
}

/// Everything the undo needs, on disk and proven to work, before any change.
fn arm(state: &mut State) -> Outcome<()> {
    let own = home("sshlift");
    let program = fs::read("/proc/self/exe").map_err(|e| failed("cannot read this program", e))?;
    server::replace(&own, &program, 0o700)?;
    let version = server::run(&own.display().to_string(), &["--version"])?;
    if version.trim() != concat!("sshlift ", env!("CARGO_PKG_VERSION")) {
        return Err(Stop::Failed("the copy for the undo does not run".into()));
    }
    save(state)?;

    let service = |by: &str, order: &str, install: &str| {
        format!(
            "[Unit]\nDescription=Undo an unconfirmed SSHLift change\n\
             RequiresMountsFor={HOME} /etc/ssh\n{order}\n\
             [Service]\nType=oneshot\nExecStart={HOME}/sshlift undo --by {by}\n\
             Restart=on-failure\nRestartSec=20\nRestartPreventExitStatus=1\n{install}"
        )
    };
    // Apart, because reloading sshd from a unit ordered before it would wait
    // for itself.
    let boot_order = format!("Before={SERVICE}\n");
    let boot_install = "\n[Install]\nWantedBy=multi-user.target\n";
    let timer = format!(
        "[Unit]\nDescription=Deadline for an SSHLift change\n\n\
         [Timer]\nOnActiveSec={}min\nAccuracySec=1s\nUnit={UNDO}\n",
        state.minutes
    );
    for (name, text) in [
        (UNDO, service("timer", "", "")),
        (BOOT, service("boot", &boot_order, boot_install)),
        (TIMER, timer),
    ] {
        server::replace(&Path::new(UNITS).join(name), text.as_bytes(), 0o644)?;
    }
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", BOOT])?;
    systemctl(&["restart", TIMER])?;
    state.armed_at = server::uptime()?;
    is_armed()?;
    server::run("/usr/bin/sync", &[])?;
    fault("armed")
}

fn is_armed() -> Outcome<()> {
    let waiting = server::property(TIMER, "SubState")? == "waiting";
    let at_boot = server::property(BOOT, "UnitFileState")? == "enabled";
    if waiting && at_boot {
        return Ok(());
    }
    Err(Stop::Failed("the automatic undo is not armed".into()))
}

fn apply(state: &mut State, dump: &str) -> Outcome<()> {
    server::create(Path::new(DROP_IN), state.contents.as_bytes(), 0o644)?;
    fault("written")?;
    server::validate()?;
    let now = server::settings()?;
    if plan::key_exchanges(&now) != state.after {
        return Err(Stop::Failed("another file overrules the new one".into()));
    }
    if plan::other_settings(&now) != plan::other_settings(dump) {
        return Err(Stop::Failed("other SSH settings changed as well".into()));
    }
    systemctl(&["reload", SERVICE])?;
    fault("reloaded")?;
    server::wait_for(&now, &state.after)?;
    state.reloaded_at = server::uptime()?;
    state.phase = Phase::Waiting;
    save(state)
}

pub fn keep() -> Outcome<()> {
    server::need_root()?;
    let nothing = || Stop::Failed("no change is waiting to be confirmed".into());
    load()?.ok_or_else(nothing)?;
    let _lock = lock(By::You)?;
    // Read again: the undo may have been first.
    let mut state = load()?.ok_or_else(nothing)?;
    match state.phase {
        Phase::Waiting => {}
        Phase::Kept => {
            say!("Already confirmed.");
            return Ok(());
        }
        Phase::Undone => {
            return Err(Stop::Failed("too late, the change has been undone".into()));
        }
        Phase::Armed => return Err(nothing()),
    }
    if let Err(why) = new_login(state.reloaded_at) {
        return Err(Stop::Failed(format!(
            "{why}. Open a new window on your own computer, log in again, and run this there"
        )));
    }
    if ours(&state)? != Found::Ours {
        return Err(Stop::NeedsYou(format!("{DROP_IN} is not what it was")));
    }
    server::wait_for(&server::settings()?, &state.after)?;
    // From here on the undo leaves it alone, even if we stop right now.
    state.phase = Phase::Kept;
    save(&state)?;
    fault("kept")?;
    disarm();
    say!("Confirmed. This server now offers post-quantum key exchange.");
    say!("To see what your own computer gets, run there: sshlift check THIS-SERVER");
    say!("To go back later: sudo {HOME}/sshlift undo");
    Ok(())
}

/// Finds the SSH connection this process belongs to. It has to be newer than
/// the change, and come from another computer.
fn new_login(reloaded_at: u64) -> Result<(), &'static str> {
    let not_ssh = "this is not an SSH login, or it runs inside tmux or screen";
    let look = |pid: u32| {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        plan::process(&stat)
    };
    let is_sshd = |name: &str| name.starts_with("sshd");
    let listener = server::property(SERVICE, "MainPID").map_err(|_| not_ssh)?;
    let listener: u32 = listener.parse().map_err(|_| not_ssh)?;

    let mut pid = std::process::id();
    let mut above = look(pid).ok_or(not_ssh)?.parent;
    let mut process = look(above).ok_or(not_ssh)?;
    while !is_sshd(&process.name) {
        if process.parent <= 1 {
            return Err(not_ssh);
        }
        pid = above;
        above = process.parent;
        process = look(above).ok_or(not_ssh)?;
    }
    if above == listener {
        return Err(not_ssh);
    }
    // sshd uses several processes for one connection. The first one counts: a
    // window left at its password prompt connected before the change.
    loop {
        if process.started <= reloaded_at {
            return Err("this connection is older than the change, so it proves nothing");
        }
        if process.parent == listener {
            break;
        }
        process = look(process.parent)
            .filter(|p| is_sshd(&p.name))
            .ok_or(not_ssh)?;
    }
    let environment = fs::read(format!("/proc/{pid}/environ")).map_err(|_| not_ssh)?;
    let connection = environment
        .split(|b| *b == 0)
        .find_map(|entry| entry.strip_prefix(b"SSH_CONNECTION="))
        .ok_or(not_ssh)?;
    if plan::is_from_elsewhere(&String::from_utf8_lossy(connection)) {
        return Ok(());
    }
    Err("this login comes from the server itself")
}

pub fn undo(by: By) -> Outcome<()> {
    server::need_root()?;
    if !Path::new(HOME).exists() {
        say!("Nothing to undo.");
        return Ok(());
    }
    let _lock = lock(by)?;
    let Ok(state) = load() else {
        // The undo must still work when its notes are damaged.
        take_back(None, by)?;
        let notes = home("state.json");
        return fs::remove_file(&notes).map_err(|e| failed("state.json", e));
    };
    if by == By::You && state.as_ref().is_some_and(|s| s.phase == Phase::Kept) {
        server::no_unread_edits(&server::settings()?)?;
    }
    undo_locked(state, by)
}

fn undo_locked(state: Option<State>, by: By) -> Outcome<()> {
    match state.as_ref().map(|s| s.phase) {
        Some(Phase::Kept) if by != By::You => {
            disarm();
            Ok(())
        }
        Some(Phase::Undone) => {
            disarm();
            say!("Nothing to undo.");
            Ok(())
        }
        None if by == By::You => {
            say!("Nothing to undo.");
            Ok(())
        }
        _ => take_back(state, by),
    }
}

fn take_back(state: Option<State>, by: By) -> Outcome<()> {
    let found = match &state {
        Some(state) => ours(state)?,
        None => marked()?,
    };
    match found {
        Found::Ours => {
            fs::remove_file(DROP_IN).map_err(|e| failed(DROP_IN, e))?;
            server::sync_folder_of(Path::new(DROP_IN))?;
        }
        Found::Nothing => {}
        Found::Changed => {
            return Err(Stop::NeedsYou(format!(
                "{DROP_IN} was edited by somebody else, so it was left alone. Remove it yourself \
                 and run: sudo systemctl reload {SERVICE}"
            )));
        }
    }
    // Left behind if fix was stopped while writing.
    let _ = fs::remove_file(server::beside(Path::new(DROP_IN)));
    fault("removed")?;
    settle(by)?;
    if let Some(mut state) = state {
        state.phase = Phase::Undone;
        save(&state)?;
    }
    disarm();
    say!("Undone. SSH is back to its own settings.");
    Ok(())
}

/// Makes the running sshd follow its files again.
fn settle(by: By) -> Outcome<()> {
    let active = server::is_active(SERVICE)?;
    if by == By::Boot {
        // Normally sshd has not started yet and will read the right files.
        if active {
            systemctl(&["--no-block", "reload", SERVICE])?;
        }
        return Ok(());
    }
    if active {
        server::validate()?;
        systemctl(&["reload", SERVICE])?;
    } else {
        // It was running when we began, so it should be running now.
        systemctl(&["start", SERVICE])?;
    }
    let dump = server::settings()?;
    server::wait_for(&dump, &plan::key_exchanges(&dump))
}

#[derive(Debug, PartialEq, Eq)]
enum Found {
    Nothing,
    Ours,
    Changed,
}

fn read_drop_in() -> Outcome<Option<String>> {
    match fs::symlink_metadata(DROP_IN) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(failed(DROP_IN, error)),
        Ok(info) if !info.is_file() => Ok(Some(String::new())),
        Ok(_) => fs::read(DROP_IN)
            .map(|bytes| Some(String::from_utf8_lossy(&bytes).into_owned()))
            .map_err(|e| failed(DROP_IN, e)),
    }
}

fn ours(state: &State) -> Outcome<Found> {
    Ok(match read_drop_in()? {
        None => Found::Nothing,
        Some(text) if text == state.contents => Found::Ours,
        Some(_) => Found::Changed,
    })
}

/// Without notes, our first line has to be enough.
fn marked() -> Outcome<Found> {
    Ok(match read_drop_in()? {
        None => Found::Nothing,
        Some(text) if text.starts_with(plan::MARK) => Found::Ours,
        Some(_) => Found::Changed,
    })
}

/// Failing here is harmless: an undo that still runs sees that it is not
/// needed any more.
fn disarm() {
    let _ = systemctl(&["stop", TIMER]);
    let _ = systemctl(&["disable", BOOT]);
    for name in [TIMER, UNDO, BOOT] {
        let _ = fs::remove_file(Path::new(UNITS).join(name));
    }
    let _ = systemctl(&["daemon-reload"]);
}

pub fn status() -> Outcome<()> {
    server::need_root()?;
    let Some(state) = load()? else {
        say!("SSHLift has changed nothing on this server.");
        offers_now();
        return Ok(());
    };
    match state.phase {
        Phase::Armed => {
            say!("A change was started and did not finish. It will be undone.");
        }
        Phase::Waiting => {
            let left = (u64::from(state.minutes) * 60)
                .saturating_sub(server::uptime()?.saturating_sub(state.armed_at) / 100);
            say!("A change is in use and will be undone in about {left} seconds.");
            say!(
                "To keep it, log in again from another computer and run: sudo {HOME}/sshlift keep"
            );
        }
        Phase::Kept => {
            say!("The change in {DROP_IN} was confirmed.");
            if ours(&state)? != Found::Ours {
                say!("The file has been edited or removed since.");
            }
        }
        Phase::Undone => {
            say!("The last change was undone.");
        }
    }
    offers_now();
    Ok(())
}

/// What the running sshd says, whatever our notes say.
fn offers_now() {
    match server::settings().map(|dump| server::live(&dump)) {
        Ok(Ok(mut offer)) => {
            offer.retain(|name| kex::is_hybrid(name));
            if offer.is_empty() {
                say!("Right now it offers no post-quantum key exchange.");
            } else {
                say!("Right now it offers {}.", offer.join(", "));
            }
        }
        _ => {
            say!("What it offers right now could not be checked.");
        }
    }
}

fn prepare_home() -> Outcome<()> {
    match DirBuilder::new().mode(0o700).create(HOME) {
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(failed(HOME, error));
        }
        _ => {}
    }
    if fs::symlink_metadata(HOME).is_ok_and(|info| info.is_dir()) {
        return server::trusted(Path::new(HOME));
    }
    Err(Stop::Blocked(format!("{HOME} is not a folder")))
}

fn load() -> Outcome<Option<State>> {
    let path = home("state.json");
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| failed(&path.display().to_string(), e)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(failed(&path.display().to_string(), error)),
    }
}

fn save(state: &State) -> Outcome<()> {
    let text = serde_json::to_vec_pretty(state).map_err(|e| failed("state", e))?;
    server::replace(&home("state.json"), &text, 0o600)
}

/// One at a time, for as long as the returned file is open.
fn lock(by: By) -> Outcome<File> {
    let path = home("lock");
    let error = |e: std::io::Error| failed("lock", e);
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(error)?;
    for second in 0..120 {
        match file.try_lock() {
            Ok(()) => {
                file.set_len(0)
                    .and_then(|()| file.rewind())
                    .and_then(|()| write!(file, "{}", std::process::id()))
                    .map_err(error)?;
                return Ok(file);
            }
            Err(TryLockError::WouldBlock) if by == By::You => {
                return Err(Stop::Failed("another sshlift is busy. Try again".into()));
            }
            Err(TryLockError::WouldBlock) => {
                // A `fix` stopped with Ctrl+Z would block the undo for ever.
                if second == 60 {
                    let mut holder = String::new();
                    let _ = file
                        .rewind()
                        .and_then(|()| file.read_to_string(&mut holder));
                    if let Ok(pid) = holder.trim().parse::<u32>() {
                        // The shell's own, since small systems have no kill program.
                        let _ = server::run(
                            "/bin/sh",
                            &["-c", "kill -KILL \"$1\"", "sh", &pid.to_string()],
                        );
                    }
                }
            }
            Err(TryLockError::Error(e)) => return Err(error(e)),
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Err(Stop::Failed("another sshlift does not finish".into()))
}

/// Lets the lab break things at an exact moment. Not in normal builds.
#[cfg(feature = "faults")]
fn fault(at: &str) -> Outcome<()> {
    let wanted = fs::read_to_string("/run/sshlift-fault").unwrap_or_default();
    match wanted.trim().split_once(':') {
        Some(("kill", place)) if place == at => std::process::abort(),
        Some(("fail", place)) if place == at => {
            let _ = fs::remove_file("/run/sshlift-fault");
            Err(Stop::Failed(format!("made to fail at {at}")))
        }
        Some(("hang", place)) if place == at => loop {
            std::thread::sleep(Duration::from_secs(60));
        },
        _ => Ok(()),
    }
}

#[cfg(not(feature = "faults"))]
fn fault(_: &str) -> Outcome<()> {
    Ok(())
}
