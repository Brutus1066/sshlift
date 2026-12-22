//! The sshd on this machine: what it runs with, and careful access to the few
//! files involved. Linux only.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use crate::{kex, plan, probe};

const SSHD: &str = "/usr/sbin/sshd";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// Part of coreutils. Gives up on a command that hangs.
const TIMEOUT: &str = "/usr/bin/timeout";
pub const SERVICE: &str = "ssh.service";

#[derive(Debug)]
pub enum Stop {
    /// This system is not one we can change safely. Nothing was done.
    Blocked(String),
    Failed(String),
    /// Somebody has to look at it.
    NeedsYou(String),
}

impl Stop {
    pub fn text(&self) -> &str {
        match self {
            Self::Blocked(text) | Self::Failed(text) | Self::NeedsYou(text) => text,
        }
    }
}

pub type Outcome<T> = Result<T, Stop>;

fn blocked<T>(why: impl Into<String>) -> Outcome<T> {
    Err(Stop::Blocked(why.into()))
}

pub fn failed(what: &str, error: impl std::fmt::Display) -> Stop {
    Stop::Failed(format!("{what}: {error}"))
}

/// Runs a program by its full path, with nothing inherited from the caller.
pub fn run(program: &str, args: &[&str]) -> Outcome<String> {
    let done = Command::new(TIMEOUT)
        .args(["-k", "5", "30", program])
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| failed(program, e))?;
    if done.status.success() {
        return Ok(String::from_utf8_lossy(&done.stdout).into_owned());
    }
    let said = String::from_utf8_lossy(&done.stderr);
    let said: String = said
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(600)
        .collect();
    let why = match done.status.code() {
        Some(124) => "no answer in 30 seconds",
        _ => said.trim(),
    };
    Err(failed(&format!("{program} {}", args.join(" ")), why))
}

pub fn systemctl(args: &[&str]) -> Outcome<String> {
    run(SYSTEMCTL, args)
}

/// One property of a unit, without its name.
pub fn property(unit: &str, name: &str) -> Outcome<String> {
    let shown = systemctl(&["show", unit, "-p", name])?;
    let value = shown.trim().strip_prefix(name).unwrap_or("");
    Ok(value.strip_prefix('=').unwrap_or("").to_string())
}

/// The same, for a property that may be there more than once.
fn property_all(unit: &str, name: &str) -> Outcome<Vec<String>> {
    let shown = systemctl(&["show", unit, "-p", name])?;
    let start = format!("{name}=");
    let values = shown.lines().filter_map(|line| line.strip_prefix(&start));
    Ok(values.map(String::from).collect())
}

pub fn is_active(unit: &str) -> Outcome<bool> {
    Ok(property(unit, "ActiveState")? == "active")
}

/// Everything sshd would use if it read its files now.
pub fn settings() -> Outcome<String> {
    run(SSHD, &["-T"])
}

pub fn validate() -> Outcome<()> {
    run(SSHD, &["-t"]).map(|_| ())
}

/// The hybrids this sshd accepts, found by asking it and not by its version.
fn supported() -> Vec<&'static str> {
    let accepts = |name: &&&str| run(SSHD, &["-T", "-o", &format!("KexAlgorithms={name}")]).is_ok();
    plan::ADDED.iter().filter(accepts).copied().collect()
}

/// What the running sshd really offers, seen from outside.
pub fn live(dump: &str) -> Result<Vec<String>, String> {
    let mut last = "no address to reach sshd on".to_string();
    for (host, port) in plan::local_addresses(dump) {
        match probe::probe(&host, port, Duration::from_secs(5)) {
            Ok(offer) => {
                let mut kex = offer.kex;
                kex.retain(|name| !kex::is_marker(name));
                return Ok(kex);
            }
            Err(why) => last = why,
        }
    }
    Err(last)
}

/// Waits for the running sshd to offer exactly this, as after a reload.
pub fn wait_for(dump: &str, wanted: &[String]) -> Outcome<()> {
    let mut last = String::new();
    for _ in 0..8 {
        match live(dump) {
            Ok(offer) if offer == wanted => return Ok(()),
            Ok(_) => last = "it offers a different list".into(),
            Err(why) => last = why,
        }
        std::thread::sleep(Duration::from_millis(700));
    }
    Err(failed("the running sshd did not take the change", last))
}

#[derive(Debug, PartialEq, Eq)]
pub struct Inspection {
    pub dump: String,
    pub before: Vec<String>,
    pub decision: plan::Decision,
}

/// Looks, changes nothing, and refuses anything it does not fully recognise.
pub fn inspect() -> Outcome<Inspection> {
    need_root()?;
    if !Path::new("/run/systemd/system").is_dir() {
        return blocked("this system does not run systemd, which the automatic undo needs");
    }
    let release = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let is_known = release.lines().any(|line| {
        line.split_once('=').is_some_and(|(key, value)| {
            let mut words = value.trim_matches('"').split_whitespace();
            (key == "ID" || key == "ID_LIKE") && words.any(|w| w == "debian" || w == "ubuntu")
        })
    });
    if !is_known {
        return blocked(
            "only Debian, Ubuntu and systems based on them are supported. On Fedora, RHEL and \
             systems based on them, the key exchanges come from crypto-policies",
        );
    }
    if fs::read_to_string("/proc/sys/crypto/fips_enabled").is_ok_and(|v| v.trim() == "1") {
        return blocked("this system is in FIPS mode, so its key exchanges are not ours to change");
    }
    for path in [
        SSHD,
        SYSTEMCTL,
        TIMEOUT,
        "/etc/ssh",
        "/etc/ssh/sshd_config",
        "/etc/ssh/sshd_config.d",
    ] {
        trusted(Path::new(path))?;
    }

    if !is_active(SERVICE)? {
        return blocked(format!("{SERVICE} is not running"));
    }
    let start = systemctl(&["show", SERVICE, "-p", "ExecStart"])?;
    let usual = ["/usr/sbin/sshd -D $SSHD_OPTS", "/usr/sbin/sshd -D"];
    if !plan::exec_start(&start).is_some_and(|command| usual.contains(&command)) {
        return blocked(format!("{SERVICE} starts sshd in an unusual way"));
    }
    let defaults = fs::read_to_string("/etc/default/ssh").unwrap_or_default();
    let has_options = defaults.lines().any(|line| {
        let value = line.trim().strip_prefix("SSHD_OPTS=");
        value.is_some_and(|v| !v.trim_matches(['"', '\'', ' ']).is_empty())
    });
    if has_options || property(SERVICE, "Environment")?.contains("SSHD_OPTS") {
        return blocked("sshd is started with extra options in SSHD_OPTS");
    }

    let options = property_all(SERVICE, "EnvironmentFiles")?;
    let mut files = options.iter().filter_map(|v| v.split_whitespace().next());
    if let Some(file) = files.find(|file| *file != "/etc/default/ssh") {
        return blocked(format!("sshd may get extra options from {file}"));
    }

    let dump = settings()?;
    let before = plan::key_exchanges(&dump);
    let running =
        live(&dump).map_err(|why| failed("cannot reach the sshd on this machine", why))?;
    if running != before {
        return blocked(
            "the running sshd does not match its settings files. Someone may have edited them \
             without reloading. Sort that out first",
        );
    }
    no_unread_edits(&dump)?;
    let decision = plan::decide(&before, &supported());
    if let plan::Decision::Change(list) = &decision {
        let main = fs::read_to_string("/etc/ssh/sshd_config")
            .map_err(|e| failed("/etc/ssh/sshd_config", e))?;
        if let Err(why) = plan::drop_in_wins(&main) {
            return blocked(format!(
                "{why}, so a new file would have no effect. You can change it by hand to:\n\
                 KexAlgorithms {}",
                list.join(",")
            ));
        }
        if fs::symlink_metadata(plan::DROP_IN).is_ok() {
            return blocked(format!("{} already exists", plan::DROP_IN));
        }
        read_before_ours()?;
        // sshd itself has to agree with the exact list.
        let tried = run(
            SSHD,
            &["-T", "-o", &format!("KexAlgorithms={}", list.join(","))],
        )?;
        if plan::key_exchanges(&tried) != *list {
            return blocked("sshd reads the new list differently than intended");
        }
    }
    Ok(Inspection {
        dump,
        before,
        decision,
    })
}

/// sshd takes the first value it reads, and reads this folder by name.
fn read_before_ours() -> Outcome<()> {
    let ours = Path::new(plan::DROP_IN);
    let folder = ours.parent().unwrap_or(Path::new("/"));
    let error = |e| failed(&folder.display().to_string(), e);
    for entry in fs::read_dir(folder).map_err(error)? {
        let path = entry.map_err(error)?.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if !plan::fits("*.conf", &name) || path.as_path() >= ours {
            continue;
        }
        let text = fs::read(&path).map_err(|e| failed(&path.display().to_string(), e))?;
        if let Some(line) = plan::could_win(&String::from_utf8_lossy(&text)) {
            return blocked(format!(
                "line {line} of {} is read before the new file and may overrule it",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Everything sshd reads when it loads: its settings, whatever they include,
/// the folders where a file may have come or gone, and the host keys.
fn read_at_load(dump: &str) -> Outcome<BTreeSet<PathBuf>> {
    let mut paths = BTreeSet::from([PathBuf::from("/etc/ssh/sshd_config.d")]);
    let keys = plan::settings(dump, "hostkey").map(PathBuf::from);
    paths.extend(keys.filter(|path| path.exists()));
    let mut to_read = vec![PathBuf::from("/etc/ssh/sshd_config")];
    while let Some(path) = to_read.pop() {
        if !paths.insert(path.clone()) {
            continue;
        }
        let text = fs::read(&path).map_err(|e| failed(&path.display().to_string(), e))?;
        for pattern in plan::includes(&String::from_utf8_lossy(&text)) {
            let (folder, name) = pattern.rsplit_once('/').unwrap_or(("", &pattern));
            if pattern.contains(['[', '\\']) || folder.contains(['*', '?']) {
                return blocked(format!(
                    "{} includes {pattern}, and SSHLift cannot tell which files that means",
                    path.display()
                ));
            }
            if !name.contains(['*', '?']) {
                to_read.extend(Some(PathBuf::from(&pattern)).filter(|file| file.is_file()));
                continue;
            }
            let folder = Path::new(folder);
            let error = |e| failed(&folder.display().to_string(), e);
            let entries = match fs::read_dir(folder) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                entries => entries.map_err(error)?,
            };
            paths.insert(folder.into());
            for entry in entries {
                let file = entry.map_err(error)?.path();
                let is_named = file
                    .file_name()
                    .is_some_and(|n| plan::fits(name, &n.to_string_lossy()));
                if is_named && file.is_file() {
                    to_read.push(file);
                }
            }
        }
    }
    Ok(paths)
}

/// Our reload would also switch on whatever somebody edited and never loaded,
/// such as a login rule, and our undo would not take that back.
pub fn no_unread_edits(dump: &str) -> Outcome<()> {
    let paths = read_at_load(dump)?;
    // Set by every start and reload, in microseconds since boot.
    let loaded = property(SERVICE, "StateChangeTimestampMonotonic")?;
    let loaded: u64 = loaded
        .parse()
        .map_err(|e| failed("cannot tell when sshd read its settings", e))?;
    let since_load =
        Duration::from_millis(uptime()? * 10).saturating_sub(Duration::from_micros(loaded));
    for path in paths {
        let error = |e| failed(&path.display().to_string(), e);
        let of = |info: fs::Metadata| {
            // The change time, because `cp -p` and others set the other one.
            Duration::new(info.ctime().max(0) as u64, info.ctime_nsec() as u32)
        };
        // Of a link, and of what it leads to.
        let changed = of(fs::metadata(&path).map_err(error)?)
            .max(of(fs::symlink_metadata(&path).map_err(error)?));
        let since_change = (SystemTime::UNIX_EPOCH + changed)
            .elapsed()
            .unwrap_or_default();
        if since_change < since_load {
            return blocked(format!(
                "{} changed after sshd last read its settings, and a reload would switch that on \
                 too. If it is meant to be there, run: sudo systemctl reload {SERVICE}\n\
                 Then check that you can still log in, and try again",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Hundredths of a second since boot, as in `/proc/PID/stat`.
pub fn uptime() -> Outcome<u64> {
    let text = fs::read_to_string("/proc/uptime").map_err(|e| failed("/proc/uptime", e))?;
    let seconds = text
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok());
    let seconds = seconds.ok_or_else(|| Stop::Failed("cannot read /proc/uptime".into()))?;
    Ok((seconds * 100.0) as u64)
}

pub fn need_root() -> Outcome<()> {
    match fs::metadata("/proc/self") {
        Ok(own) if own.uid() == 0 => Ok(()),
        _ => Err(Stop::Failed("run this with sudo".into())),
    }
}

/// Owned by root, writable by nobody else, and so is every folder above it.
pub fn trusted(path: &Path) -> Outcome<()> {
    let real = fs::canonicalize(path).map_err(|e| failed(&path.display().to_string(), e))?;
    if path.starts_with("/etc") && real != path {
        return blocked(format!("{} is a link", path.display()));
    }
    for part in real.ancestors() {
        let info = fs::metadata(part).map_err(|e| failed(&part.display().to_string(), e))?;
        if info.uid() != 0 || info.mode() & 0o022 != 0 {
            return blocked(format!(
                "{} can be changed by others than root",
                part.display()
            ));
        }
    }
    Ok(())
}

/// Puts the name of a file safely on disk too.
pub fn sync_folder_of(path: &Path) -> Outcome<()> {
    let folder = path.parent().unwrap_or(Path::new("/"));
    File::open(folder)
        .and_then(|f| f.sync_all())
        .map_err(|e| failed(&folder.display().to_string(), e))
}

/// Where a file is written before it gets its name. Not ending in .conf, so
/// sshd never reads a half-written one.
pub fn beside(path: &Path) -> PathBuf {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    path.with_file_name(format!(".{name}.new"))
}

fn write_beside(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<PathBuf> {
    let beside = beside(path);
    let _ = fs::remove_file(&beside);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&beside)?;
    file.write_all(bytes)?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.sync_all()?;
    Ok(beside)
}

/// The old file or the new one, never half of it.
pub fn replace(path: &Path, bytes: &[u8], mode: u32) -> Outcome<()> {
    write_beside(path, bytes, mode)
        .and_then(|beside| fs::rename(beside, path))
        .map_err(|e| failed(&path.display().to_string(), e))?;
    sync_folder_of(path)
}

/// Like [`replace`], but fails if something has that name by now.
pub fn create(path: &Path, bytes: &[u8], mode: u32) -> Outcome<()> {
    let made = write_beside(path, bytes, mode).and_then(|beside| {
        let linked = fs::hard_link(&beside, path);
        fs::remove_file(&beside).and(linked)
    });
    made.map_err(|e| failed(&path.display().to_string(), e))?;
    sync_folder_of(path)
}
