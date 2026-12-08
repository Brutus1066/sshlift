//! What `fix` would do. Nothing here touches the system.

use crate::kex;

/// Sorts before other drop-ins, and sshd takes the first value it reads.
pub const DROP_IN: &str = "/etc/ssh/sshd_config.d/00-sshlift.conf";
pub const MARK: &str = "# Added by SSHLift.";
const INCLUDE: &str = "/etc/ssh/sshd_config.d/*.conf";

/// OpenSSH's own hybrids, best first. The NIST-curve ones are recognised when
/// a server has them, but nobody's policy gets widened with them.
pub const ADDED: [&str; 3] = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
];

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// It already offers these.
    Nothing(Vec<String>),
    /// The new full list.
    Change(Vec<String>),
    /// This sshd knows none of them.
    TooOld,
}

/// Keeps every method the owner allowed, in the same order, and puts the
/// hybrids this sshd supports in front. Nothing else is added back.
pub fn decide(effective: &[String], supported: &[&str]) -> Decision {
    let has: Vec<_> = effective
        .iter()
        .filter(|name| kex::is_hybrid(name))
        .cloned()
        .collect();
    if !has.is_empty() {
        return Decision::Nothing(has);
    }
    if supported.is_empty() {
        return Decision::TooOld;
    }
    let mut list: Vec<String> = supported.iter().map(|name| name.to_string()).collect();
    list.extend(effective.iter().cloned());
    Decision::Change(list)
}

pub fn contents(list: &[String]) -> String {
    format!(
        "{MARK} It puts post-quantum key exchange in front of the methods\n\
         # this server already allowed. A KexAlgorithms line in another file has no\n\
         # effect while this file is here. To undo: sudo /var/lib/sshlift/sshlift undo\n\
         KexAlgorithms {}\n",
        list.join(",")
    )
}

/// Whether a drop-in is read before anything in the main file that could set
/// the list first. When in doubt, no.
pub fn drop_in_wins(main: &str) -> Result<(), String> {
    for (index, line) in main.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let end = line
            .find(|c: char| c.is_whitespace() || c == '=')
            .unwrap_or(line.len());
        let (key, value) = line.split_at(end);
        let value = value.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
        let number = index + 1;
        match key.to_ascii_lowercase().as_str() {
            "include" if value.trim().trim_matches('"') == INCLUDE => return Ok(()),
            "include" => {
                return Err(format!(
                    "line {number} of /etc/ssh/sshd_config includes other files first"
                ));
            }
            "kexalgorithms" => {
                return Err(format!(
                    "line {number} of /etc/ssh/sshd_config sets KexAlgorithms before other files \
                     are read"
                ));
            }
            "match" => break,
            _ => {}
        }
    }
    Err(format!(
        "/etc/ssh/sshd_config does not include {INCLUDE} for every connection"
    ))
}

/// One value from `sshd -T`, which prints a lowercase key and a value.
pub fn setting<'a>(dump: &'a str, key: &str) -> Option<&'a str> {
    dump.lines()
        .filter_map(|line| line.split_once(' '))
        .find(|(k, _)| *k == key)
        .map(|(_, value)| value.trim())
}

pub fn key_exchanges(dump: &str) -> Vec<String> {
    let list = setting(dump, "kexalgorithms").unwrap_or("");
    let names = list.split(',').filter(|name| !name.is_empty());
    names.map(String::from).collect()
}

/// Every setting but the one we change.
pub fn other_settings(dump: &str) -> Vec<&str> {
    dump.lines()
        .filter(|line| !line.starts_with("kexalgorithms "))
        .collect()
}

/// Where this machine can reach its own sshd.
pub fn local_address(dump: &str) -> Option<(String, u16)> {
    let first = setting(dump, "listenaddress")?.split_whitespace().next()?;
    let (host, port) = first.rsplit_once(':')?;
    let host = match host.trim_matches(['[', ']']) {
        "0.0.0.0" => "127.0.0.1",
        "::" => "::1",
        other => other,
    };
    Some((host.into(), port.parse().ok()?))
}

/// The command in `systemctl show -p ExecStart`.
pub fn exec_start(shown: &str) -> Option<&str> {
    let (_, rest) = shown.split_once("argv[]=")?;
    // A second command would have its own argv.
    if rest.contains("argv[]=") {
        return None;
    }
    Some(rest.split_once(" ;")?.0.trim())
}

/// From `/proc/PID/stat`. The name is in brackets and may hold anything.
#[derive(Debug, PartialEq, Eq)]
pub struct Process {
    pub name: String,
    pub parent: u32,
    /// In hundredths of a second since boot.
    pub started: u64,
}

pub fn process(stat: &str) -> Option<Process> {
    let (before, after) = stat.rsplit_once(')')?;
    let fields: Vec<_> = after.split_whitespace().collect();
    Some(Process {
        name: before.split_once('(')?.1.into(),
        parent: fields.get(1)?.parse().ok()?,
        started: fields.get(19)?.parse().ok()?,
    })
}

/// Whether `SSH_CONNECTION` (client, port, server, port) shows a login from
/// another computer.
pub fn is_from_elsewhere(connection: &str) -> bool {
    let fields: Vec<_> = connection.split_whitespace().collect();
    let [client, _, server, _] = fields[..] else {
        return false;
    };
    let client = client.trim_start_matches("::ffff:");
    let server = server.trim_start_matches("::ffff:");
    let parsed = client.parse::<std::net::IpAddr>();
    client != server && parsed.is_ok_and(|ip| !ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(names: &str) -> Vec<String> {
        names.split(',').map(String::from).collect()
    }

    #[test]
    fn keeps_the_owners_list_and_adds_nothing_else() {
        let hardened = list("curve25519-sha256,ecdh-sha2-nistp256");
        let supported = [ADDED[0], ADDED[2]];
        let Decision::Change(new) = decide(&hardened, &supported) else {
            panic!()
        };
        assert_eq!(new[..2], supported);
        assert_eq!(new[2..], hardened);
        assert_eq!(decide(&hardened, &[]), Decision::TooOld);
        // Any hybrid will do, also one we would not add ourselves.
        let nist = list("curve25519-sha256,mlkem768nistp256-sha256");
        assert!(matches!(decide(&nist, &supported), Decision::Nothing(_)));
    }

    #[test]
    fn the_drop_in_must_be_read_first() {
        let include = "Include /etc/ssh/sshd_config.d/*.conf\n";
        for good in [
            include.to_string(),
            format!("# KexAlgorithms x\n\nPort 22\n{include}KexAlgorithms x\n"),
            format!("{include}Match User a\n"),
            "include=\"/etc/ssh/sshd_config.d/*.conf\"\n".into(),
        ] {
            assert_eq!(drop_in_wins(&good), Ok(()), "{good}");
        }
        for bad in [
            String::new(),
            format!("#{include}"),
            format!("KexAlgorithms x\n{include}"),
            format!("  kexalgorithms=x\n{include}"),
            format!("Match User a\n{include}"),
            format!("Include /etc/ssh/mine.conf\n{include}"),
            "Include /etc/ssh/sshd_config.d/*.conf.old\n".into(),
        ] {
            assert!(drop_in_wins(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_what_sshd_prints() {
        let dump = "port 22\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:22\nkexalgorithms a,b\n";
        assert_eq!(key_exchanges(dump), ["a", "b"]);
        assert_eq!(local_address(dump), Some(("::1".into(), 22)));
        assert_eq!(
            local_address("listenaddress 10.0.0.5:2222"),
            Some(("10.0.0.5".into(), 2222))
        );
        assert_eq!(other_settings(dump).len(), 3);
    }

    #[test]
    fn only_a_single_start_command() {
        let one = "ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; x }";
        assert_eq!(exec_start(one), Some("/usr/sbin/sshd -D $SSHD_OPTS"));
        assert_eq!(exec_start(&format!("{one}\n{one}")), None);
        assert_eq!(exec_start("ExecStart="), None);
    }

    #[test]
    fn process_names_cannot_confuse_the_fields() {
        let rest = "S 42 1 1 0 -1 4 3 0 0 0 0 0 0 0 20 0 1 0 98765 1 2";
        let found = process(&format!("7 (a) S 1 (sshd) {rest}")).unwrap();
        assert_eq!((found.parent, found.started), (42, 98765));
        assert_eq!(process("7 (cut) S 1"), None);
    }

    #[test]
    fn logins_from_this_machine_prove_nothing() {
        assert!(is_from_elsewhere("192.168.0.9 5000 192.168.0.5 22"));
        for local in [
            "127.0.0.1 5000 127.0.0.1 22",
            "::1 5000 ::1 22",
            "::ffff:127.0.0.1 5000 10.0.0.1 22",
            "192.168.0.5 5000 192.168.0.5 22",
            "",
            "x",
        ] {
            assert!(!is_from_elsewhere(local), "{local}");
        }
    }
}
