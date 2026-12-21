//! Which key exchanges resist a quantum computer, and what a server's offer
//! means. Names are matched exactly: a name that merely looks post-quantum
//! counts for nothing until it has been reviewed and added here.

/// Hybrids of a post-quantum method and a classical one, so that both would
/// have to be broken. OpenSSH's own two first, then RFC 10042's NIST curves.
pub const HYBRIDS: [&str; 5] = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
];

/// Host key types that resist forgery by a quantum computer (OpenSSH 10.6).
const PQ_SIGNATURES: [&str; 3] = [
    "ssh-mldsa44-ed25519",
    "ssh-mldsa44-ed25519@openssh.com",
    "ssh-mldsa44-ed25519-cert-v01@openssh.com",
];

pub fn is_hybrid(name: &str) -> bool {
    HYBRIDS.contains(&name)
}

/// Extensions travel in the same list but are not key exchanges.
pub fn is_marker(name: &str) -> bool {
    name.starts_with("ext-info-") || name.starts_with("kex-strict-")
}

pub fn has_pq_signature(host_keys: &[String]) -> bool {
    host_keys
        .iter()
        .any(|k| PQ_SIGNATURES.contains(&k.as_str()))
}

/// SSH uses the first method in the client's list that the server also has.
pub fn negotiate<'a>(client: &'a [String], server: &[String]) -> Option<&'a str> {
    let mut wanted = client.iter().filter(|name| !is_marker(name));
    wanted
        .find(|name| server.contains(name))
        .map(String::as_str)
}

/// The OpenSSH version in a line such as `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3`.
pub fn openssh_version(banner: &str) -> Option<(u32, u32)> {
    let rest = banner.split_once("OpenSSH_")?.1;
    let rest = rest.strip_prefix("for_Windows_").unwrap_or(rest);
    let (major, rest) = rest.split_once('.')?;
    let minor: String = rest.chars().take_while(char::is_ascii_digit).collect();
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// What to do about a server that offers no hybrid. Distributions change
/// versions and defaults, so this is a lead to follow and not a diagnosis.
pub fn advice(banner: &str) -> &'static str {
    match openssh_version(banner) {
        Some(_) if banner.contains("OpenSSH_for_Windows") => {
            "This is OpenSSH for Windows, which sshlift fix cannot change. Update it, and look for \
             KexAlgorithms in %ProgramData%\\ssh\\sshd_config."
        }
        Some(version) if version >= (8, 9) => {
            "This version offers it by default, so a setting on the server has probably turned it \
             off. To see what would turn it on, run there: sudo sshlift fix --dry-run"
        }
        Some(version) if version >= (8, 5) => {
            "This version can usually do it, but it is off. To see what would turn it on, run there: \
             sudo sshlift fix --dry-run"
        }
        Some(_) => "This OpenSSH is too old. Upgrade the server's operating system.",
        None => {
            "This is not OpenSSH, so check what its maker says about post-quantum key exchange."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(names: &str) -> Vec<String> {
        names.split(',').map(String::from).collect()
    }

    #[test]
    fn only_reviewed_names_count() {
        assert!(is_hybrid("mlkem768x25519-sha256"));
        for name in [
            "mlkem768x25519-sha256@example.com",
            "mlkem768",
            "sntrup4591761x25519-sha512@tinyssh.org",
            "curve25519-sha256",
            "MLKEM768X25519-SHA256",
        ] {
            assert!(!is_hybrid(name), "{name}");
        }
    }

    #[test]
    fn the_clients_order_decides() {
        let server = list("curve25519-sha256,mlkem768x25519-sha256,ext-info-s");
        let pq_first = list("mlkem768x25519-sha256,curve25519-sha256");
        let old_first = list("ext-info-s,curve25519-sha256,mlkem768x25519-sha256");
        assert_eq!(negotiate(&pq_first, &server), Some("mlkem768x25519-sha256"));
        assert_eq!(negotiate(&old_first, &server), Some("curve25519-sha256"));
        assert_eq!(negotiate(&list("x"), &server), None);
    }

    #[test]
    fn advice_fits_the_server() {
        let says = |banner: &str, words: &str| {
            assert!(
                advice(banner).contains(words),
                "{banner}: {}",
                advice(banner)
            );
        };
        // Ubuntu 22.04 offers it unless a setting says otherwise.
        says("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3", "offers it by default");
        says("SSH-2.0-OpenSSH_8.7", "can usually do it");
        says("SSH-2.0-OpenSSH_8.2p1", "too old");
        says("SSH-2.0-OpenSSH_for_Windows_9.5", "sshd_config");
        assert!(!advice("SSH-2.0-OpenSSH_for_Windows_9.5").contains("sudo"));
        says("SSH-2.0-dropbear_2022.83", "not OpenSSH");
    }

    #[test]
    fn versions() {
        for (banner, version) in [
            ("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.13", Some((8, 2))),
            ("SSH-2.0-OpenSSH_10.0p2 Debian-7", Some((10, 0))),
            ("SSH-2.0-OpenSSH_for_Windows_9.5", Some((9, 5))),
            ("SSH-2.0-dropbear_2022.83", None),
            ("SSH-2.0-OpenSSH_x", None),
        ] {
            assert_eq!(openssh_version(banner), version, "{banner}");
        }
    }
}
