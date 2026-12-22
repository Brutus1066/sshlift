//! Which key exchanges resist a quantum computer, and what a server's offer
//! means. Names are matched exactly: a name that merely looks post-quantum
//! counts for nothing until it has been reviewed and added here.

use crate::probe::Offer;

/// Hybrids of a post-quantum method and a classical one, so that both would
/// have to be broken. OpenSSH's own two first, then RFC 10042's NIST curves.
pub const HYBRIDS: [&str; 5] = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
];

/// Key exchanges that still rest on SHA-1.
const SHA1: [&str; 3] = [
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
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

/// Weak spots in the same offer that have nothing to do with quantum computers.
/// They are worth knowing and do not change the result.
pub fn weaknesses(offer: &Offer) -> Vec<String> {
    let mut found = Vec::new();
    let old: Vec<&str> = offer.kex.iter().map(String::as_str).collect();
    let old: Vec<&str> = old.into_iter().filter(|name| SHA1.contains(name)).collect();
    if !old.is_empty() {
        found.push(format!(
            "Also allows old key exchanges that use SHA-1: {}",
            old.join(", ")
        ));
    }
    // As terrapin-attack.com puts it: a cipher it works on, and no strict mode.
    let has = |list: &[String], end: &str| list.iter().any(|name| name.ends_with(end));
    let open = has(&offer.ciphers, "chacha20-poly1305@openssh.com")
        || (has(&offer.ciphers, "-cbc") && has(&offer.macs, "-etm@openssh.com"));
    let strict = offer
        .kex
        .iter()
        .any(|k| k == "kex-strict-s-v00@openssh.com");
    if open && !strict {
        found.push("Open to the Terrapin attack (CVE-2023-48795). Update the SSH server.".into());
    }
    found
}

/// The best hybrid that both sides know, whatever they prefer.
pub fn in_common<'a>(client: &'a [String], server: &[String]) -> Option<&'a str> {
    let mut both = client.iter().filter(|name| server.contains(name));
    both.find(|name| is_hybrid(name)).map(String::as_str)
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
    fn weak_spots() {
        let offer = |kex: &str, ciphers: &str, macs: &str| Offer {
            banner: String::new(),
            kex: list(kex),
            host_keys: Vec::new(),
            ciphers: list(ciphers),
            macs: list(macs),
        };
        let chacha = "aes128-ctr,chacha20-poly1305@openssh.com";
        let strict = "curve25519-sha256,kex-strict-s-v00@openssh.com";
        let etm = "hmac-sha2-256-etm@openssh.com";
        for (kex, ciphers, macs, count) in [
            (strict, chacha, etm, 0),
            ("curve25519-sha256", chacha, "hmac-sha2-256", 1),
            ("curve25519-sha256", "aes128-cbc", etm, 1),
            ("curve25519-sha256", "aes128-cbc", "hmac-sha2-256", 0),
            ("curve25519-sha256", "aes128-ctr", etm, 0),
            // The client's marker in a server's list means nothing.
            ("kex-strict-c-v00@openssh.com", chacha, etm, 1),
            ("diffie-hellman-group14-sha1", chacha, etm, 2),
            ("diffie-hellman-group14-sha256", "aes128-ctr", etm, 0),
        ] {
            let found = weaknesses(&offer(kex, ciphers, macs));
            assert_eq!(found.len(), count, "{kex} {ciphers} {macs}: {found:?}");
        }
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
