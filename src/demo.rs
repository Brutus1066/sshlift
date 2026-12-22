//! Made-up servers, to see the output without contacting anything.

use crate::probe::Offer;
use crate::report::Report;
use crate::target::Target;

pub fn reports() -> Vec<Report> {
    let modern = "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256";
    let classical = "curve25519-sha256,ecdh-sha2-nistp256";
    [
        (
            "new-server.example",
            "SSH-2.0-OpenSSH_10.0p2 Debian-7",
            modern,
            modern,
        ),
        (
            "shop.example",
            "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
            "sntrup761x25519-sha512@openssh.com,curve25519-sha256",
            // Knows it and prefers the old one, as the ssh of Ubuntu 22.04.
            "curve25519-sha256,sntrup761x25519-sha512@openssh.com",
        ),
        (
            "hardened.example",
            "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
            classical,
            modern,
        ),
        ("old-nas.example", "SSH-2.0-OpenSSH_7.4", classical, modern),
    ]
    .into_iter()
    .map(|(name, banner, kex, yours)| {
        let list = |text: &str| text.split(',').map(String::from).collect::<Vec<_>>();
        let mut target = Target::plain(name, name);
        target.client_kex = list(yours);
        let offer = Offer {
            banner: banner.into(),
            kex: list(kex),
            host_keys: Vec::new(),
            ciphers: Vec::new(),
            macs: Vec::new(),
        };
        Report::from_offer(&target, &offer)
    })
    .collect()
}
