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
        ),
        (
            "hardened.example",
            "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
            classical,
        ),
        ("old-nas.example", "SSH-2.0-OpenSSH_7.4", classical),
    ]
    .into_iter()
    .map(|(name, banner, kex)| {
        let list = |text: &str| text.split(',').map(String::from).collect::<Vec<_>>();
        let target = Target {
            name: name.into(),
            host: name.into(),
            port: 22,
            client_kex: list(modern),
            via: None,
        };
        let offer = Offer {
            banner: banner.into(),
            kex: list(kex),
            host_keys: Vec::new(),
        };
        Report::from_offer(&target, &offer)
    })
    .collect()
}
