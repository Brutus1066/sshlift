# SSHLift

Someone who records your SSH traffic today could decrypt it years from now with a large quantum computer. Newer OpenSSH versions prevent that with **post-quantum key exchange**. SSHLift shows which of your servers use it.

It asks each server what it supports, which servers announce in clear text to anyone who connects. No login, no key, and nothing changes on the server.

By LAZYFROG.

## Use

```sh
sshlift check myserver.example.com
sshlift check root@10.0.0.5 backup.lan:2222
sshlift check --mine      # every server named in your SSH settings
sshlift demo              # made-up results, contacts nothing
```

```
hardened.example    NOT PROTECTED  OpenSSH_9.6p1 Ubuntu-3ubuntu13
    you get  curve25519-sha256
    This version offers it by default, so a setting on the server has probably turned it off. Look at: sudo sshd -T | grep kexalgorithms
```

- **PROTECTED**: the server offers `mlkem768x25519-sha256`, `sntrup761x25519-sha512` or another reviewed hybrid.
- **NOT PROTECTED**: it offers none. SSHLift suggests where to look.
- **NOT CHECKED**: no answer, or the server is behind a jump host. This is never counted as protected.

`you get` is the method your own `ssh` would end up using, worked out from your settings. It matters, because your side has to support it too.

| Option | |
|---|---|
| `--mine` | Also check the servers in your SSH settings |
| `-v`, `--verbose` | List every key exchange each server offers |
| `--timeout SECONDS` | How long to wait for each server (10) |
| `--json` | Machine-readable output |

Exit codes: `0` all protected, `1` failure, `2` wrong usage, `3` something could not be checked, `4` something is not protected.

## Build

With [Rust](https://rustup.rs) 1.89 or newer:

```sh
cargo install --path .
```

## What it does not mean

- Protection is about the key exchange only, which covers recorded traffic. Host and user keys are still classical signatures, so this is not "quantum-safe SSH" as a whole.
- It reports what the server offers, not what every client ends up using.
- Version advice is a lead, not a diagnosis: distributions change defaults and backport features.

## Courtesy

Check only servers you run or are allowed to check. Each visit appears in the server's log as a connection from `SSHLift` that closed before logging in.

## Tested against

Real OpenSSH servers, each compared with what `ssh -vv` reported for the same server: Ubuntu 20.04 (8.2), 22.04 (8.9), 24.04 (9.6), Debian 12 (9.2) and Debian 13 (10.0).

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), whichever you prefer.
