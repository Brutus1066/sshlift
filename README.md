# SSHLift

Someone who records your SSH traffic today could decrypt it years from now with a large quantum computer. Newer OpenSSH versions prevent that with **post-quantum key exchange**. SSHLift shows which of your servers use it, and can turn it on without locking you out.

By LAZYFROG.

![sshlift demo: three made-up servers, one protected and two not](https://iili.io/ozAMGTJ.png)

## Get it

Ready-made files for Windows, Linux x86-64 and Linux ARM64 are on the [releases page](https://github.com/Brutus1066/sshlift/releases), with checksums. Unpack and run; there is nothing to install. The Linux ones run on any distribution.

Or with [Rust](https://rustup.rs) 1.89 or newer:

```sh
cargo install sshlift
```

On a server, put it where `sudo` finds it: `sudo install sshlift /usr/local/bin/`.

## Usage

### Check

Servers announce what they support in clear text to anyone who connects, so this needs no login and no key, and changes nothing. It works from Windows and Linux.

```sh
sshlift check myserver.example.com
sshlift check root@10.0.0.5 backup.lan:2222
sshlift check --mine      # every server named in your SSH settings
sshlift demo              # made-up results, contacts nothing
```

```
hardened.example    NOT PROTECTED  OpenSSH_9.6p1 Ubuntu-3ubuntu13
    you get  curve25519-sha256
    This version offers it by default, so a setting on the server has probably turned it
    off. To see what would turn it on, run there: sudo sshlift fix --dry-run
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

Exit codes: `0` all protected, `1` failure, `2` wrong usage, `3` something could not be checked or is not a server `fix` can change, `4` something is not protected, `5` a person has to look at it.

### Fix

On the server itself (Debian, Ubuntu and systems based on them):

```sh
sudo sshlift fix --dry-run   # show the change and stop
sudo sshlift fix             # show it, ask, and apply it
```

![sshlift fix showing the new file, asking, and applying it](https://iili.io/ozAMhEN.png)

Then open a **new** window on your own computer, log in again, and confirm with the command it shows:

```sh
sudo /var/lib/sshlift/sshlift keep
```

![Confirming from a new login](https://iili.io/ozAMevn.png)

If you cannot log in, do nothing. After 3 minutes (`--minutes`) the old settings come back by themselves.

How it works:

- The change is one new file, `/etc/ssh/sshd_config.d/00-sshlift.conf`. It keeps the key exchanges your server already allowed and puts the post-quantum ones in front. No existing file is edited, and nothing about logins, users or keys changes.
- The undo is armed before the change is made: a systemd timer for the deadline, and a service that runs at boot before SSH starts. Neither needs SSH, the network, or `sshlift fix` to still be running.
- Only a new connection from another computer can confirm. The window you already had open proves nothing.
- It refuses when anything is unusual, such as SSH settings that somebody edited but never loaded (in any file that sshd includes), custom `sshd` options, a setting that would overrule the new file, or files that others can write to.

`sudo sshlift status` shows where things stand, and `sudo sshlift undo` takes the change back at any time.

**Have another way in**, such as your host's web console, before changing SSH on any server. The undo covers this change. It cannot help with a broken disk, a firewall, or someone else editing the same files.

If you reach the server through a tunnel that ends on the server itself, such as Cloudflare Tunnel, your logins look local and cannot confirm. The change is then undone.

It does not upgrade OpenSSH. If yours is too old, upgrade the operating system. It also does not switch off the older methods, so older clients can still log in.

## Build

```sh
cargo build --release
# one file that runs on any x86-64 Linux:
cargo build --release --target x86_64-unknown-linux-musl
```

Release files are built by GitHub Actions from the tagged source. `gh attestation verify FILE --repo Brutus1066/sshlift` shows that a download came from there.

## What it does not mean

- Protection is about the key exchange only, which covers recorded traffic. Host and user keys are still classical signatures, so this is not "quantum-safe SSH" as a whole.
- It reports what the server offers, not what every client ends up using.
- Version advice is a lead, not a diagnosis: distributions change defaults and backport features.

## Courtesy

Check only servers you run or are allowed to check. Each visit appears in the server's log as a connection from `SSHLift` that closed before logging in. Many visits in a short time can get your address blocked by tools such as fail2ban.

## Tested against

Real OpenSSH servers, each compared with what `ssh -vv` reported for the same server: Ubuntu 20.04 (8.2), 22.04 (8.9), 24.04 (9.6), Debian 12 (9.2) and Debian 13 (10.0).

`fix` was tested on Ubuntu 22.04, 24.04, Debian 12 and 13 in virtual machines, by killing it at each step, hanging it, stopping SSH and cutting the power halfway, while waiting and after confirming, and with IPv6 switched off. The script is [tests/lab/fix_test.py](tests/lab/fix_test.py).

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), whichever you prefer.
