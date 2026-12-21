# Changelog

## 0.3.0 - 2026-12-21

A review of the whole program. Each fix to `fix` was tried on real servers in the lab first, to see it go wrong.

- `fix` now notices edits that were never loaded in every file sshd reads: files named by any `Include` line, also nested ones, host keys, and links. Before, only `sshd_config` and `sshd_config.d` were looked at, and reloading could have switched on a login rule waiting in another file.
- `fix` works where IPv6 is switched off. It gave up with "cannot reach the sshd on this machine", because sshd still lists an IPv6 address there.
- `check --mine`: a name SSHLift cannot read is NOT CHECKED instead of stopping the whole check.
- `check` visits a server once, however many names lead to it.
- Advice for OpenSSH on Windows no longer suggests `sudo sshlift fix`, which does not run there.
- `[::1]22` and the like, where the colon is missing, are refused. The part after the bracket was ignored.
- `status` counts the time left from when the undo was armed, a little less than it showed before.
- `undo` also removes a half-written file, and stopping a stuck `fix` no longer needs the `kill` program, which small systems do not have.

## 0.2.0 - 2026-12-08

First public release.

- `fix` turns post-quantum key exchange on for the SSH server on this machine, and undoes it by itself unless you confirm from a new login with `keep`.
- `undo` and `status`.

## 0.1.0

- `check` shows whether SSH servers offer post-quantum key exchange, and what your own `ssh` would use.
