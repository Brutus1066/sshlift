# Changelog

## 1.0.0 - 2026-12-22

**The exit codes changed.** `0` nothing to do, `1` a server is not protected or a person has to look, `2` something could not be checked or done. Before, these were `4`, `5`, and `1` to `3`. If you use the `kindware` command, update both: `cargo install sshlift kindware`.

`check`:

- New result **SERVER ONLY**: the server can do it, but your own `ssh` would pick an older method. Earlier versions called that PROTECTED, with only a note, and exit code 0. The `ssh` of Ubuntu 22.04 does this. SSHLift now shows the line for your settings that fixes it.
- `--from FILE` checks a list of servers, or standard input.
- Mentions key exchanges that use SHA-1, and servers open to the Terrapin attack.
- A busy server that turns visitors away is no longer called "not an SSH server".
- Fixed: commands in your SSH settings (`Match exec`) could be run by a check when they were in a file that SSHLift did not follow: one with characters outside UTF-8, a name with spaces, or an `Include` with `?` or a `*` in a folder name. They are now found, and when SSHLift cannot be sure, it does not use `ssh`. Settings for the whole computer are looked at too.
- Fixed: an `Include` inside an included file is looked for in `~/.ssh`, as `ssh` does.
- One slow server no longer holds up the next sixteen.
- `--json` has `schema_version` 2: the new status `server_only`, and `weaknesses`.

`fix`:

- Sees before any change that an earlier file would overrule the new one, and names it. It noticed only afterwards, and undid the change.
- Refuses when `sshd` gets options from a file other than `/etc/default/ssh`.
- Without a terminal it now ends with an error instead of exit code 0.
- `status` also shows what the server offers right now.

Ready-made files for macOS, which can `check` like the others.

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
