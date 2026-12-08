# Changelog

## 0.2.0 - 2026-12-08

First public release.

- `fix` turns post-quantum key exchange on for the SSH server on this machine, and undoes it by itself unless you confirm from a new login with `keep`.
- `undo` and `status`.

## 0.1.0

- `check` shows whether SSH servers offer post-quantum key exchange, and what your own `ssh` would use.
