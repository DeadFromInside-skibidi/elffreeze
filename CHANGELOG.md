# Changelog

## 0.1.0

Initial public release.

### Added
- ELF32/64 dynamic section & `.gnu.version_r` (`GLIBC_*`) parser (`elffreeze.elfinfo`).
- Transitive shared-library & loader closure resolver plus portable LF-clean `ld-linux` trampoline bundler (`elffreeze.bundler`).
- CLI (`elffreeze inspect`, `deps`, `freeze`) and synthetic ELF offline tests (`tests/test_elffreeze.py`).
