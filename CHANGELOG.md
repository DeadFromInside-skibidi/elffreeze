# Changelog

## 0.2.0

### Fixed
- **ELF32/64 & `DT_VERNEED` bounds safety (`elffreeze.elfinfo`)**: Allowed 52-byte ELF32 headers, validated `ei_class`/`ei_data`/`e_phentsize`/program-header EOF bounds, bounded `PT_INTERP`/`PT_DYNAMIC`/`DT_STRSZ`, guarded `DT_VERNEED`/`Vernaux` loops against truncation or cycles, and excluded non-numeric tags like `GLIBC_PRIVATE` from `max_glibc` comparisons.
- **Architecture filtering, `$ORIGIN` expansion & safe copy (`elffreeze.bundler`)**: Filtered candidate `.so` libraries by `(is_64bit, endian, machine)` so wrong-architecture libraries are skipped cleanly, expanded `$ORIGIN` in `RUNPATH`/`RPATH`, blocked `..` / `/` traversal in `DT_NEEDED` names, verified SHA-256 read-back on copied `.so` files, and added `ld-musl` loader detection alongside `ld-linux`.

### Added
- **In-place `RPATH` patching & deterministic `.tar.gz` export (`elffreeze.elfinfo`, `elffreeze.bundler`)**: Implemented `patch_elf_rpath_bytes()` (used by `freeze --patch-rpath`) with `.dynstr` slot-capacity and suffix-sharing guards, plus `--tar <out.tar.gz>` packing POSIX `0755` modes and `mtime=0`.
- **Bundle & GLIBC baseline verifier (`elffreeze.inspector`, `elffreeze.__main__`)**: Added `elffreeze verify <elf_or_bundle> [--max-glibc 2.31] [--json]`, `max_glibcxx` reporting, `--json` across all subcommands, and clean `int` exit codes from `main()`.
- **Desktop Tkinter GUI (`elffreeze.gui`)**: Added `elffreeze gui` / `elffreeze-gui` (Inspect & GLIBC Gate, Deps & Portable Freeze tabs).

## 0.1.0

Initial public release.

### Added
- ELF32/64 dynamic section & `.gnu.version_r` (`GLIBC_*`) parser (`elffreeze.elfinfo`).
- Transitive shared-library & loader closure resolver plus portable LF-clean `ld-linux` trampoline bundler (`elffreeze.bundler`).
- CLI (`elffreeze inspect`, `deps`, `freeze`) and synthetic ELF offline tests (`tests/test_elffreeze.py`).
