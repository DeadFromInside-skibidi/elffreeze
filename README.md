<div align="center">

# ❄️ ElfFreeze

### Static ELF `GLIBC` Version Analyzer & Portable `ld-linux` Trampoline Bundler

*Inspect Linux ELF `DT_NEEDED` and `.gnu.version_r` (`GLIBC_*` / `GLIBCXX_*`) symbol requirements, gate binaries against a target distro GLIBC cap (`--max-glibc`), resolve transitive `.so` + `ld-linux` loaders, patch `RPATH` in-place, and emit an LF-clean relocatable bundle or deterministic `.tar.gz`*

[![CI](https://github.com/DeadFromInside-skibidi/elffreeze/actions/workflows/ci.yml/badge.svg)](https://github.com/DeadFromInside-skibidi/elffreeze/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Linux ELF Internals](https://img.shields.io/badge/Domain-Linux%20ELF%20%2F%20GLIBC-FCC624?logo=linux&logoColor=black)](#)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Plain-English Guide](#-plain-english-guide) · [Why ElfFreeze?](#-why-elffreeze) · [Architecture](#-architecture-explained) · [Core Logic](#-core-logic-explained) · [How to Use](#-how-to-use) · [Desktop GUI](#-desktop-gui) · [CLI Reference](#-cli-reference) · [CI Recipe](#-github-actions-ci-recipe)

</div>

---

## 🌍 Plain-English Guide

You compile a Linux C/C++ app on a shiny modern machine (say Ubuntu 24.04), send the binary to someone on Debian 11 or an older container, and it immediately crashes with:

> `version 'GLIBC_2.38' not found (required by ./myapp)`

Why? Unlike Windows (where bundling extra `.dll`s alongside an `.exe` usually works), Linux dynamically linked apps bake in an absolute system loader path (`/lib64/ld-linux-x86-64.so.2`) that refuses to mix a newer `libc.so.6` with an older system loader.

**ElfFreeze** solves this deterministically in pure Python: it reads your ELF's dynamic headers (`PT_INTERP`, `DT_NEEDED`, `DT_RPATH`/`DT_RUNPATH`, `.gnu.version_r` symbol versions), reports the exact highest `GLIBC_*` and `GLIBCXX_*` requirements, collects matching-architecture `.so` files and `ld-linux`/`ld-musl` loaders from your sysroot (expanding `$ORIGIN`), optionally patches `DT_RUNPATH`/`DT_RPATH` to `$ORIGIN/../lib` in place, and bundles everything with an LF-normalized relocatable trampoline launcher (plus optional deterministic `.tar.gz` preserving POSIX `0755` executable bits even when built on Windows).

---

## 💡 Why ElfFreeze?

| Standard Linux Builds | ElfFreeze |
|---|---|
| `GLIBC_2.38 not found` crashes only show up on users' older distros | Extracts `.gnu.version_r` (`GLIBC_*`, `GLIBCXX_*`) requirements & gates CI via `verify --max-glibc 2.31` |
| Copying `libc.so.6` alongside binary breaks against mismatched host `/lib64/ld-linux` | Bundles matching-arch `ld-linux`/`ld-musl` + `--library-path "$HERE/lib"` trampoline + POSIX `0755` `.tar.gz` |
| `ldd` & `patchelf` don't run on Windows or cross-compile containers | Pure Python 3.10+ stdlib inspects ELF32/64, patches `.dynstr` RPATH slots safely, & freezes closures on any OS |

---

## 🏗️ Architecture Explained

```mermaid
flowchart LR
    BIN["myapp (ELF32/64)"] -->|inspect / verify| INFO["elffreeze.elfinfo<br/>PT_INTERP, DT_NEEDED, RPATH,<br/>.gnu.version_r &amp; Slot Patcher"]
    INFO --> CLOS["elffreeze.bundler<br/>Arch-Checked BFS + $ORIGIN<br/>&amp; Virtual linux-vdso Filter"]
    CLOS -->|deps| RPT["Missing / Resolved / GLIBC"]
    CLOS -->|freeze| BDL["portable_app/<br/>bin/ + lib/*.so + LF Trampoline<br/>(+ optional 0755 .tar.gz)"]
    BDL -->|verify| INSP["elffreeze.inspector<br/>Self-Contained Closure &amp; --max-glibc Gate"]
```

| Module | Responsibility |
|---|---|
| `elffreeze/elfinfo.py` | Bounds-checked ELF32/64 parser (`PT_INTERP`, `DT_NEEDED`, `DT_SONAME`, `DT_RPATH`/`DT_RUNPATH`, `DT_VERNEED`) & safe in-place `.dynstr` `RPATH` patcher |
| `elffreeze/bundler.py` | Architecture-matching BFS resolver (`$ORIGIN` expansion), SHA-256 verified bundler, `ld-linux`/`ld-musl` trampoline & deterministic `0755` `.tar.gz` exporter |
| `elffreeze/inspector.py` | ELF compatibility verifier (`--max-glibc`) & frozen bundle integrity checker |
| `elffreeze/gui.py` | Windows-10-style Tkinter desktop GUI (`elffreeze gui` / `elffreeze-gui`) |
| `elffreeze/__main__.py` | CLI entrypoint (`inspect`, `deps`, `freeze`, `verify`, `gui`) |

---

## ⚙️ Core Logic Explained

1. **`.gnu.version_r` Version Extraction & Bounds Safety (`elffreeze.elfinfo`)**: Walks `PT_DYNAMIC` entries for `DT_STRTAB`/`DT_STRSZ`, `DT_VERNEED`, and `DT_VERNEEDNUM`, maps virtual addresses across `PT_LOAD` segments, traverses `Elf_Verneed`/`Elf_Vernaux` chains with cycle & EOF bounds guards, and ignores non-numeric tags like `GLIBC_PRIVATE` when computing `max_glibc` / `max_glibcxx`.
2. **Arch-Filtered Sysroot BFS & Safe RPATH Patching (`elffreeze.bundler`)**: Expands `$ORIGIN` in `RUNPATH`/`RPATH`, skips mismatched-architecture/endianness `.so` candidates, verifies SHA-256 read-back on every copied library, and (with `--patch-rpath`) overwrites `DT_RUNPATH`/`DT_RPATH` in place only when `.dynstr` slot capacity fits and no symbol tail is shared.
3. **Windows-Safe Portable Bundles (`elffreeze.bundler`, `elffreeze.inspector`)**: Writes an LF-clean POSIX `/bin/sh` trampoline invoking the bundled dynamic loader directly, optionally packs a deterministic `.tar.gz` (`mtime=0`, `0755` permissions on binaries, libraries, and trampoline), and verifies bundle self-containment + `--max-glibc` limits via `elffreeze verify`.

---

## 🚀 How to Use

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/elffreeze

# 1. Inspect required libraries & highest GLIBC / GLIBCXX version tags
elffreeze inspect .\dist\myapp --json

# 2. Gate binary against a target distro GLIBC baseline (e.g. Ubuntu 20.04 = 2.31)
elffreeze verify .\dist\myapp --max-glibc 2.31

# 3. Check transitive closure against a sysroot directory
elffreeze deps .\dist\myapp -L .\sysroot\lib

# 4. Bundle binary, .so closure, patched RPATH & deterministic 0755 .tar.gz
elffreeze freeze .\dist\myapp -o .\portable_myapp -L .\sysroot\lib --patch-rpath --tar .\portable_myapp.tar.gz

# 5. Verify the frozen bundle is self-contained
elffreeze verify .\portable_myapp --max-glibc 2.31
```

---

## 🖥️ Desktop GUI

Launch the pure-stdlib Tkinter desktop tool with `elffreeze gui` or `elffreeze-gui`:

- **Inspect & GLIBC Gate**: Inspect any ELF32/64 binary (`PT_INTERP`, `DT_NEEDED`, `RPATH`/`RUNPATH`, `.gnu.version_r`) or verify an ELF / frozen bundle against a `--max-glibc` target cap.
- **Deps & Portable Freeze**: Add `-L` sysroot directories, resolve transitive closures, patch `$ORIGIN/../lib` RPATHs when slots fit, and freeze into a portable folder or `.tar.gz` archive.

---

## 📖 CLI Reference

| Command | Options | Purpose |
|---|---|---|
| `elffreeze inspect <binary>` | `--json` | Show ELF class/arch, `PT_INTERP`, `DT_NEEDED`, `RPATH`/`RUNPATH`, `max_glibc`, `max_glibcxx` |
| `elffreeze deps <binary>` | `-L <lib-dir>`, `--json` | Resolve arch-matched `.so` dependency closure in `-L` dirs (exits `1` if missing) |
| `elffreeze freeze <binary>` | `-o <dir>` *(req)*, `-L <dir>`, `--allow-missing`, `--patch-rpath`, `--tar <out.tar.gz>`, `--json` | Assemble `bin/`, `lib/`, LF trampoline & optional `0755` `.tar.gz` |
| `elffreeze verify <target>` | `--max-glibc <ver>`, `-L <dir>`, `--json` | Verify ELF GLIBC cap or frozen bundle completeness & trampoline hygiene |
| `elffreeze gui` | — | Launch the Windows-10-style Tkinter desktop GUI |

---

## 🤖 GitHub Actions CI Recipe

```yaml
- name: Check GLIBC requirement & pack relocatable ELF bundle
  run: |
    pip install git+https://github.com/DeadFromInside-skibidi/elffreeze
    elffreeze verify build/myapp --max-glibc 2.31 --json
    elffreeze freeze build/myapp -o dist/myapp-portable -L sysroot/x86_64-linux-gnu/lib --tar dist/myapp-portable.tar.gz
    elffreeze verify dist/myapp-portable --json
```

---

## 🧪 Development & Testing

```powershell
git clone https://github.com/DeadFromInside-skibidi/elffreeze
cd elffreeze
pip install -e .
python -m unittest discover -s tests -v
```

## 📄 License

[MIT](LICENSE)
