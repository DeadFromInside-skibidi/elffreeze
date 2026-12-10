<div align="center">

# ❄️ ElfFreeze

### Static ELF `GLIBC` Version Analyzer & Portable `ld-linux` Trampoline Bundler

*Inspect Linux ELF `DT_NEEDED` and `.gnu.version_r` (`GLIBC_2.38`) symbol requirements, resolve transitive `.so` + `ld-linux` loaders from a sysroot, and emit an LF-clean relocatable launcher — fixing "GLIBC_2.38 not found" across Linux distros*

[![CI](https://github.com/DeadFromInside-skibidi/elffreeze/actions/workflows/ci.yml/badge.svg)](https://github.com/DeadFromInside-skibidi/elffreeze/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Linux ELF Internals](https://img.shields.io/badge/Domain-Linux%20ELF%20%2F%20GLIBC-FCC624?logo=linux&logoColor=black)](#)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Plain-English Guide](#-plain-english-guide) · [Why ElfFreeze?](#-why-elffreeze) · [Architecture](#-architecture-explained) · [Core Logic](#-core-logic-explained) · [How to Use](#-how-to-use) · [CLI Reference](#-cli-reference) · [CI Recipe](#-github-actions-ci-recipe) · [FAQ](#-troubleshooting--faq)

</div>

---

## 🌍 Plain-English Guide

You compile a Linux C/C++ app on a shiny modern machine (say Ubuntu 24.04), send the binary to someone on Debian 11 or an older container, and it immediately crashes with:

> `version 'GLIBC_2.38' not found (required by ./myapp)`

Why? Unlike Windows (where bundling extra `.dll`s alongside an `.exe` usually works), Linux dynamically linked apps bake in an absolute system loader path (`/lib64/ld-linux-x86-64.so.2`) that refuses to mix a newer `libc.so.6` with an older system loader.

**ElfFreeze** solves this deterministically in pure Python: it reads your ELF's dynamic headers (`PT_INTERP`, `DT_NEEDED`, `.gnu.version_r` symbol versions), tells you the exact highest `GLIBC_x.y` version needed across all libraries, collects matching `.so` files and `ld-linux-*.so.2` from a sysroot, and bundles everything cleanly with an LF-normalized relocatable trampoline launcher (`exec "$HERE/lib/ld-linux-..." --library-path "$HERE/lib" "$HERE/bin/app"`).

---

## 💡 Why ElfFreeze?

| Standard Linux Builds | ElfFreeze |
|---|---|
| `GLIBC_2.38 not found` crashes only show up on users' older distros | Extracts `.gnu.version_r` (`Elf64_Verneed`) requirements statically pre-release |
| Copying `libc.so.6` alongside binary breaks against mismatched host `/lib64/ld-linux` | Bundles matching `ld-linux-*.so.2` + `--library-path "$HERE/lib"` trampoline script cleanly |
| `ldd` & `patchelf` don't run on Windows or cross-compile containers | Pure Python 3.10+ stdlib inspects ELF32/64 & sysroot closures on any OS |

---

## 🏗️ Architecture Explained

```mermaid
flowchart LR
    BIN["myapp (ELF32/64)"] -->|inspect| INFO["elffreeze.elfinfo<br/>PT_INTERP, DT_NEEDED,<br/>DT_RPATH, .gnu.version_r"]
    INFO --> CLOS["elffreeze.bundler<br/>BFS Sysroot Closure +<br/>Virtual linux-vdso Filter"]
    CLOS -->|deps| RPT["Missing / Resolved / Max GLIBC"]
    CLOS -->|freeze| BDL["portable_app/<br/>bin/myapp + lib/*.so +<br/>LF Trampoline Script"]
```

| Module | Responsibility |
|---|---|
| `elffreeze/elfinfo.py` | Pure-Python ELF32/64 parser decoding `PT_INTERP`, `DT_NEEDED`, `DT_SONAME`, `DT_RPATH`/`DT_RUNPATH`, and `DT_VERNEED` (`.gnu.version_r`) |
| `elffreeze/bundler.py` | Transitive dependency resolver across `-L` sysroot dirs + portable directory bundler emitting LF-safe `ld-linux` trampoline launcher |
| `elffreeze/__main__.py` | CLI entrypoint (`inspect`, `deps`, `freeze`) |

---

## ⚙️ Core Logic Explained

1. **`.gnu.version_r` Version Extraction (`elffreeze.elfinfo`)**: Walks `PT_DYNAMIC` entries for `DT_STRTAB` (`5`), `DT_VERNEED` (`0x6FFFFFFE`), and `DT_VERNEEDNUM` (`0x6FFFFFFF`), maps virtual addresses across `PT_LOAD` segments to file offsets, and traverses nested `Elf64_Verneed` + `Elf64_Vernaux` records to determine the numeric tuple maximum (`max_glibc`).
2. **Sysroot BFS & Relocatable Launcher (`elffreeze.bundler`)**: Performs BFS over `DT_NEEDED` plus `os.path.basename(PT_INTERP)` across the binary directory and `-L` sysroot directories while filtering kernel virtual objects (`linux-vdso.so.1`, `linux-gate.so.1`). When `ld-linux*` is collected into `lib/`, writes a POSIX `/bin/sh` trampoline invoking the bundled dynamic loader directly via `--library-path "$HERE/lib"` so the app runs independently of the target host's `glibc`.

> [!NOTE]
> Running on older Linux kernels still requires target kernel ABI compatibility if the bundled `libc.so.6` calls syscalls newer than the target host kernel, so pair sysroot libraries matching your minimum kernel baseline.

---

## 🚀 How to Use

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/elffreeze

# 1. Inspect required libraries & highest GLIBC version tag
elffreeze inspect .\dist\myapp

# 2. Check transitive closure against a sysroot directory
elffreeze deps .\dist\myapp -L .\sysroot\lib

# 3. Bundle binary, .so closure & relocatable launcher cleanly
elffreeze freeze .\dist\myapp -o .\portable_myapp -L .\sysroot\lib
```

---

## 📖 CLI Reference

| Command | Options | Purpose |
|---|---|---|
| `elffreeze inspect <binary>` | — | Show ELF class, `PT_INTERP`, `DT_NEEDED`, and `verneed` (`max_glibc`) |
| `elffreeze deps <binary>` | `-L <lib-dir>` | Resolve full `.so` dependency closure in `-L` dirs (exits `1` if missing) |
| `elffreeze freeze <binary>` | `-o <out-dir>` *(req)*, `-L <lib-dir>`, `--allow-missing` | Assemble `bin/`, `lib/`, and LF-safe trampoline launcher script |

---

## 🤖 GitHub Actions CI Recipe

```yaml
- name: Check GLIBC requirement & pack relocatable ELF bundle
  run: |
    pip install git+https://github.com/DeadFromInside-skibidi/elffreeze
    elffreeze inspect build/myapp
    elffreeze freeze build/myapp -o dist/myapp-portable -L sysroot/x86_64-linux-gnu/lib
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
