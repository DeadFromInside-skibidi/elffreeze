# Contributing to ElfFreeze

Thanks for helping improve **ElfFreeze**! Keep ELF `.gnu.version_r` parsing, RPATH patching, closure checking, and trampoline bundling pure Python stdlib.

## Setup

```powershell
git clone https://github.com/DeadFromInside-skibidi/elffreeze
cd elffreeze
python -m venv .venv
.venv\Scripts\activate
pip install -e .
python -m unittest discover -s tests -v
```

## Codebase Map

| Module | Role |
|---|---|
| `elffreeze/elfinfo.py` | ELF32/64 `PT_INTERP`, `DT_NEEDED`, `DT_RPATH`, `DT_VERNEED` parser & `.dynstr` RPATH patcher |
| `elffreeze/bundler.py` | Arch-checked BFS `.so` closure resolver, relocatable `ld-linux`/`ld-musl` bundler & `.tar.gz` exporter |
| `elffreeze/inspector.py` | ELF `--max-glibc` gate & frozen bundle verifier |
| `elffreeze/gui.py` | Windows-10-style Tkinter desktop GUI (`elffreeze gui` / `elffreeze-gui`) |
| `elffreeze/__main__.py` | `elffreeze` CLI entrypoint |

## Guidelines

- **Pure stdlib runtime:** Zero third-party dependencies.
- **Thread-safe GUI:** Snapshot Tk variables on the main thread before spawning worker threads, and return results via a `queue.Queue` polled by `root.after()`.
- **Line endings:** Keep `.py`, `.toml`, `.yml`, `.md` files with LF (`\n`) per `.gitattributes`.
