# Contributing to ElfFreeze

Thanks for helping improve **ElfFreeze**! Keep ELF `.gnu.version_r` parsing, closure checking, and trampoline bundling pure Python stdlib.

## Setup

```powershell
git clone https://github.com/DeadFromInside-skibidi/elffreeze
cd elffreeze
pip install -e .
python -m unittest discover -s tests -v
```

## Codebase Map

| Module | Role |
|---|---|
| `elffreeze/elfinfo.py` | ELF32/64 `PT_INTERP`, `DT_NEEDED`, `DT_RPATH`, and `DT_VERNEED` parser |
| `elffreeze/bundler.py` | BFS `.so` closure resolver & relocatable `ld-linux` trampoline bundler |
| `elffreeze/__main__.py` | `elffreeze` CLI entrypoint |
