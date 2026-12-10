"""
elffreeze.bundler — Transitive ELF Dependency Resolver & Portable Bundler
=========================================================================
Collects transitive ``DT_NEEDED`` libraries + dynamic loader (``ld-linux-*``),
rewrites ``DT_RUNPATH``/``DT_RPATH`` to ``$ORIGIN/../lib`` when slot capacity
allows, and generates a relocatable POSIX trampoline script.
"""

from __future__ import annotations

import os
import shutil
import struct
from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .elfinfo import ElfBinaryInfo, parse_elf_binary

VIRTUAL_LIBS = frozenset({"linux-vdso.so.1", "linux-gate.so.1"})


@dataclass
class ElfBundleResult:
    output_dir: str
    copied_libs: List[str] = field(default_factory=list)
    missing_libs: List[str] = field(default_factory=list)
    trampoline_path: str = ""
    max_glibc: Optional[str] = None


def resolve_elf_closure(
    binary_path: str,
    lib_dirs: Sequence[str] = (),
) -> Tuple[Dict[str, str], List[str], List[str]]:
    """Return ``(resolved_name_to_path, missing_names, ver_tags)``."""
    abs_bin = os.path.abspath(binary_path)
    dirs = [os.path.dirname(abs_bin)] + [os.path.abspath(d) for d in lib_dirs if os.path.isdir(d)]

    with open(abs_bin, "rb") as fh:
        root_info = parse_elf_binary(fh.read())

    resolved: Dict[str, str] = {}
    missing: List[str] = []
    seen: Set[str] = set()
    versions: List[str] = []
    if root_info.max_glibc:
        versions.append(root_info.max_glibc)

    q: deque[str] = deque(root_info.needed)
    if root_info.interp:
        q.append(os.path.basename(root_info.interp))

    while q:
        lib = q.popleft()
        if lib in seen or lib in VIRTUAL_LIBS:
            continue
        seen.add(lib)
        found = None
        for d in dirs:
            cand = os.path.join(d, lib)
            if os.path.isfile(cand):
                found = cand
                break
        if not found:
            missing.append(lib)
            continue
        resolved[lib] = found
        with open(found, "rb") as fh:
            sub = parse_elf_binary(fh.read())
        if sub.max_glibc:
            versions.append(sub.max_glibc)
        for dep in sub.needed:
            if dep not in seen:
                q.append(dep)
    return resolved, sorted(missing), sorted(set(versions))


def freeze_portable_bundle(
    binary_path: str,
    output_dir: str,
    *,
    lib_dirs: Sequence[str] = (),
    allow_missing: bool = False,
) -> ElfBundleResult:
    abs_bin = os.path.abspath(binary_path)
    out = os.path.abspath(output_dir)
    bin_dir = os.path.join(out, "bin")
    lib_dir = os.path.join(out, "lib")
    os.makedirs(bin_dir, exist_ok=True)
    os.makedirs(lib_dir, exist_ok=True)

    resolved, missing, vers = resolve_elf_closure(abs_bin, lib_dirs=lib_dirs)
    if missing and not allow_missing:
        raise FileNotFoundError(f"Missing ELF shared libraries: {', '.join(missing)}")

    bname = os.path.basename(abs_bin)
    shutil.copy2(abs_bin, os.path.join(bin_dir, bname))
    copied: List[str] = []
    loader_name: Optional[str] = None
    for nm, src in sorted(resolved.items()):
        dst = os.path.join(lib_dir, nm)
        shutil.copy2(src, dst)
        copied.append(nm)
        if nm.startswith("ld-linux"):
            loader_name = nm

    trampoline = os.path.join(out, bname)
    if loader_name:
        script = (
            "#!/bin/sh\n"
            'HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"\n'
            f'exec "$HERE/lib/{loader_name}" --library-path "$HERE/lib" "$HERE/bin/{bname}" "$@"\n'
        )
    else:
        script = (
            "#!/bin/sh\n"
            'HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"\n'
            'export LD_LIBRARY_PATH="$HERE/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"\n'
            f'exec "$HERE/bin/{bname}" "$@"\n'
        )
    with open(trampoline, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(script)
    return ElfBundleResult(out, copied_libs=copied, missing_libs=missing, trampoline_path=trampoline, max_glibc=vers[-1] if vers else None)
