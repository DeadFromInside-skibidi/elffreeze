"""
elffreeze.bundler — Transitive ELF Dependency Resolver & Portable Bundler
=========================================================================
Collects transitive ``DT_NEEDED`` libraries + dynamic loader (``ld-linux-*`` /
``ld-musl-*``), expands ``$ORIGIN`` in ``RPATH``/``RUNPATH``, enforces
architecture/endianness compatibility, optionally patches ``DT_RUNPATH``/``DT_RPATH``
to ``$ORIGIN/../lib`` when slot capacity permits, verifies SHA-256 read-back
on copied files, and generates a relocatable POSIX trampoline script (plus
optional deterministic ``.tar.gz`` with POSIX ``0755`` modes).
"""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import tarfile
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .elfinfo import ElfBinaryInfo, parse_elf_binary, parse_version_tuple, patch_elf_rpath_bytes

VIRTUAL_LIBS = frozenset({"linux-vdso.so.1", "linux-gate.so.1"})


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _expand_rpath_dirs(info: ElfBinaryInfo, origin_dir: str) -> List[str]:
    out: List[str] = []
    for raw in (info.runpath, info.rpath):
        if not raw:
            continue
        for entry in raw.split(":"):
            p = entry.strip().replace("$ORIGIN", origin_dir).replace("${ORIGIN}", origin_dir)
            if p and os.path.isdir(p):
                out.append(os.path.abspath(p))
    return out


def _safe_lib_filename(name: str) -> str:
    base = os.path.basename(name.replace("\\", "/"))
    if not base or base in (".", "..") or "/" in name or "\\" in name:
        raise ValueError(f"Unsafe DT_NEEDED library name: {name!r}")
    return base


@dataclass
class ElfBundleResult:
    output_dir: str
    copied_libs: List[str] = field(default_factory=list)
    missing_libs: List[str] = field(default_factory=list)
    trampoline_path: str = ""
    archive_path: Optional[str] = None
    max_glibc: Optional[str] = None
    max_glibcxx: Optional[str] = None
    rpath_patched: bool = False
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "output_dir": self.output_dir,
            "copied_libs": list(self.copied_libs),
            "missing_libs": list(self.missing_libs),
            "trampoline_path": self.trampoline_path,
            "archive_path": self.archive_path,
            "max_glibc": self.max_glibc,
            "max_glibcxx": self.max_glibcxx,
            "rpath_patched": self.rpath_patched,
            "warnings": list(self.warnings),
        }


def resolve_elf_closure(
    binary_path: str,
    lib_dirs: Sequence[str] = (),
) -> Tuple[Dict[str, str], List[str], List[str]]:
    """Return ``(resolved_name_to_path, missing_names, ver_tags)``."""
    abs_bin = os.path.abspath(binary_path)
    base_dirs = [os.path.dirname(abs_bin)] + [os.path.abspath(d) for d in lib_dirs if os.path.isdir(d)]

    with open(abs_bin, "rb") as fh:
        root_info = parse_elf_binary(fh.read())

    root_arch = (root_info.is_64bit, root_info.endian, root_info.machine)
    resolved: Dict[str, str] = {}
    missing: List[str] = []
    seen: Set[str] = set()
    all_vers: Set[str] = set()
    for vals in root_info.verneed.values():
        all_vers.update(vals)

    q: deque[Tuple[str, List[str]]] = deque(
        (dep, _expand_rpath_dirs(root_info, os.path.dirname(abs_bin)) + base_dirs) for dep in root_info.needed
    )
    if root_info.interp:
        q.append((os.path.basename(root_info.interp), base_dirs))

    while q:
        lib, search_dirs = q.popleft()
        if lib in seen or lib in VIRTUAL_LIBS:
            continue
        seen.add(lib)
        found = None
        sub: Optional[ElfBinaryInfo] = None
        for d in search_dirs:
            cand = os.path.join(d, lib)
            if os.path.isfile(cand):
                try:
                    with open(cand, "rb") as fh:
                        cand_info = parse_elf_binary(fh.read())
                except ValueError:
                    continue
                if (cand_info.is_64bit, cand_info.endian, cand_info.machine) != root_arch:
                    continue  # skip wrong-arch/wrong-class libraries like ld.so does
                found = cand
                sub = cand_info
                break
        if not found or sub is None:
            missing.append(lib)
            continue
        resolved[lib] = found
        for vals in sub.verneed.values():
            all_vers.update(vals)
        sub_dirs = _expand_rpath_dirs(sub, os.path.dirname(found)) + base_dirs
        for dep in sub.needed:
            if dep not in seen:
                q.append((dep, sub_dirs))

    def _ver_sort(v: str) -> Tuple[int, Tuple[int, ...], str]:
        g = parse_version_tuple(v, "GLIBC_")
        if g is not None:
            return (0, g, v)
        gx = parse_version_tuple(v, "GLIBCXX_")
        if gx is not None:
            return (1, gx, v)
        return (2, (), v)

    return resolved, sorted(missing), sorted(all_vers, key=_ver_sort)


def _write_deterministic_targz(bundle_dir: str, out_targz: str, exec_relpaths: Set[str]) -> str:
    abs_tar = os.path.abspath(out_targz)
    os.makedirs(os.path.dirname(abs_tar) or ".", exist_ok=True)
    files_to_pack: List[Tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(bundle_dir):
        dirnames.sort()
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, bundle_dir).replace("\\", "/")
            files_to_pack.append((rel, full))
    files_to_pack.sort(key=lambda x: x[0])

    with tarfile.open(abs_tar, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        for rel, full in files_to_pack:
            with open(full, "rb") as fh:
                data = fh.read()
            ti = tarfile.TarInfo(rel)
            ti.size = len(data)
            ti.mtime = 0
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mode = 0o755 if rel in exec_relpaths else 0o644
            tf.addfile(ti, io.BytesIO(data))
    return abs_tar


def freeze_portable_bundle(
    binary_path: str,
    output_dir: str,
    *,
    lib_dirs: Sequence[str] = (),
    allow_missing: bool = False,
    patch_rpath: bool = False,
    archive_path: Optional[str] = None,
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
    dst_bin = os.path.join(bin_dir, bname)
    warnings: List[str] = []
    rpath_patched = False

    with open(abs_bin, "rb") as fh:
        bin_bytes = fh.read()
    if patch_rpath:
        bin_bytes, patched, msg = patch_elf_rpath_bytes(bin_bytes, "$ORIGIN/../lib")
        rpath_patched = patched
        if not patched:
            warnings.append(f"{bname}: RPATH not patched ({msg})")

    with open(dst_bin, "wb") as fh:
        fh.write(bin_bytes)
    try:
        os.chmod(dst_bin, 0o755)
    except OSError:
        pass

    copied: List[str] = []
    loader_name: Optional[str] = None
    exec_rels: Set[str] = {f"bin/{bname}", bname}

    for nm, src in sorted(resolved.items()):
        safe_nm = _safe_lib_filename(nm)
        dst = os.path.join(lib_dir, safe_nm)
        shutil.copy2(src, dst)
        if _sha256_file(src) != _sha256_file(dst):
            raise OSError(f"SHA-256 read-back mismatch copying {src} -> {dst}")
        try:
            os.chmod(dst, 0o755)
        except OSError:
            pass
        copied.append(safe_nm)
        exec_rels.add(f"lib/{safe_nm}")
        if safe_nm.startswith(("ld-linux", "ld-musl")):
            loader_name = safe_nm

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
    try:
        os.chmod(trampoline, 0o755)
    except OSError:
        pass

    glibc_vers = [v for v in vers if parse_version_tuple(v, "GLIBC_") is not None]
    glibcxx_vers = [v for v in vers if parse_version_tuple(v, "GLIBCXX_") is not None]

    tar_out = _write_deterministic_targz(out, archive_path, exec_rels) if archive_path else None
    return ElfBundleResult(
        out,
        copied_libs=copied,
        missing_libs=missing,
        trampoline_path=trampoline,
        archive_path=tar_out,
        max_glibc=glibc_vers[-1] if glibc_vers else None,
        max_glibcxx=glibcxx_vers[-1] if glibcxx_vers else None,
        rpath_patched=rpath_patched,
        warnings=warnings,
    )
