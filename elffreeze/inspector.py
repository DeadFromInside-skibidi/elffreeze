"""
elffreeze.inspector — ELF & Frozen Bundle Verifier (GLIBC Baseline Gate)
========================================================================
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Sequence

from .bundler import VIRTUAL_LIBS, resolve_elf_closure
from .elfinfo import parse_elf_binary, parse_version_tuple


def _normalize_glibc_cap(raw: str) -> tuple[int, ...]:
    s = raw.strip()
    if not s.startswith("GLIBC_"):
        s = "GLIBC_" + s
    vt = parse_version_tuple(s, "GLIBC_")
    if vt is None:
        raise ValueError(f"Invalid GLIBC version specifier: {raw!r} (expected e.g. '2.31' or 'GLIBC_2.31')")
    return vt


def verify_target(
    target_path: str,
    *,
    max_glibc: Optional[str] = None,
    lib_dirs: Sequence[str] = (),
) -> Dict[str, Any]:
    """Verify an ELF binary or frozen portable bundle directory."""
    abs_path = os.path.abspath(target_path)
    problems: List[str] = []
    warnings: List[str] = []
    cap_tuple = _normalize_glibc_cap(max_glibc) if max_glibc else None

    if os.path.isdir(abs_path):
        bin_dir = os.path.join(abs_path, "bin")
        lib_dir = os.path.join(abs_path, "lib")
        if not os.path.isdir(bin_dir) or not os.path.isdir(lib_dir):
            return {
                "ok": False,
                "kind": "bundle",
                "path": abs_path,
                "problems": ["Frozen bundle missing bin/ or lib/ directory"],
                "warnings": [],
            }
        bins = sorted(f for f in os.listdir(bin_dir) if os.path.isfile(os.path.join(bin_dir, f)))
        if not bins:
            return {
                "ok": False,
                "kind": "bundle",
                "path": abs_path,
                "problems": ["Frozen bundle bin/ contains no executable"],
                "warnings": [],
            }
        bin_path = os.path.join(bin_dir, bins[0])
        trampoline = os.path.join(abs_path, bins[0])
        if not os.path.isfile(trampoline):
            problems.append(f"Missing trampoline script {bins[0]!r}")
        else:
            with open(trampoline, "rb") as fh:
                tbytes = fh.read()
            if b"\r\n" in tbytes:
                problems.append("Trampoline script contains CRLF (\\r\\n) line endings")
            if not tbytes.startswith(b"#!/bin/sh\n"):
                problems.append("Trampoline script missing '#!/bin/sh' shebang")

        resolved, missing, vers = resolve_elf_closure(bin_path, lib_dirs=[lib_dir, *lib_dirs])
        if missing:
            problems.append(f"Unresolved ELF dependencies in bundle: {', '.join(missing)}")
        with open(bin_path, "rb") as fh:
            info = parse_elf_binary(fh.read())
        warnings.extend(info.warnings)
        max_found = next((v for v in reversed(vers) if parse_version_tuple(v, "GLIBC_") is not None), None)
        if cap_tuple is not None and max_found is not None:
            found_t = parse_version_tuple(max_found, "GLIBC_")
            if found_t is not None and found_t > cap_tuple:
                problems.append(f"Bundle requires {max_found}, exceeding target cap GLIBC_{'.'.join(map(str, cap_tuple))}")
        return {
            "ok": len(problems) == 0,
            "kind": "bundle",
            "path": abs_path,
            "binary": bins[0],
            "resolved_libs": sorted(resolved),
            "missing_libs": missing,
            "max_glibc": max_found,
            "problems": problems,
            "warnings": warnings,
        }

    if not os.path.isfile(abs_path):
        return {
            "ok": False,
            "kind": "unknown",
            "path": abs_path,
            "problems": [f"Target not found: {target_path}"],
            "warnings": [],
        }

    try:
        with open(abs_path, "rb") as fh:
            info = parse_elf_binary(fh.read())
    except ValueError as exc:
        return {
            "ok": False,
            "kind": "elf",
            "path": abs_path,
            "problems": [str(exc)],
            "warnings": [],
        }

    warnings.extend(info.warnings)
    if cap_tuple is not None and info.max_glibc is not None:
        found_t = parse_version_tuple(info.max_glibc, "GLIBC_")
        if found_t is not None and found_t > cap_tuple:
            problems.append(
                f"Binary requires {info.max_glibc}, exceeding target cap GLIBC_{'.'.join(map(str, cap_tuple))}"
            )

    missing: List[str] = []
    if lib_dirs:
        _res, missing, _vers = resolve_elf_closure(abs_path, lib_dirs=lib_dirs)
        if missing:
            problems.append(f"Missing libraries in -L search dirs: {', '.join(missing)}")

    return {
        "ok": len(problems) == 0,
        "kind": "elf",
        "path": abs_path,
        "info": info.to_dict(),
        "missing_libs": missing,
        "problems": problems,
        "warnings": warnings,
    }
