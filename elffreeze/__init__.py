"""elffreeze — Pure-Python ELF GLIBC verneed analyzer & portable bundler."""

from __future__ import annotations

__version__ = "0.2.0"

from .bundler import ElfBundleResult, freeze_portable_bundle, resolve_elf_closure
from .elfinfo import ElfBinaryInfo, parse_elf_binary, parse_version_tuple, patch_elf_rpath_bytes
from .inspector import verify_target

__all__ = [
    "__version__",
    "ElfBinaryInfo",
    "ElfBundleResult",
    "parse_elf_binary",
    "parse_version_tuple",
    "patch_elf_rpath_bytes",
    "resolve_elf_closure",
    "freeze_portable_bundle",
    "verify_target",
]
