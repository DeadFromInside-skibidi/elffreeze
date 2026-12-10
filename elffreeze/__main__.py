"""
elffreeze.__main__ — Command-Line Interface
===========================================
    elffreeze inspect ./app
    elffreeze deps ./app -L ./sysroot/lib
    elffreeze freeze ./app -o ./portable_app -L ./sysroot/lib [--allow-missing]
"""

from __future__ import annotations

import argparse
import sys
from typing import List

from . import __version__
from .bundler import freeze_portable_bundle, resolve_elf_closure
from .elfinfo import parse_elf_binary


def main(argv: List[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="elffreeze", description="ELF GLIBC verneed analyzer & portable ld-linux bundler")
    p.add_argument("--version", action="version", version=f"elffreeze {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("inspect", help="print DT_NEEDED, PT_INTERP, RPATH & max GLIBC symbol version")
    pi.add_argument("binary")

    pd = sub.add_parser("deps", help="resolve transitive ELF dependencies in search dirs")
    pd.add_argument("binary")
    pd.add_argument("-L", "--lib-dir", action="append", default=[])

    pf = sub.add_parser("freeze", help="bundle ELF binary, .so closure & relocatable trampoline launcher")
    pf.add_argument("binary")
    pf.add_argument("-o", "--output", required=True)
    pf.add_argument("-L", "--lib-dir", action="append", default=[])
    pf.add_argument("--allow-missing", action="store_true")

    args = p.parse_args(argv)
    try:
        if args.cmd == "inspect":
            with open(args.binary, "rb") as fh:
                ei = parse_elf_binary(fh.read())
            print(f"ELF {'64' if ei.is_64bit else '32'}-bit machine=0x{ei.machine:X} interp={ei.interp}")
            print(f"  DT_NEEDED: {ei.needed}")
            print(f"  verneed: {ei.verneed} (max_glibc={ei.max_glibc})")
        elif args.cmd == "deps":
            res, missing, vers = resolve_elf_closure(args.binary, lib_dirs=args.lib_dir)
            print(f"Resolved={list(res)} Missing={missing} GLIBC={vers}")
            if missing:
                sys.exit(1)
        elif args.cmd == "freeze":
            r = freeze_portable_bundle(args.binary, args.output, lib_dirs=args.lib_dir, allow_missing=args.allow_missing)
            print(f"Froze -> {r.output_dir} (libs={r.copied_libs}, trampoline={r.trampoline_path})")
    except (OSError, ValueError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
