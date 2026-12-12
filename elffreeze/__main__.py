"""
elffreeze.__main__ — Command-Line Interface
===========================================
    elffreeze inspect ./app [--json]
    elffreeze deps ./app -L ./sysroot/lib [--json]
    elffreeze freeze ./app -o ./portable_app -L ./sysroot/lib [--patch-rpath] [--tar app.tar.gz]
    elffreeze verify ./app_or_bundle [--max-glibc 2.31] [-L ./sysroot/lib] [--json]
    elffreeze gui
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List

from . import __version__
from .bundler import freeze_portable_bundle, resolve_elf_closure
from .elfinfo import parse_elf_binary
from .inspector import verify_target


def _utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


def main(argv: List[str] | None = None) -> int:
    _utf8_console()
    p = argparse.ArgumentParser(prog="elffreeze", description="ELF GLIBC verneed analyzer & portable ld-linux bundler")
    p.add_argument("--version", action="version", version=f"elffreeze {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("inspect", help="print DT_NEEDED, PT_INTERP, RPATH & max GLIBC symbol version")
    pi.add_argument("binary")
    pi.add_argument("--json", action="store_true", help="output machine-readable JSON")

    pd = sub.add_parser("deps", help="resolve transitive ELF dependencies in search dirs")
    pd.add_argument("binary")
    pd.add_argument("-L", "--lib-dir", action="append", default=[])
    pd.add_argument("--json", action="store_true", help="output machine-readable JSON")

    pf = sub.add_parser("freeze", help="bundle ELF binary, .so closure & relocatable trampoline launcher")
    pf.add_argument("binary")
    pf.add_argument("-o", "--output", required=True)
    pf.add_argument("-L", "--lib-dir", action="append", default=[])
    pf.add_argument("--allow-missing", action="store_true")
    pf.add_argument("--patch-rpath", action="store_true", help="patch DT_RUNPATH/DT_RPATH to $ORIGIN/../lib when slot fits")
    pf.add_argument("--tar", dest="archive", default=None, help="also write deterministic .tar.gz with POSIX 0755 modes")
    pf.add_argument("--json", action="store_true", help="output machine-readable JSON")

    pv = sub.add_parser("verify", help="verify ELF GLIBC compatibility cap or frozen bundle integrity")
    pv.add_argument("target", help="ELF binary or frozen bundle directory")
    pv.add_argument("--max-glibc", default=None, help="fail if required GLIBC exceeds e.g. 2.31")
    pv.add_argument("-L", "--lib-dir", action="append", default=[])
    pv.add_argument("--json", action="store_true", help="output machine-readable JSON")

    sub.add_parser("gui", help="launch the ElfFreeze Tkinter desktop GUI")

    args = p.parse_args(argv)
    try:
        if args.cmd == "gui":
            from .gui import launch_gui

            launch_gui()
            return 0

        if args.cmd == "inspect":
            with open(args.binary, "rb") as fh:
                ei = parse_elf_binary(fh.read())
            if args.json:
                print(json.dumps(ei.to_dict(), indent=2))
            else:
                print(
                    f"{'ELF64' if ei.is_64bit else 'ELF32'} ({ei.machine}, {ei.endian}-endian) "
                    f"interp={ei.interp or 'none'}"
                )
                print(f"  DT_NEEDED: {ei.needed}")
                if ei.rpath or ei.runpath:
                    print(f"  RPATH={ei.rpath} RUNPATH={ei.runpath}")
                print(f"  verneed: {ei.verneed} (max_glibc={ei.max_glibc}, max_glibcxx={ei.max_glibcxx})")
                for w in ei.warnings:
                    print(f"  ! warning: {w}")
            return 0

        if args.cmd == "deps":
            res, missing, vers = resolve_elf_closure(args.binary, lib_dirs=args.lib_dir)
            if args.json:
                print(json.dumps({"resolved": res, "missing": missing, "versions": vers, "ok": not missing}, indent=2))
            else:
                print(f"Resolved={list(res)} Missing={missing} Versions={vers}")
            return 1 if missing else 0

        if args.cmd == "freeze":
            r = freeze_portable_bundle(
                args.binary,
                args.output,
                lib_dirs=args.lib_dir,
                allow_missing=args.allow_missing,
                patch_rpath=args.patch_rpath,
                archive_path=args.archive,
            )
            if args.json:
                print(json.dumps(r.to_dict(), indent=2))
            else:
                print(f"Froze -> {r.output_dir} (libs={r.copied_libs}, trampoline={r.trampoline_path})")
                if r.archive_path:
                    print(f"  Archive -> {r.archive_path}")
                for w in r.warnings:
                    print(f"  ! warning: {w}")
            return 0

        if args.cmd == "verify":
            rep = verify_target(args.target, max_glibc=args.max_glibc, lib_dirs=args.lib_dir)
            if args.json:
                print(json.dumps(rep, indent=2))
            else:
                for w in rep["warnings"]:
                    print(f"WARNING: {w}", file=sys.stderr)
                if rep["ok"]:
                    print(f"✓ valid {rep['kind']} ({rep['path']})")
                else:
                    for prob in rep["problems"]:
                        print(f"ERROR: {prob}", file=sys.stderr)
            return 0 if rep["ok"] else 1
        return 1
    except KeyboardInterrupt:
        print("ERROR: Interrupted", file=sys.stderr)
        return 130
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
