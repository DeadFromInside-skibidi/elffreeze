"""Offline tests for elffreeze (ELF verneed/GLIBC parsing, RPATH patching, closure, freeze, CLI, GUI)."""

from __future__ import annotations

import io
import json
import os
import shutil
import struct
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout

from elffreeze.__main__ import main as cli_main
from elffreeze.bundler import freeze_portable_bundle, resolve_elf_closure
from elffreeze.elfinfo import parse_elf_binary, patch_elf_rpath_bytes
from elffreeze.inspector import verify_target


def _synth_elf(
    interp: str,
    needed: list[str],
    glibc_ver: str | None = None,
    *,
    machine: int = 0x3E,
    runpath: str | None = None,
    extra_ver: str | None = None,
) -> bytes:
    hdr_sz, ph_sz = 64, 3 * 56
    interp_off = hdr_sz + ph_sz
    ib = interp.encode() + b"\x00"
    strtab_off = interp_off + len(ib)
    sb = bytearray(b"\x00")
    need_offs = []
    for n in needed:
        need_offs.append(len(sb))
        sb.extend(n.encode() + b"\x00")

    runpath_off = None
    if runpath is not None:
        runpath_off = len(sb)
        sb.extend(runpath.encode() + b"\x00")

    verneed_off = 0
    verneed_bytes = bytearray()
    verneed_cnt = 0
    if glibc_ver:
        verneed_cnt += 1
        lib_off = len(sb)
        sb.extend(b"libc.so.6\x00")
        ver_off = len(sb)
        sb.extend(glibc_ver.encode() + b"\x00")
        if extra_ver:
            ver2_off = len(sb)
            sb.extend(extra_ver.encode() + b"\x00")
            verneed_bytes.extend(struct.pack("<HHIII", 1, 2, lib_off, 16, 0))
            verneed_bytes.extend(struct.pack("<IHHII", 0, 0, 2, ver_off, 16))
            verneed_bytes.extend(struct.pack("<IHHII", 0, 0, 3, ver2_off, 0))
        else:
            verneed_bytes.extend(struct.pack("<HHIII", 1, 1, lib_off, 16, 0))
            verneed_bytes.extend(struct.pack("<IHHII", 0, 0, 2, ver_off, 0))

    dynstr_bytes = bytes(sb)
    cur = (strtab_off + len(dynstr_bytes) + 7) & ~7
    if verneed_bytes:
        verneed_off = cur
        cur += len(verneed_bytes)
    dyn_off = (cur + 7) & ~7

    dyn_entries = [(5, 0x400000 + strtab_off), (10, len(dynstr_bytes))]
    for no in need_offs:
        dyn_entries.append((1, no))
    if runpath_off is not None:
        dyn_entries.append((29, runpath_off))
    if verneed_bytes:
        dyn_entries.extend([(0x6FFFFFFE, 0x400000 + verneed_off), (0x6FFFFFFF, verneed_cnt)])
    dyn_entries.append((0, 0))
    dyn = b"".join(struct.pack("<QQ", t, v) for t, v in dyn_entries)

    total = dyn_off + len(dyn)
    buf = bytearray(total)
    buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 2, machine, 1, 0x400000, hdr_sz, 0, 0, 64, 56, 3, 64, 0, 0)
    struct.pack_into("<IIQQQQQQ", buf, hdr_sz, 1, 5, 0, 0x400000, 0x400000, total, total, 4096)
    struct.pack_into("<IIQQQQQQ", buf, hdr_sz + 56, 3, 4, interp_off, 0x400000 + interp_off, 0x400000 + interp_off, len(ib), len(ib), 1)
    struct.pack_into("<IIQQQQQQ", buf, hdr_sz + 112, 2, 6, dyn_off, 0x400000 + dyn_off, 0x400000 + dyn_off, len(dyn), len(dyn), 8)
    buf[interp_off: interp_off + len(ib)] = ib
    buf[strtab_off: strtab_off + len(dynstr_bytes)] = dynstr_bytes
    if verneed_bytes:
        buf[verneed_off: verneed_off + len(verneed_bytes)] = verneed_bytes
    buf[dyn_off: dyn_off + len(dyn)] = dyn
    return bytes(buf)


class TestElfFreeze(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="elffreeze_test_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_verneed_glibc_detection_rpath_patch_and_portable_freeze(self):
        sysroot = os.path.join(self.tmp, "sysroot")
        os.makedirs(sysroot)
        app_p = os.path.join(self.tmp, "myapp")
        with open(app_p, "wb") as fh:
            fh.write(
                _synth_elf(
                    "/lib64/ld-linux-x86-64.so.2",
                    ["libfoo.so.1", "libc.so.6"],
                    glibc_ver="GLIBC_2.38",
                    extra_ver="GLIBC_PRIVATE",
                    runpath="/very/long/build/sysroot/lib/directory",
                )
            )
        with open(os.path.join(sysroot, "libfoo.so.1"), "wb") as fh:
            fh.write(_synth_elf("/lib64/ld-linux-x86-64.so.2", ["libc.so.6"], glibc_ver="GLIBC_2.17"))
        with open(os.path.join(sysroot, "libc.so.6"), "wb") as fh:
            fh.write(_synth_elf("/lib64/ld-linux-x86-64.so.2", []))
        with open(os.path.join(sysroot, "ld-linux-x86-64.so.2"), "wb") as fh:
            fh.write(_synth_elf("/lib64/ld-linux-x86-64.so.2", []))

        with open(app_p, "rb") as fh:
            info = parse_elf_binary(fh.read())
        self.assertEqual(info.max_glibc, "GLIBC_2.38")  # GLIBC_PRIVATE does not break numeric max

        out_dir = os.path.join(self.tmp, "frozen")
        tar_path = os.path.join(self.tmp, "myapp-portable.tar.gz")
        res = freeze_portable_bundle(
            app_p, out_dir, lib_dirs=[sysroot], patch_rpath=True, archive_path=tar_path
        )
        self.assertEqual(res.max_glibc, "GLIBC_2.38")
        self.assertTrue(res.rpath_patched)
        self.assertIn("ld-linux-x86-64.so.2", res.copied_libs)
        with open(os.path.join(out_dir, "bin", "myapp"), "rb") as fh:
            self.assertEqual(parse_elf_binary(fh.read()).runpath, "$ORIGIN/../lib")
        with open(res.trampoline_path, "rb") as fh:
            script = fh.read()
        self.assertNotIn(b"\r\n", script)
        self.assertIn(b'ld-linux-x86-64.so.2" --library-path', script)

        # Deterministic tarball must set 0755 on trampoline, bin, and libs
        with tarfile.open(tar_path, "r:gz") as tf:
            modes = {m.name: (m.mode & 0o777, m.mtime) for m in tf.getmembers()}
        self.assertEqual(modes["myapp"], (0o755, 0))
        self.assertEqual(modes["bin/myapp"], (0o755, 0))
        self.assertEqual(modes["lib/libfoo.so.1"], (0o755, 0))

        # Verify bundle passes and --max-glibc 2.31 rejects GLIBC_2.38
        self.assertTrue(verify_target(out_dir, max_glibc="2.38")["ok"])
        self.assertFalse(verify_target(out_dir, max_glibc="2.31")["ok"])

    def test_arch_mismatch_origin_rpath_and_slot_guard(self):
        # Wrong-architecture library (ARM64=183) must be skipped for x86-64 (0x3E) binary
        wrong_dir = os.path.join(self.tmp, "arm_libs")
        good_dir = os.path.join(self.tmp, "x64_libs")
        os.makedirs(wrong_dir)
        os.makedirs(good_dir)
        app_p = os.path.join(self.tmp, "app64")
        with open(app_p, "wb") as fh:
            fh.write(_synth_elf("/lib64/ld-linux-x86-64.so.2", ["libfoo.so.1"], runpath="$ORIGIN/x64_libs"))
        with open(os.path.join(wrong_dir, "libfoo.so.1"), "wb") as fh:
            fh.write(_synth_elf("", [], machine=183))
        with open(os.path.join(good_dir, "libfoo.so.1"), "wb") as fh:
            fh.write(_synth_elf("", [], machine=0x3E))

        # With only wrong_dir, libfoo is missing; with $ORIGIN/x64_libs it resolves automatically!
        res, missing, _ = resolve_elf_closure(app_p, lib_dirs=[wrong_dir])
        self.assertEqual(res["libfoo.so.1"], os.path.join(good_dir, "libfoo.so.1"))
        self.assertIn("ld-linux-x86-64.so.2", missing)

        # Short RUNPATH slot refuses in-place patching cleanly
        short_elf = _synth_elf("", [], runpath="/a")
        patched_bytes, ok, _msg = patch_elf_rpath_bytes(short_elf, "$ORIGIN/../lib")
        self.assertFalse(ok)
        self.assertEqual(patched_bytes, short_elf)

        # Truncated ELF header raises ValueError cleanly
        with self.assertRaises(ValueError):
            parse_elf_binary(b"\x7fELF" + b"\x00" * 10)

    def test_cli_json_and_gui_import(self):
        app_p = os.path.join(self.tmp, "cli_app")
        with open(app_p, "wb") as fh:
            fh.write(_synth_elf("/lib64/ld-linux-x86-64.so.2", ["libc.so.6"], glibc_ver="GLIBC_2.34"))

        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli_main(["inspect", app_p, "--json"]), 0)
        self.assertEqual(json.loads(buf.getvalue())["max_glibc"], "GLIBC_2.34")

        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli_main(["verify", app_p, "--max-glibc", "2.31", "--json"]), 1)
            self.assertEqual(cli_main(["verify", app_p, "--max-glibc", "2.34", "--json"]), 0)

        import elffreeze.gui as gui_mod

        self.assertTrue(callable(gui_mod.launch_gui))


if __name__ == "__main__":
    unittest.main()
