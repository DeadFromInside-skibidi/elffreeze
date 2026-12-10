"""Offline tests for elffreeze (ELF verneed/GLIBC parsing, closure & freeze)."""

from __future__ import annotations

import os
import shutil
import struct
import tempfile
import unittest

from elffreeze.bundler import freeze_portable_bundle, resolve_elf_closure
from elffreeze.elfinfo import parse_elf_binary


def _synth_elf(interp: str, needed: list[str], glibc_ver: str | None = None) -> bytes:
    hdr_sz, ph_sz = 64, 3 * 56
    interp_off = hdr_sz + ph_sz
    ib = interp.encode() + b"\x00"
    strtab_off = interp_off + len(ib)
    sb = bytearray(b"\x00")
    need_offs = []
    for n in needed:
        need_offs.append(len(sb))
        sb.extend(n.encode() + b"\x00")

    verneed_off = 0
    verneed_bytes = b""
    if glibc_ver:
        lib_off = len(sb)
        sb.extend(b"libc.so.6\x00")
        ver_off = len(sb)
        sb.extend(glibc_ver.encode() + b"\x00")
        # Elf64_Verneed (16B) + Elf64_Vernaux (16B)
        verneed_bytes = struct.pack("<HHIII", 1, 1, lib_off, 16, 0) + struct.pack("<IHHII", 0, 0, 2, ver_off, 0)

    dynstr_bytes = bytes(sb)
    cur = (strtab_off + len(dynstr_bytes) + 7) & ~7
    if verneed_bytes:
        verneed_off = cur
        cur += len(verneed_bytes)
    dyn_off = (cur + 7) & ~7

    dyn_entries = [(5, 0x400000 + strtab_off)]
    for no in need_offs:
        dyn_entries.append((1, no))
    if verneed_bytes:
        dyn_entries.extend([(0x6FFFFFFE, 0x400000 + verneed_off), (0x6FFFFFFF, 1)])
    dyn_entries.append((0, 0))
    dyn = b"".join(struct.pack("<QQ", t, v) for t, v in dyn_entries)

    total = dyn_off + len(dyn)
    buf = bytearray(total)
    buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 2, 0x3E, 1, 0x400000, hdr_sz, 0, 0, 64, 56, 3, 64, 0, 0)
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

    def test_verneed_glibc_detection_and_portable_freeze(self):
        sysroot = os.path.join(self.tmp, "sysroot")
        os.makedirs(sysroot)
        app_p = os.path.join(self.tmp, "myapp")
        with open(app_p, "wb") as fh:
            fh.write(_synth_elf("/lib64/ld-linux-x86-64.so.2", ["libfoo.so.1", "libc.so.6"], glibc_ver="GLIBC_2.38"))
        with open(os.path.join(sysroot, "libfoo.so.1"), "wb") as fh:
            fh.write(_synth_elf("/lib64/ld-linux-x86-64.so.2", ["libc.so.6"], glibc_ver="GLIBC_2.17"))
        with open(os.path.join(sysroot, "libc.so.6"), "wb") as fh:
            fh.write(_synth_elf("/lib64/ld-linux-x86-64.so.2", []))
        with open(os.path.join(sysroot, "ld-linux-x86-64.so.2"), "wb") as fh:
            fh.write(_synth_elf("/lib64/ld-linux-x86-64.so.2", []))

        with open(app_p, "rb") as fh:
            info = parse_elf_binary(fh.read())
        self.assertEqual(info.max_glibc, "GLIBC_2.38")

        out_dir = os.path.join(self.tmp, "frozen")
        res = freeze_portable_bundle(app_p, out_dir, lib_dirs=[sysroot])
        self.assertEqual(res.max_glibc, "GLIBC_2.38")
        self.assertIn("ld-linux-x86-64.so.2", res.copied_libs)
        with open(res.trampoline_path, "rb") as fh:
            script = fh.read()
        self.assertNotIn(b"\r\n", script)
        self.assertIn(b'ld-linux-x86-64.so.2" --library-path', script)


if __name__ == "__main__":
    unittest.main()
