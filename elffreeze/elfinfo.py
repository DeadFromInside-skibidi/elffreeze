"""
elffreeze.elfinfo — Pure-Python ELF Parser (DT_NEEDED, RPATH, GLIBC verneed)
==============================================================================
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_SONAME = 14
DT_RPATH = 15
DT_RUNPATH = 29
DT_VERNEED = 0x6FFFFFFE
DT_VERNEEDNUM = 0x6FFFFFFF


@dataclass
class ElfBinaryInfo:
    is_64bit: bool
    endian: str
    machine: int
    interp: Optional[str] = None
    soname: Optional[str] = None
    needed: List[str] = field(default_factory=list)
    rpath: Optional[str] = None
    runpath: Optional[str] = None
    verneed: Dict[str, List[str]] = field(default_factory=dict)  # lib -> ["GLIBC_2.34", ...]

    @property
    def max_glibc(self) -> Optional[str]:
        g = [v for vals in self.verneed.values() for v in vals if v.startswith("GLIBC_")]
        if not g:
            return None
        def ver_key(s: str) -> Tuple[int, ...]:
            return tuple(int(p) for p in s[6:].split(".") if p.isdigit())
        return max(g, key=ver_key)


def _vaddr_to_off(phdrs: List[Tuple[int, int, int, int]], va: int) -> Optional[int]:
    for pt, off, pva, fsz in phdrs:
        if pt == PT_LOAD and pva <= va < pva + fsz:
            return off + (va - pva)
    return None


def _cstr(data: bytes, off: int) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off)
    return data[off: len(data) if end == -1 else end].decode("utf-8", "replace")


def parse_elf_binary(data: bytes) -> ElfBinaryInfo:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("Invalid ELF magic")
    is_64 = data[4] == 2
    end = "<" if data[5] == 1 else ">"
    if is_64:
        _t, mach, _v, _ep, phoff, _sho, _fl, _eh, phent, phnum = struct.unpack_from(f"{end}HHIQQQIHHH", data, 16)
    else:
        _t, mach, _v, _ep, phoff, _sho, _fl, _eh, phent, phnum = struct.unpack_from(f"{end}HHIIIIIHHH", data, 16)

    phdrs: List[Tuple[int, int, int, int]] = []
    interp_span: Optional[Tuple[int, int]] = None
    dyn_span: Optional[Tuple[int, int]] = None
    for i in range(phnum):
        po = phoff + i * phent
        if is_64:
            pt, _pfl, poff, pva, _ppa, pfsz, _pm, _pa = struct.unpack_from(f"{end}IIQQQQQQ", data, po)
        else:
            pt, poff, pva, _ppa, pfsz, _pm, _pfl, _pa = struct.unpack_from(f"{end}IIIIIIII", data, po)
        phdrs.append((pt, poff, pva, pfsz))
        if pt == PT_INTERP:
            interp_span = (poff, pfsz)
        elif pt == PT_DYNAMIC:
            dyn_span = (poff, pfsz)

    interp = _cstr(data, interp_span[0]) if interp_span else None
    info = ElfBinaryInfo(is_64bit=is_64, endian=end, machine=mach, interp=interp)

    if not dyn_span:
        return info

    doff, dsz = dyn_span
    step = 16 if is_64 else 8
    fmt = f"{end}QQ" if is_64 else f"{end}II"
    tags: List[Tuple[int, int]] = []
    strtab_va = None
    verneed_va = None
    verneed_num = 0
    for p in range(doff, doff + dsz, step):
        if p + step > len(data):
            break
        dt, dv = struct.unpack_from(fmt, data, p)
        if dt == DT_NULL:
            break
        tags.append((dt, dv))
        if dt == DT_STRTAB:
            strtab_va = dv
        elif dt == DT_VERNEED:
            verneed_va = dv
        elif dt == DT_VERNEEDNUM:
            verneed_num = dv

    strtab_off = _vaddr_to_off(phdrs, strtab_va) if strtab_va is not None else None
    if strtab_off is None and strtab_va is not None and strtab_va < len(data):
        strtab_off = strtab_va

    if strtab_off is not None:
        for dt, dv in tags:
            if dt == DT_NEEDED:
                info.needed.append(_cstr(data, strtab_off + dv))
            elif dt == DT_SONAME:
                info.soname = _cstr(data, strtab_off + dv)
            elif dt == DT_RPATH:
                info.rpath = _cstr(data, strtab_off + dv)
            elif dt == DT_RUNPATH:
                info.runpath = _cstr(data, strtab_off + dv)

    if verneed_va is not None and verneed_num and strtab_off is not None:
        voff = _vaddr_to_off(phdrs, verneed_va)
        if voff is None and verneed_va < len(data):
            voff = verneed_va
        if voff is not None:
            cur = voff
            for _ in range(verneed_num):
                _vn_ver, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack_from(f"{end}HHIII", data, cur)
                lib_name = _cstr(data, strtab_off + vn_file)
                aux_p = cur + vn_aux
                reqs: List[str] = []
                for _a in range(vn_cnt):
                    _hash, _fl, _oth, vna_name, vna_next = struct.unpack_from(f"{end}IHHII", data, aux_p)
                    reqs.append(_cstr(data, strtab_off + vna_name))
                    if not vna_next:
                        break
                    aux_p += vna_next
                info.verneed[lib_name] = reqs
                if not vn_next:
                    break
                cur += vn_next

    return info
