"""
elffreeze.elfinfo — Pure-Python ELF Parser (DT_NEEDED, RPATH, GLIBC verneed)
==============================================================================
Parses ELF32/ELF64 dynamic headers, ``PT_INTERP``, ``DT_NEEDED``,
``DT_SONAME``, ``DT_RPATH``/``DT_RUNPATH``, and ``.gnu.version_r``
(``DT_VERNEED``) symbol version requirements, plus safe in-place ``.dynstr``
``RPATH``/``RUNPATH`` slot patching.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14
DT_RPATH = 15
DT_RUNPATH = 29
DT_VERNEED = 0x6FFFFFFE
DT_VERNEEDNUM = 0x6FFFFFFF

_MACHINE_NAMES: Dict[int, str] = {
    3: "x86",
    40: "ARM",
    62: "x86-64",
    183: "AArch64",
    243: "RISC-V",
}


def parse_version_tuple(ver_str: str, prefix: str = "GLIBC_") -> Optional[Tuple[int, ...]]:
    """Parse ``'GLIBC_2.38'`` -> ``(2, 38)``; returns ``None`` for non-numeric tags like ``GLIBC_PRIVATE``."""
    if not ver_str.startswith(prefix):
        return None
    tail = ver_str[len(prefix):]
    parts = tail.split(".")
    if not parts or not all(p.isdigit() for p in parts):
        return None
    return tuple(int(p) for p in parts)


@dataclass
class ElfBinaryInfo:
    is_64bit: bool
    endian: str
    machine: int
    elf_type: int = 0
    interp: Optional[str] = None
    soname: Optional[str] = None
    needed: List[str] = field(default_factory=list)
    rpath: Optional[str] = None
    runpath: Optional[str] = None
    verneed: Dict[str, List[str]] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)

    @property
    def machine_name(self) -> str:
        return _MACHINE_NAMES.get(self.machine, f"EM_{self.machine}")

    def max_version_for(self, prefix: str = "GLIBC_") -> Optional[str]:
        candidates: List[Tuple[Tuple[int, ...], str]] = []
        for vals in self.verneed.values():
            for v in vals:
                vt = parse_version_tuple(v, prefix=prefix)
                if vt is not None:
                    candidates.append((vt, v))
        if not candidates:
            return None
        return max(candidates, key=lambda x: x[0])[1]

    @property
    def max_glibc(self) -> Optional[str]:
        return self.max_version_for("GLIBC_")

    @property
    def max_glibcxx(self) -> Optional[str]:
        return self.max_version_for("GLIBCXX_")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "class": "ELF64" if self.is_64bit else "ELF32",
            "endian": "little" if self.endian == "<" else "big",
            "machine": self.machine_name,
            "machine_id": self.machine,
            "elf_type": self.elf_type,
            "interp": self.interp,
            "soname": self.soname,
            "needed": list(self.needed),
            "rpath": self.rpath,
            "runpath": self.runpath,
            "verneed": {k: list(v) for k, v in self.verneed.items()},
            "max_glibc": self.max_glibc,
            "max_glibcxx": self.max_glibcxx,
            "warnings": list(self.warnings),
        }


def _vaddr_to_off(phdrs: List[Tuple[int, int, int, int]], va: int) -> Optional[int]:
    for pt, off, pva, fsz in phdrs:
        if pt == PT_LOAD and pva <= va < pva + fsz:
            return off + (va - pva)
    return None


def _cstr(data: bytes, off: int, limit: Optional[int] = None) -> str:
    hi = len(data) if limit is None else min(len(data), limit)
    if off < 0 or off >= hi:
        return ""
    end = data.find(b"\x00", off, hi)
    return data[off: hi if end == -1 else end].decode("utf-8", "replace")


def parse_elf_binary(data: bytes) -> ElfBinaryInfo:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("Invalid ELF magic")
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2):
        raise ValueError(f"Unsupported ELF class: {ei_class}")
    if ei_data not in (1, 2):
        raise ValueError(f"Unsupported ELF endianness: {ei_data}")
    is_64 = ei_class == 2
    end = "<" if ei_data == 1 else ">"
    if is_64:
        if len(data) < 64:
            raise ValueError("Truncated ELF64 header")
        et, mach, _v, _ep, phoff, _sho, _fl, _eh, phent, phnum = struct.unpack_from(f"{end}HHIQQQIHHH", data, 16)
        min_ph = 56
    else:
        et, mach, _v, _ep, phoff, _sho, _fl, _eh, phent, phnum = struct.unpack_from(f"{end}HHIIIIIHHH", data, 16)
        min_ph = 32

    if phnum > 0:
        if phent < min_ph:
            raise ValueError(f"Invalid ELF program header size {phent} (expected >= {min_ph})")
        if phoff == 0 or phoff + phnum * phent > len(data):
            raise ValueError("ELF program header table extends past EOF")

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

    interp: Optional[str] = None
    warnings: List[str] = []
    if interp_span:
        ioff, isz = interp_span
        if ioff + isz > len(data):
            warnings.append("PT_INTERP extends past EOF")
        else:
            interp = _cstr(data, ioff, ioff + isz)

    info = ElfBinaryInfo(is_64bit=is_64, endian=end, machine=mach, elf_type=et, interp=interp, warnings=warnings)
    if not dyn_span:
        return info

    doff, dsz = dyn_span
    if doff + dsz > len(data):
        info.warnings.append("PT_DYNAMIC extends past EOF")
    step = 16 if is_64 else 8
    fmt = f"{end}QQ" if is_64 else f"{end}II"
    tags: List[Tuple[int, int]] = []
    strtab_va = None
    strtab_sz: Optional[int] = None
    verneed_va = None
    verneed_num = 0
    for p in range(doff, min(doff + dsz, len(data)), step):
        if p + step > len(data):
            break
        dt, dv = struct.unpack_from(fmt, data, p)
        if dt == DT_NULL:
            break
        tags.append((dt, dv))
        if dt == DT_STRTAB:
            strtab_va = dv
        elif dt == DT_STRSZ:
            strtab_sz = dv
        elif dt == DT_VERNEED:
            verneed_va = dv
        elif dt == DT_VERNEEDNUM:
            verneed_num = dv

    strtab_off = _vaddr_to_off(phdrs, strtab_va) if strtab_va is not None else None
    if strtab_off is None and strtab_va is not None and strtab_va < len(data):
        strtab_off = strtab_va
    strtab_end = (strtab_off + strtab_sz) if (strtab_off is not None and strtab_sz) else None

    if strtab_off is not None:
        for dt, dv in tags:
            if dt == DT_NEEDED:
                info.needed.append(_cstr(data, strtab_off + dv, strtab_end))
            elif dt == DT_SONAME:
                info.soname = _cstr(data, strtab_off + dv, strtab_end)
            elif dt == DT_RPATH:
                info.rpath = _cstr(data, strtab_off + dv, strtab_end)
            elif dt == DT_RUNPATH:
                info.runpath = _cstr(data, strtab_off + dv, strtab_end)

    if verneed_va is not None and verneed_num and strtab_off is not None:
        voff = _vaddr_to_off(phdrs, verneed_va)
        if voff is None and verneed_va < len(data):
            voff = verneed_va
        if voff is not None:
            cur = voff
            seen_vn: set[int] = set()
            for _ in range(min(verneed_num, 4096)):
                if cur in seen_vn or cur < 0 or cur + 16 > len(data):
                    info.warnings.append("Truncated or cyclic DT_VERNEED table")
                    break
                seen_vn.add(cur)
                _vn_ver, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack_from(f"{end}HHIII", data, cur)
                lib_name = _cstr(data, strtab_off + vn_file, strtab_end)
                aux_p = cur + vn_aux
                reqs: List[str] = []
                seen_aux: set[int] = set()
                for _a in range(min(vn_cnt, 4096)):
                    if aux_p in seen_aux or aux_p < 0 or aux_p + 16 > len(data):
                        info.warnings.append(f"Truncated DT_VERNEED aux entry for {lib_name}")
                        break
                    seen_aux.add(aux_p)
                    _hash, _fl, _oth, vna_name, vna_next = struct.unpack_from(f"{end}IHHII", data, aux_p)
                    reqs.append(_cstr(data, strtab_off + vna_name, strtab_end))
                    if not vna_next:
                        break
                    aux_p += vna_next
                info.verneed[lib_name] = reqs
                if not vn_next:
                    break
                cur += vn_next

    return info


def patch_elf_rpath_bytes(data: bytes, new_rpath: str) -> Tuple[bytes, bool, str]:
    """
    Safely overwrite an existing ``DT_RUNPATH`` / ``DT_RPATH`` string in place
    when the existing ``.dynstr`` slot is large enough (and not suffix-shared).
    Returns ``(updated_bytes, patched, message)``.
    """
    info = parse_elf_binary(data)
    end = info.endian
    is_64 = info.is_64bit
    if is_64:
        _t, _m, _v, _ep, phoff, _sho, _fl, _eh, phent, phnum = struct.unpack_from(f"{end}HHIQQQIHHH", data, 16)
    else:
        _t, _m, _v, _ep, phoff, _sho, _fl, _eh, phent, phnum = struct.unpack_from(f"{end}HHIIIIIHHH", data, 16)

    phdrs: List[Tuple[int, int, int, int]] = []
    dyn_span: Optional[Tuple[int, int]] = None
    for i in range(phnum):
        po = phoff + i * phent
        if is_64:
            pt, _pfl, poff, pva, _ppa, pfsz, _pm, _pa = struct.unpack_from(f"{end}IIQQQQQQ", data, po)
        else:
            pt, poff, pva, _ppa, pfsz, _pm, _pfl, _pa = struct.unpack_from(f"{end}IIIIIIII", data, po)
        phdrs.append((pt, poff, pva, pfsz))
        if pt == PT_DYNAMIC:
            dyn_span = (poff, pfsz)
    if not dyn_span:
        return data, False, "no PT_DYNAMIC segment"

    doff, dsz = dyn_span
    step = 16 if is_64 else 8
    fmt = f"{end}QQ" if is_64 else f"{end}II"
    strtab_va = None
    strtab_sz: Optional[int] = None
    rpath_offsets: List[int] = []
    other_offsets: List[int] = []
    for p in range(doff, min(doff + dsz, len(data)), step):
        if p + step > len(data):
            break
        dt, dv = struct.unpack_from(fmt, data, p)
        if dt == DT_NULL:
            break
        if dt == DT_STRTAB:
            strtab_va = dv
        elif dt == DT_STRSZ:
            strtab_sz = dv
        elif dt in (DT_RPATH, DT_RUNPATH):
            rpath_offsets.append(dv)
        elif dt in (DT_NEEDED, DT_SONAME):
            other_offsets.append(dv)

    if strtab_va is None or not rpath_offsets:
        return data, False, "no existing DT_RPATH/DT_RUNPATH slot"
    strtab_off = _vaddr_to_off(phdrs, strtab_va)
    if strtab_off is None and strtab_va < len(data):
        strtab_off = strtab_va
    if strtab_off is None:
        return data, False, "could not locate DT_STRTAB"
    strtab_end = (strtab_off + strtab_sz) if strtab_sz else len(data)

    new_b = new_rpath.encode("utf-8")
    if b"\x00" in new_b:
        raise ValueError("RPATH cannot contain NUL bytes")

    buf = bytearray(data)
    for rel_off in rpath_offsets:
        abs_off = strtab_off + rel_off
        if abs_off >= strtab_end:
            return data, False, "RPATH offset out of .dynstr bounds"
        nul = buf.find(b"\x00", abs_off, strtab_end)
        if nul == -1:
            return data, False, "unterminated RPATH string"
        slot_cap = nul - abs_off
        if len(new_b) > slot_cap:
            return data, False, f"RPATH slot too small ({slot_cap} B < {len(new_b)} B)"
        # Guard against .dynstr suffix sharing
        for other in other_offsets:
            if rel_off <= other <= rel_off + slot_cap:
                return data, False, "RPATH slot shares tail with another .dynstr symbol"
        buf[abs_off: nul] = new_b + b"\x00" * (slot_cap - len(new_b))
    return bytes(buf), True, f"patched {len(rpath_offsets)} RPATH/RUNPATH slot(s) to {new_rpath!r}"
