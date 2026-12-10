<div align="center">

# ❄️ ElfFreeze

### Static ELF `GLIBC` Version Analyzer & Portable `ld-linux` Trampoline Bundler

*Inspect `DT_NEEDED` and `.gnu.version_r` (`GLIBC_2.38`) requirements, gather transitive `.so` + `ld-linux` loaders from a sysroot, and emit an LF-clean portable launcher*

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Dependencies: Pure Stdlib](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## ⚡ Quick Start

```powershell
pip install -e .
elffreeze inspect .\myapp
elffreeze deps .\myapp -L .\sysroot\lib
elffreeze freeze .\myapp -o .\portable_app -L .\sysroot\lib
```

## 🧪 Testing

```powershell
python -m unittest discover -s tests -v
```
