"""
elffreeze.gui — Windows-10-Style Tkinter ELF Analyzer & Portable Bundler UI
===========================================================================
"""

from __future__ import annotations

import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import Any, Callable, List, Optional, Tuple

from . import __version__
from .bundler import freeze_portable_bundle, resolve_elf_closure
from .elfinfo import parse_elf_binary
from .inspector import verify_target


def _apply_win10_style(root: tk.Tk) -> None:
    style = ttk.Style(root)
    for theme in ("vista", "winnative", "clam"):
        if theme in style.theme_names():
            style.theme_use(theme)
            break
    root.configure(bg="#F0F0F0")
    style.configure("TFrame", background="#F0F0F0")
    style.configure("TLabel", background="#F0F0F0", font=("Segoe UI", 9))
    style.configure("Header.TLabel", background="#F0F0F0", font=("Segoe UI", 10, "bold"))
    style.configure("TButton", font=("Segoe UI", 9), padding=(10, 4))


class ElfFreezeApp:
    """Tkinter desktop window for ElfFreeze."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"ElfFreeze {__version__} — ELF GLIBC Analyzer & Bundler")
        self.root.geometry("840x580")
        self.root.minsize(720, 480)
        _apply_win10_style(self.root)

        self._queue: queue.Queue[Tuple[str, bool, Any]] = queue.Queue()
        self._busy = False
        self._after_id: Optional[str] = None
        self.status_var = tk.StringVar(value="Ready.")
        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._after_id = self.root.after(60, self._poll_queue)

    def _on_close(self) -> None:
        if self._after_id is not None:
            try:
                self.root.after_cancel(self._after_id)
            except tk.TclError:
                pass
            self._after_id = None
        self.root.destroy()

    @staticmethod
    def _make_log(parent: tk.Widget, height: int) -> tk.Text:
        frame = ttk.Frame(parent)
        frame.pack(fill=tk.BOTH, expand=True)
        box = tk.Text(frame, height=height, font=("Consolas", 9), wrap=tk.NONE)
        ysb = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=box.yview)
        xsb = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=box.xview)
        box.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
        box.grid(row=0, column=0, sticky="nsew")
        ysb.grid(row=0, column=1, sticky="ns")
        xsb.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        return box

    def _build_ui(self) -> None:
        nb = ttk.Notebook(self.root)
        nb.pack(fill=tk.BOTH, expand=True, padx=10, pady=(10, 4))

        self._build_tab_inspect(nb)
        self._build_tab_freeze(nb)

        bar = ttk.Frame(self.root)
        bar.pack(fill=tk.X, padx=10, pady=(0, 8))
        ttk.Label(bar, textvariable=self.status_var).pack(side=tk.LEFT)

    def _build_tab_inspect(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Inspect & GLIBC Gate")

        row = ttk.Frame(tab)
        row.pack(fill=tk.X, pady=(0, 8))
        ttk.Label(row, text="ELF or Bundle:").pack(side=tk.LEFT)
        self.insp_path_var = tk.StringVar()
        ttk.Entry(row, textvariable=self.insp_path_var).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        ttk.Button(row, text="File…", command=self._pick_insp_file).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(row, text="Bundle Dir…", command=self._pick_insp_dir).pack(side=tk.LEFT)

        opts = ttk.Frame(tab)
        opts.pack(fill=tk.X, pady=(0, 8))
        ttk.Label(opts, text="Max GLIBC Cap (opt, e.g. 2.31):").pack(side=tk.LEFT)
        self.max_glibc_var = tk.StringVar()
        ttk.Entry(opts, textvariable=self.max_glibc_var, width=10).pack(side=tk.LEFT, padx=(6, 12))
        ttk.Button(opts, text="Inspect ELF", command=self._run_inspect).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(opts, text="Verify Compatibility", command=self._run_verify).pack(side=tk.LEFT)

        self.insp_log = self._make_log(tab, 20)

    def _build_tab_freeze(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Deps & Portable Freeze")

        grid = ttk.Frame(tab)
        grid.pack(fill=tk.X, pady=(0, 8))
        grid.columnconfigure(1, weight=1)

        self.bin_var = tk.StringVar()
        self.lib_dirs_var = tk.StringVar()
        self.out_dir_var = tk.StringVar()
        self.tar_var = tk.StringVar()

        ttk.Label(grid, text="ELF Binary:").grid(row=0, column=0, sticky=tk.W, pady=3)
        ttk.Entry(grid, textvariable=self.bin_var).grid(row=0, column=1, sticky=tk.EW, padx=6, pady=3)
        ttk.Button(grid, text="Browse…", command=self._pick_bin).grid(row=0, column=2, pady=3)

        ttk.Label(grid, text="Sysroot Lib Dirs (; sep):").grid(row=1, column=0, sticky=tk.W, pady=3)
        ttk.Entry(grid, textvariable=self.lib_dirs_var).grid(row=1, column=1, sticky=tk.EW, padx=6, pady=3)
        ttk.Button(grid, text="Add Dir…", command=self._add_lib_dir).grid(row=1, column=2, pady=3)

        ttk.Label(grid, text="Output Folder:").grid(row=2, column=0, sticky=tk.W, pady=3)
        ttk.Entry(grid, textvariable=self.out_dir_var).grid(row=2, column=1, sticky=tk.EW, padx=6, pady=3)
        ttk.Button(grid, text="Browse…", command=self._pick_out_dir).grid(row=2, column=2, pady=3)

        ttk.Label(grid, text="Archive .tar.gz (opt):").grid(row=3, column=0, sticky=tk.W, pady=3)
        ttk.Entry(grid, textvariable=self.tar_var).grid(row=3, column=1, sticky=tk.EW, padx=6, pady=3)
        ttk.Button(grid, text="Save As…", command=self._pick_tar).grid(row=3, column=2, pady=3)

        opts = ttk.Frame(tab)
        opts.pack(fill=tk.X, pady=(0, 8))
        self.allow_miss_var = tk.BooleanVar(value=False)
        self.patch_rpath_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(opts, text="Patch RPATH to $ORIGIN/../lib", variable=self.patch_rpath_var).pack(
            side=tk.LEFT, padx=(0, 12)
        )
        ttk.Checkbutton(opts, text="Allow missing libs", variable=self.allow_miss_var).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Button(opts, text="Resolve Closure", command=self._run_deps).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(opts, text="Freeze Bundle", command=self._run_freeze).pack(side=tk.LEFT)

        self.freeze_log = self._make_log(tab, 16)

    # ------------------------------------------------------------------
    # Dialogs & Thread Plumbing
    # ------------------------------------------------------------------
    def _pick_insp_file(self) -> None:
        p = filedialog.askopenfilename(parent=self.root, title="Select ELF binary")
        if p:
            self.insp_path_var.set(p)

    def _pick_insp_dir(self) -> None:
        d = filedialog.askdirectory(parent=self.root, title="Select frozen bundle directory")
        if d:
            self.insp_path_var.set(d)

    def _pick_bin(self) -> None:
        p = filedialog.askopenfilename(parent=self.root, title="Select ELF binary")
        if p:
            self.bin_var.set(p)

    def _add_lib_dir(self) -> None:
        d = filedialog.askdirectory(parent=self.root, title="Select sysroot library folder")
        if d:
            cur = self.lib_dirs_var.get().strip()
            self.lib_dirs_var.set(f"{cur};{d}" if cur else d)

    def _pick_out_dir(self) -> None:
        d = filedialog.askdirectory(parent=self.root, title="Select output bundle directory")
        if d:
            self.out_dir_var.set(d)

    def _pick_tar(self) -> None:
        p = filedialog.asksaveasfilename(parent=self.root, title="Save portable .tar.gz", defaultextension=".tar.gz", filetypes=[("Gzipped Tar", "*.tar.gz")])
        if p:
            self.tar_var.set(p)

    def _start_worker(self, tag: str, fn: Callable[[], str]) -> None:
        if self._busy:
            messagebox.showinfo("Busy", "An operation is already running.", parent=self.root)
            return
        self._busy = True
        self.status_var.set("Working…")

        def worker() -> None:
            try:
                out = fn()
                self._queue.put((tag, True, out))
            except Exception as exc:  # noqa: BLE001
                self._queue.put((tag, False, str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _poll_queue(self) -> None:
        try:
            while True:
                tag, ok, payload = self._queue.get_nowait()
                self._busy = False
                widget = self.insp_log if tag == "inspect" else self.freeze_log
                widget.delete("1.0", tk.END)
                widget.insert("1.0", payload if ok else f"ERROR: {payload}")
                self.status_var.set("Done." if ok else f"Error: {payload}")
        except queue.Empty:
            pass
        self._after_id = self.root.after(60, self._poll_queue)

    def _run_inspect(self) -> None:
        p = self.insp_path_var.get().strip()
        if not p:
            messagebox.showwarning("Missing input", "Select an ELF binary first.")
            return

        def task() -> str:
            with open(p, "rb") as fh:
                ei = parse_elf_binary(fh.read())
            lines = [
                f"{'ELF64' if ei.is_64bit else 'ELF32'} ({ei.machine_name}, {ei.endian}-endian)",
                f"  PT_INTERP : {ei.interp or '(none)'}",
                f"  SONAME    : {ei.soname or '(none)'}",
                f"  RPATH     : {ei.rpath or '(none)'}",
                f"  RUNPATH   : {ei.runpath or '(none)'}",
                f"  Max GLIBC : {ei.max_glibc or '(none)'}  |  Max GLIBCXX: {ei.max_glibcxx or '(none)'}",
                f"  DT_NEEDED ({len(ei.needed)}):",
            ]
            for dep in ei.needed:
                lines.append(f"    - {dep}")
            if ei.verneed:
                lines.append("  .gnu.version_r:")
                for lib, vers in sorted(ei.verneed.items()):
                    lines.append(f"    {lib}: {', '.join(vers)}")
            for w in ei.warnings:
                lines.append(f"  ! warning: {w}")
            return "\n".join(lines)

        self._start_worker("inspect", task)

    def _run_verify(self) -> None:
        p = self.insp_path_var.get().strip()
        if not p:
            messagebox.showwarning("Missing target", "Select an ELF file or frozen bundle folder.")
            return
        cap = self.max_glibc_var.get().strip() or None

        def task() -> str:
            rep = verify_target(p, max_glibc=cap)
            lines = [f"{'✓ PASS' if rep['ok'] else '✗ FAIL'} [{rep['kind']}] {rep['path']}"]
            for w in rep["warnings"]:
                lines.append(f"  ! warning: {w}")
            for prob in rep["problems"]:
                lines.append(f"  - ERROR: {prob}")
            return "\n".join(lines)

        self._start_worker("inspect", task)

    def _parse_lib_dirs(self) -> List[str]:
        return [d.strip() for d in self.lib_dirs_var.get().split(";") if d.strip()]

    def _run_deps(self) -> None:
        bp = self.bin_var.get().strip()
        if not bp:
            messagebox.showwarning("Missing binary", "Select an ELF binary first.")
            return
        dirs = self._parse_lib_dirs()

        def task() -> str:
            res, missing, vers = resolve_elf_closure(bp, lib_dirs=dirs)
            lines = [f"Resolved ({len(res)}):", *[f"  ✓ {k} -> {v}" for k, v in sorted(res.items())]]
            if missing:
                lines.append(f"Missing ({len(missing)}):")
                lines.extend(f"  ✗ {m}" for m in missing)
            if vers:
                lines.append(f"Version tags: {', '.join(vers)}")
            return "\n".join(lines)

        self._start_worker("freeze", task)

    def _run_freeze(self) -> None:
        bp = self.bin_var.get().strip()
        out = self.out_dir_var.get().strip()
        if not bp or not out:
            messagebox.showwarning("Missing paths", "Select both an ELF binary and output directory.")
            return
        dirs = self._parse_lib_dirs()
        tar_p = self.tar_var.get().strip() or None
        allow_m = bool(self.allow_miss_var.get())
        patch_r = bool(self.patch_rpath_var.get())

        def task() -> str:
            r = freeze_portable_bundle(
                bp,
                out,
                lib_dirs=dirs,
                allow_missing=allow_m,
                patch_rpath=patch_r,
                archive_path=tar_p,
            )
            lines = [
                f"✓ Froze portable bundle -> {r.output_dir}",
                f"  Trampoline : {r.trampoline_path}",
                f"  Copied libs: {', '.join(r.copied_libs) or '(none)'}",
                f"  Max GLIBC  : {r.max_glibc or '(none)'}  |  RPATH patched: {r.rpath_patched}",
            ]
            if r.archive_path:
                lines.append(f"  Archive    : {r.archive_path}")
            for w in r.warnings:
                lines.append(f"  ! warning: {w}")
            return "\n".join(lines)

        self._start_worker("freeze", task)


def launch_gui() -> None:
    root = tk.Tk()
    ElfFreezeApp(root)
    root.mainloop()
