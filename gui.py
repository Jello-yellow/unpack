#!/usr/bin/env python3
"""gui.py - desktop window for the unpack tool.

Run with:
    python gui.py
    python gui.py app.exe
    python gui.py --selftest app.exe
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, font as tkfont, ttk

from pekit.diff import diff_files
from pekit.util import human_size
from unpack import Options, unpack_one

# ---------------------------------------------------------------- colours ---
BG = "#0b1120"
PANEL = "#101a2b"
CARD = "#16233a"
CARD2 = "#1d2c46"
LINE = "#24344f"
TEXT = "#e8eefc"
MUTED = "#8ea3c0"
DIM = "#64748b"
ACCENT = "#22d3ee"
ACCENT_HOVER = "#67e8f9"
ACCENT_INK = "#04222c"
GOOD = "#34d399"
WARN = "#fbbf24"
BAD = "#f87171"

FAMILY = "Segoe UI"
FONT = (FAMILY, 10)
FONT_SMALL = (FAMILY, 9)
FONT_BOLD = (FAMILY, 10, "bold")
FONT_TITLE = (FAMILY, 17, "bold")
FONT_H2 = (FAMILY, 11, "bold")
MONO = ("Consolas", 9)

CONFIG_PATH = Path.home() / ".unpack_gui.json"


def _dpi_aware() -> None:
    """Ask Windows for sharp text on high DPI screens."""
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def _enable_dark_mode() -> None:
    """Let Windows draw dark window borders for this process (Win 10 1903+)."""
    try:
        uxtheme = ctypes.WinDLL("uxtheme")
        set_mode = uxtheme[135]  # SetPreferredAppMode
        set_mode.restype = ctypes.c_int
        set_mode.argtypes = [ctypes.c_int]
        set_mode(2)  # ForceDark
    except Exception:
        pass


def _dark_title_bar(root: tk.Tk) -> None:
    """Dark title bar on Windows 10 and 11. Harmless when it fails."""
    try:
        hwnd = ctypes.windll.user32.GetAncestor(root.winfo_id(), 2)
        if not hwnd:
            hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        try:  # allow the dark frame on Windows 10 1809 to 2004
            allow = ctypes.WinDLL("uxtheme")[133]  # AllowDarkModeForWindow
            allow.restype = ctypes.c_bool
            allow.argtypes = [ctypes.c_void_p, ctypes.c_bool]
            allow(hwnd, True)
        except Exception:
            pass
        flag = ctypes.c_int(1)
        for attribute in (20, 19):
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, attribute, ctypes.byref(flag), ctypes.sizeof(flag)
            )
    except Exception:
        pass


# ------------------------------------------------------------- drag & drop ---
class DropFiles:
    """Accept files dragged from Explorer (Windows only)."""

    WM_DROPFILES = 0x0233

    def __init__(self, root: tk.Tk, callback) -> None:
        self.root = root
        self.callback = callback
        self.ok = False
        try:
            user32 = ctypes.windll.user32
            shell32 = ctypes.windll.shell32
            self.hwnd = user32.GetParent(root.winfo_id()) or root.winfo_id()
            self._proto = ctypes.WINFUNCTYPE(
                ctypes.c_longlong,
                ctypes.c_void_p,
                ctypes.c_uint,
                ctypes.c_ulonglong,
                ctypes.c_longlong,
            )
            self._proc = self._proto(self._window_proc)
            user32.SetWindowLongPtrW.restype = ctypes.c_void_p
            user32.SetWindowLongPtrW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
            user32.CallWindowProcW.restype = ctypes.c_longlong
            user32.CallWindowProcW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint,
                                               ctypes.c_ulonglong, ctypes.c_longlong]
            self._old = user32.SetWindowLongPtrW(self.hwnd, -4, self._proc)
            shell32.DragAcceptFiles(self.hwnd, True)
            self.ok = True
        except Exception:
            self.ok = False

    def _window_proc(self, hwnd, msg, wparam, lparam):  # noqa: ANN001
        if msg == self.WM_DROPFILES:
            paths: list[str] = []
            try:
                shell32 = ctypes.windll.shell32
                shell32.DragQueryFileW.restype = ctypes.c_uint
                count = shell32.DragQueryFileW(wparam, 0xFFFFFFFF, None, 0)
                for index in range(count):
                    buffer = ctypes.create_unicode_buffer(1024)
                    if shell32.DragQueryFileW(wparam, index, buffer, 1024):
                        paths.append(buffer.value)
                shell32.DragFinish(wparam)
            except Exception:
                pass
            if paths:
                self.root.after(0, lambda: self.callback(paths[0]))
            return 0
        return ctypes.windll.user32.CallWindowProcW(
            self._old, hwnd, msg, wparam, lparam
        )


# ------------------------------------------------------------------ widgets ---
def _rounded_points(x1, y1, x2, y2, radius) -> list[float]:
    return [
        x1 + radius, y1, x2 - radius, y1, x2, y1, x2, y1 + radius,
        x2, y2 - radius, x2, y2, x2 - radius, y2, x1 + radius, y2,
        x1, y2, x1, y2 - radius, x1, y1 + radius, x1, y1,
    ]


class RoundButton(tk.Canvas):
    def __init__(self, master, text, command, *, height=38, radius=10, fill=ACCENT,
                 hover=ACCENT_HOVER, fg=ACCENT_INK, font=FONT_BOLD, pad=52, width=None):
        body = master.cget("bg") if "bg" in master.keys() else BG
        width = width or tkfont.Font(font=font).measure(text) + pad
        super().__init__(master, width=width, height=height, bg=body,
                         highlightthickness=0, bd=0, cursor="hand2")
        self.command = command
        self.fill = fill
        self.hover = hover
        self.disabled_fill = CARD2
        self.enabled = True
        self.create_polygon(_rounded_points(2, 2, width - 2, height - 2, radius),
                            smooth=True, fill=fill, outline="")
        self._label = self.create_text(width / 2, height / 2, text=text, fill=fg, font=font)
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<ButtonPress-1>", self._on_press)
        self.bind("<ButtonRelease-1>", self._on_release)

    def _paint(self, colour: str) -> None:
        self.itemconfigure(1, fill=colour)

    def _on_enter(self, _event=None) -> None:
        if self.enabled:
            self._paint(self.hover)

    def _on_leave(self, _event=None) -> None:
        self._paint(self.fill if self.enabled else self.disabled_fill)

    def _on_press(self, _event=None) -> None:
        if self.enabled:
            self._paint(CARD2)

    def _on_release(self, event=None) -> None:
        if not self.enabled:
            return
        self._paint(self.hover)
        width = int(self.cget("width"))
        height = int(self.cget("height"))
        if 0 <= event.x <= width and 0 <= event.y <= height and self.command:
            self.command()

    def set_enabled(self, enabled: bool) -> None:
        self.enabled = enabled
        self.configure(cursor="hand2" if enabled else "arrow")
        self._paint(self.fill if enabled else self.disabled_fill)
        self.itemconfigure(self._label, fill=ACCENT_INK if enabled else MUTED)


class ScrollFrame(tk.Frame):
    """A frame that scrolls with the mouse wheel."""

    def __init__(self, master, bg=CARD):
        super().__init__(master, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0)
        self.inner = tk.Frame(self.canvas, bg=bg)
        self.window = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        bar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview,
                            style="Vertical.TScrollbar")
        self.canvas.configure(yscrollcommand=bar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        bar.pack(side="right", fill="y")
        self.inner.bind("<Configure>", self._on_inner)
        self.canvas.bind("<Configure>", self._on_canvas)
        for widget in (self.canvas, self.inner):
            widget.bind("<Enter>", self._bind_wheel)
            widget.bind("<Leave>", self._unbind_wheel)

    def _on_inner(self, _event=None) -> None:
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas(self, event) -> None:
        self.canvas.itemconfigure(self.window, width=event.width)

    def _bind_wheel(self, _event=None) -> None:
        self.canvas.bind_all("<MouseWheel>", self._on_wheel)

    def _unbind_wheel(self, _event=None) -> None:
        self.canvas.unbind_all("<MouseWheel>")

    def _on_wheel(self, event) -> None:
        self.canvas.yview_scroll(int(-event.delta / 120), "units")

    def clear(self) -> None:
        for child in self.inner.winfo_children():
            child.destroy()


# ---------------------------------------------------------------- the app ---
class App:
    def __init__(self, root: tk.Tk, initial: str | None = None, auto: bool = False) -> None:
        self.root = root
        self.path: Path | None = None
        self.doc: dict = {}
        self.report = ""
        self.diff_text = ""
        self.output: Path | None = None
        self.folder: Path | None = None
        self.mode = "file"
        self.batch: list[dict] = []
        self.stop_flag = False
        self.busy = False
        self.finished = False
        self.fail_text = ""
        self.started = 0.0
        self.exit_code = 0
        self.recent: list[str] = []
        self.option_vars: dict[str, tk.Variable] = {}

        _enable_dark_mode()
        self._read_config()
        root.title("unpack - Windows executable inspector")
        root.configure(bg=BG)
        root.geometry(self._centre(1240, 820))
        root.minsize(980, 640)
        self._style()

        self._build()
        self._load_icon()
        root.update_idletasks()
        _dark_title_bar(root)
        root.after(300, lambda: _dark_title_bar(root))
        self.dropper = DropFiles(root, self._on_drop)
        root.protocol("WM_DELETE_WINDOW", root.destroy)
        root.bind("<Control-o>", lambda _e: self.browse())
        root.bind("<Control-r>", lambda _e: self.start_unpack())
        root.bind("<F5>", lambda _e: self.start_unpack())
        root.bind("<Control-Shift-C>", lambda _e: self.copy_report())
        if initial:
            if Path(initial).is_dir():
                self.load_folder(Path(initial))
            else:
                self.load_file(initial)
        self.set_status("Ready. Drop an exe here, or use Browse.")
        if auto and initial:
            root.after(200, self.start_unpack)

    # -- window helpers ----------------------------------------------------
    def _centre(self, width: int, height: int) -> str:
        screen_w = self.root.winfo_screenwidth()
        screen_h = self.root.winfo_screenheight()
        x = max(0, (screen_w - width) // 2)
        y = max(0, (screen_h - height) // 3)
        return f"{width}x{height}+{x}+{y}"

    def _load_icon(self) -> None:
        try:
            image = tk.PhotoImage(file=str(Path(__file__).parent / "assets" / "icon.png"))
            self.root.iconphoto(True, image)
            self._icon = image
        except Exception:
            pass

    def _read_config(self) -> None:
        try:
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            self.recent = [str(item) for item in data.get("recent", [])][:8]
            saved = data.get("options", {})
            self._saved_options = saved if isinstance(saved, dict) else {}
        except Exception:
            self._saved_options = {}

    def _write_config(self) -> None:
        try:
            CONFIG_PATH.write_text(
                json.dumps({"recent": self.recent[:8], "options": self._options_json()}, indent=2),
                encoding="utf-8",
            )
        except OSError:
            pass

    def _options_json(self) -> dict:
        values: dict[str, object] = {}
        for key, var in self.option_vars.items():
            try:
                values[key] = var.get()
            except tk.TclError:
                pass
        return values

    def _style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(
            "Treeview",
            background=CARD,
            fieldbackground=CARD,
            foreground=TEXT,
            borderwidth=0,
            rowheight=28,
            font=FONT,
        )
        style.configure("Treeview.Heading", background=PANEL, foreground=MUTED,
                        borderwidth=0, relief="flat", font=FONT_SMALL)
        style.map("Treeview", background=[("selected", "#25405f")],
                  foreground=[("selected", ACCENT)])
        style.map("Treeview.Heading", background=[("active", CARD2)])
        style.configure("Vertical.TScrollbar", background=PANEL, troughcolor=BG,
                        borderwidth=0, arrowcolor=MUTED, gripcount=0)
        style.configure("Horizontal.TScrollbar", background=PANEL, troughcolor=BG,
                        borderwidth=0, arrowcolor=MUTED, gripcount=0)
        style.configure("Accent.Horizontal.TProgressbar", background=ACCENT,
                        troughcolor=CARD2, borderwidth=0, thickness=4)

    # -- layout ------------------------------------------------------------
    def _build(self) -> None:
        self.root.grid_rowconfigure(1, weight=1)
        self.root.grid_columnconfigure(0, weight=1)

        header = tk.Frame(self.root, bg=PANEL, height=64)
        header.grid(row=0, column=0, sticky="ew")
        header.pack_propagate(False)
        inner = tk.Frame(header, bg=PANEL)
        inner.pack(fill="both", expand=True, padx=20, pady=10)

        mark = tk.Canvas(inner, width=34, height=34, bg=PANEL, highlightthickness=0)
        mark.create_polygon(_rounded_points(2, 2, 32, 32, 9), smooth=True,
                            fill=ACCENT, outline="")
        mark.create_text(17, 17, text="U", fill=ACCENT_INK, font=(FAMILY, 14, "bold"))
        mark.pack(side="left")
        title_box = tk.Frame(inner, bg=PANEL)
        title_box.pack(side="left", padx=(10, 0))
        tk.Label(title_box, text="unpack", bg=PANEL, fg=TEXT, font=FONT_TITLE).pack(anchor="w")
        tk.Label(title_box, text="Windows executable inspector", bg=PANEL, fg=MUTED,
                 font=FONT_SMALL).pack(anchor="w")

        actions = tk.Frame(inner, bg=PANEL)
        actions.pack(side="right")
        self.recent_button = tk.Menubutton(actions, text="Recent", bg=CARD, fg=TEXT,
                                           activebackground=CARD2, activeforeground=ACCENT,
                                           bd=0, relief="flat", font=FONT_SMALL,
                                           padx=12, pady=6, cursor="hand2")
        self.recent_button.pack(side="right", padx=(8, 0))
        self.diff_button = self._flat_button(actions, "Compare", self.start_diff)
        self.diff_button.pack(side="right", padx=(8, 0))
        self.copy_button = self._flat_button(actions, "Copy report", self.copy_report)
        self.copy_button.pack(side="right", padx=(8, 0))
        self.open_button = self._flat_button(actions, "Open output", self.open_output)
        self.open_button.pack(side="right", padx=(8, 0))
        self._refresh_recent()

        body = tk.Frame(self.root, bg=BG)
        body.grid(row=1, column=0, sticky="nsew", padx=16, pady=16)

        sidebar = tk.Frame(body, bg=BG, width=336)
        sidebar.pack(side="left", fill="y", padx=(0, 16))
        sidebar.pack_propagate(False)

        side_scroll = ScrollFrame(sidebar, bg=BG)
        side_scroll.pack(fill="both", expand=True)

        main = tk.Frame(body, bg=BG)
        main.pack(side="left", fill="both", expand=True)

        self._build_sidebar(side_scroll.inner)
        self._build_tabs(main)
        self._build_status()

    def _flat_button(self, master, text, command) -> tk.Label:
        label = tk.Label(master, text=text, bg=CARD, fg=TEXT, font=FONT_SMALL,
                         padx=12, pady=6, cursor="hand2")
        label.bind("<Button-1>", lambda _e: command())
        label.bind("<Enter>", lambda _e: label.configure(bg=CARD2, fg=ACCENT))
        label.bind("<Leave>", lambda _e: label.configure(bg=CARD, fg=TEXT))
        return label

    def _card(self, master, title: str | None = None) -> tk.Frame:
        outer = tk.Frame(master, bg=CARD, highlightthickness=1,
                         highlightbackground=LINE, bd=0)
        if title:
            tk.Label(outer, text=title.upper(), bg=CARD, fg=MUTED,
                     font=(FAMILY, 8, "bold")).pack(anchor="w", padx=14, pady=(12, 0))
        inner = tk.Frame(outer, bg=CARD)
        inner.pack(fill="both", expand=True, padx=14, pady=(8, 14))
        return outer, inner

    def _build_sidebar(self, parent: tk.Frame) -> None:
        drop, drop_inner = self._card(parent)
        drop.pack(fill="x")

        self.drop_canvas = tk.Canvas(drop_inner, height=118, bg=CARD, highlightthickness=0,
                                     cursor="hand2")
        self.drop_canvas.pack(fill="x")
        self._drop_hover = False
        self._draw_drop_zone()
        self.drop_canvas.bind("<Button-1>", lambda _e: self.browse())
        self.drop_canvas.bind("<Enter>", lambda _e: self._set_drop_hover(True))
        self.drop_canvas.bind("<Leave>", lambda _e: self._set_drop_hover(False))
        self.drop_canvas.bind("<Configure>", lambda _e: self._draw_drop_zone())

        file_card, file_inner = self._card(parent, "File")
        file_card.pack(fill="x", pady=(12, 0))
        self.name_label = tk.Label(file_inner, text="No file chosen", bg=CARD, fg=TEXT,
                                   font=FONT_H2, anchor="w", justify="left", wraplength=280)
        self.name_label.pack(fill="x")
        self.meta_label = tk.Label(file_inner, text="Drop a file above, or press Browse.",
                                   bg=CARD, fg=MUTED, font=FONT_SMALL, anchor="w",
                                   justify="left", wraplength=280)
        self.meta_label.pack(fill="x", pady=(4, 0))
        self.hash_label = tk.Label(file_inner, text="", bg=CARD, fg=DIM, font=("Consolas", 8),
                                   anchor="w", justify="left", wraplength=280)
        self.hash_label.pack(fill="x", pady=(6, 0))

        options_card, options_inner = self._card(parent, "Options")
        options_card.pack(fill="x", pady=(12, 0))

        self._check(options_inner, "strings", "Dump printable strings", False)
        self._check(options_inner, "carve", "Look for archives in the overlay", True)
        self._check(options_inner, "symbols", "Download public PDB (network)", False)

        deep_row = tk.Frame(options_inner, bg=CARD)
        deep_row.pack(fill="x", pady=(2, 0))
        self.deep_box = tk.Spinbox(deep_row, from_=1, to=4, width=3, bg=CARD2, fg=TEXT,
                                   buttonbackground=CARD2, relief="flat", font=FONT_SMALL,
                                   insertbackground=TEXT, justify="center")
        self.deep_box.pack(side="right", padx=(6, 0))
        self.deep_box.delete(0, "end")
        self.deep_box.insert(0, str(int(self._saved_options.get("deep_level", 1) or 1)))
        self._check(deep_row, "deep_on", "Unpack files found inside", False)

        disasm_row = tk.Frame(options_inner, bg=CARD)
        disasm_row.pack(fill="x", pady=(2, 0))
        self._check(disasm_row, "disasm", "Disassemble entry point (capstone)", False)

        out_label = tk.Label(options_inner, text="OUTPUT FOLDER", bg=CARD, fg=MUTED,
                             font=(FAMILY, 8, "bold"))
        out_label.pack(anchor="w", pady=(12, 2))
        out_row = tk.Frame(options_inner, bg=CARD)
        out_row.pack(fill="x")
        self.out_entry = tk.Entry(out_row, bg=CARD2, fg=TEXT, relief="flat", font=FONT_SMALL,
                                  insertbackground=TEXT)
        self.out_entry.pack(side="left", fill="x", expand=True, ipady=5)
        self.out_entry.insert(0, str(self._saved_options.get("out", "")))
        pick = tk.Label(out_row, text="...", bg=CARD2, fg=ACCENT, font=FONT_BOLD, padx=8,
                        cursor="hand2")
        pick.pack(side="left", padx=(6, 0), ipady=4)
        pick.bind("<Button-1>", lambda _e: self.pick_output())
        tk.Label(options_inner, text="Leave empty: write next to the file.", bg=CARD,
                 fg=DIM, font=(FAMILY, 8), anchor="w").pack(fill="x", pady=(4, 0))

        for key in ("strings", "carve", "symbols", "deep_on", "disasm"):
            saved = self._saved_options.get(key)
            if isinstance(saved, bool):
                self.option_vars[key].set(saved)

        self.run_button = RoundButton(parent, "Unpack", self.start_unpack, height=44)
        self.run_button.pack(fill="x", pady=(16, 0))
        self.browse_button = RoundButton(parent, "Browse for a file", self.browse,
                                         height=36, fill=CARD2, hover=LINE, fg=TEXT)
        self.browse_button.pack(fill="x", pady=(8, 0))
        self.folder_button = RoundButton(parent, "Choose a folder", self.browse_folder,
                                         height=36, fill=CARD2, hover=LINE, fg=TEXT)
        self.folder_button.pack(fill="x", pady=(8, 0))

    def _check(self, master, key: str, label: str, default: bool) -> None:
        variable = tk.BooleanVar(value=default)
        self.option_vars[key] = variable
        box = tk.Checkbutton(
            master, text=label, variable=variable, bg=CARD, fg=TEXT, font=FONT_SMALL,
            activebackground=CARD, activeforeground=ACCENT, selectcolor=CARD2,
            highlightthickness=0, bd=0, anchor="w", cursor="hand2", padx=0,
        )
        box.pack(fill="x")

    def _set_drop_hover(self, hover: bool) -> None:
        self._drop_hover = hover
        self._draw_drop_zone()

    def _draw_drop_zone(self) -> None:
        canvas = self.drop_canvas
        canvas.delete("all")
        width = max(canvas.winfo_width(), 240)
        bright = getattr(self, "_drop_hover", False)
        colour = ACCENT if bright else LINE
        canvas.create_polygon(_rounded_points(2, 2, width - 2, 114, 12), smooth=True,
                              fill=CARD2 if bright else CARD, outline=colour, width=2,
                              dash=(5, 4))
        canvas.create_text(width / 2, 44, text="Drop an exe here", fill=TEXT,
                           font=(FAMILY, 12, "bold"))
        canvas.create_text(width / 2, 68, text="or click to browse", fill=MUTED,
                           font=FONT_SMALL)
        canvas.create_text(width / 2, 92, text=".exe   .dll   .sys   .bin", fill=DIM,
                           font=("Consolas", 8))

    def _build_tabs(self, parent: tk.Frame) -> None:
        bar = tk.Frame(parent, bg=BG)
        bar.pack(fill="x")
        self.tab_buttons: dict[str, tk.Label] = {}
        self.tab_marks: dict[str, tk.Frame] = {}
        self.pages: dict[str, tk.Frame] = {}
        self.active_tab = ""

        holder = tk.Frame(parent, bg=CARD, highlightthickness=1,
                          highlightbackground=LINE)
        holder.pack(fill="both", expand=True, pady=(0, 0))

        for name in ("Overview", "Batch", "Files", "Resources", "Findings", "JSON", "Diff"):
            column = tk.Frame(bar, bg=BG)
            column.pack(side="left")
            button = tk.Label(column, text=name, bg=BG, fg=MUTED, font=FONT,
                              padx=14, pady=8, cursor="hand2")
            button.pack()
            button.bind("<Button-1>", lambda _e, n=name: self.select_tab(n))
            mark = tk.Frame(column, bg=BG, height=2)
            mark.pack(fill="x")
            self.tab_buttons[name] = button
            self.tab_marks[name] = mark
            page = tk.Frame(holder, bg=CARD)
            self.pages[name] = page

        # Overview -----------------------------------------------------
        overview = self.pages["Overview"]
        self.report_text = self._text_widget(overview, MONO)
        self.report_text.configure(state="normal")
        self._fill_text(self.report_text, "Nothing unpacked yet.\n\n"
                        "Pick a file on the left, then press Unpack.\n")

        # Batch --------------------------------------------------------
        batch = self.pages["Batch"]
        tk.Label(batch, text="Pick a folder, then press Unpack. Every .exe, .dll and .sys "
                             "in it gets its own output folder. Click a row to load its "
                             "report in the Overview tab.",
                 bg=CARD, fg=MUTED, font=FONT_SMALL, anchor="w", justify="left",
                 wraplength=760).pack(fill="x", padx=14, pady=(12, 0))
        self.batch_tree = self._tree(batch, ("file", "format", "findings", "written", "output"),
                                     ("File", "Format", "Findings", "Written", "Output"),
                                     (180, 150, 170, 60, 230),
                                     align=("w", "w", "w", "e", "w"))
        self.batch_tree.bind("<<TreeviewSelect>>", self._on_batch_select)
        self.batch_tree.bind("<Double-1>", self._open_batch_output)

        # Files --------------------------------------------------------
        files = self.pages["Files"]
        filter_row = tk.Frame(files, bg=CARD)
        filter_row.pack(fill="x", padx=12, pady=(10, 6))
        tk.Label(filter_row, text="Filter", bg=CARD, fg=MUTED, font=FONT_SMALL).pack(side="left")
        self.filter_var = tk.StringVar()
        self.filter_var.trace_add("write", lambda *_: self._refresh_files())
        entry = tk.Entry(filter_row, textvariable=self.filter_var, bg=CARD2, fg=TEXT,
                         relief="flat", font=FONT_SMALL, insertbackground=TEXT)
        entry.pack(side="left", fill="x", expand=True, padx=(8, 0), ipady=4)
        self.files_tree = self._tree(files, ("path", "size", "note"),
                                     ("File", "Size", "Note"), (0, 100, 220),
                                     align=("w", "e", "w"))
        self.files_tree.bind("<Double-1>", lambda _e: self.open_selected_file())

        # Resources ----------------------------------------------------
        resources = self.pages["Resources"]
        self.res_tree = self._tree(resources, ("type", "name", "lang", "size"),
                                   ("Type", "Name", "Language", "Size"),
                                   (150, 240, 90, 90),
                                   align=("w", "w", "w", "e"))

        # Findings -----------------------------------------------------
        findings = self.pages["Findings"]
        self.findings_scroll = ScrollFrame(findings, bg=CARD)
        self.findings_scroll.pack(fill="both", expand=True, padx=12, pady=10)

        # JSON ---------------------------------------------------------
        json_page = self.pages["JSON"]
        self.json_text = self._text_widget(json_page, MONO)

        # Diff ---------------------------------------------------------
        diff_page = self.pages["Diff"]
        top = tk.Frame(diff_page, bg=CARD)
        top.pack(fill="x", padx=12, pady=(10, 0))
        tk.Label(top, text="Compare this file with another build.", bg=CARD, fg=MUTED,
                 font=FONT_SMALL).pack(side="left")
        self.diff_text_widget = self._text_widget(diff_page, MONO)

        self.select_tab("Overview")

    def _text_widget(self, master, font) -> tk.Text:
        frame = tk.Frame(master, bg=CARD)
        frame.pack(fill="both", expand=True, padx=12, pady=10)
        widget = tk.Text(frame, bg=CARD, fg=TEXT, font=font, relief="flat", wrap="none",
                         insertbackground=TEXT, padx=10, pady=8, bd=0,
                         selectbackground="#25405f", selectforeground=ACCENT)
        ybar = ttk.Scrollbar(frame, orient="vertical", command=widget.yview,
                             style="Vertical.TScrollbar")
        xbar = ttk.Scrollbar(frame, orient="horizontal", command=widget.xview,
                             style="Horizontal.TScrollbar")
        widget.configure(yscrollcommand=ybar.set, xscrollcommand=xbar.set)
        widget.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        xbar.grid(row=1, column=0, sticky="ew")
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)
        for tag, options in {
            "head": {"foreground": ACCENT, "font": (FAMILY, 9, "bold")},
            "find": {"foreground": WARN},
            "warn": {"foreground": BAD},
            "dim": {"foreground": MUTED},
        }.items():
            widget.tag_configure(tag, **options)
        widget.configure(state="disabled")
        return widget

    def _tree(self, master, columns, headings, widths, align=None) -> ttk.Treeview:
        frame = tk.Frame(master, bg=CARD)
        frame.pack(fill="both", expand=True, padx=12, pady=10)
        tree = ttk.Treeview(frame, columns=columns, show="headings", style="Treeview")
        aligns = align or ("w",) * len(columns)
        for column, heading, width, anchor in zip(columns, headings, widths, aligns):
            tree.heading(column, text=heading, anchor=anchor)
            tree.column(column, width=width, anchor=anchor, stretch=(column == "path"))
        bar = ttk.Scrollbar(frame, orient="vertical", command=tree.yview,
                            style="Vertical.TScrollbar")
        tree.configure(yscrollcommand=bar.set)
        tree.grid(row=0, column=0, sticky="nsew")
        bar.grid(row=0, column=1, sticky="ns")
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)
        tree.tag_configure("odd", background="#132035")
        tree.tag_configure("bad", foreground=BAD)
        return tree

    def _build_status(self) -> None:
        status = tk.Frame(self.root, bg=PANEL, height=34)
        status.grid(row=2, column=0, sticky="ew")
        status.pack_propagate(False)
        self.status_label = tk.Label(status, text="Ready", bg=PANEL, fg=MUTED,
                                     font=FONT_SMALL, anchor="w")
        self.status_label.pack(side="left", padx=18)
        self.progress = ttk.Progressbar(status, mode="indeterminate", length=170,
                                        style="Accent.Horizontal.TProgressbar")
        self.progress.pack(side="right", padx=18, pady=13)
        self.progress.pack_forget()
        self.stop_button = tk.Label(status, text="Stop", bg=CARD2, fg=BAD, font=FONT_SMALL,
                                    padx=12, pady=3, cursor="hand2")
        self.stop_button.bind("<Button-1>", lambda _e: self.stop_batch())

    # -- tabs --------------------------------------------------------------
    def select_tab(self, name: str) -> None:
        for tab, page in self.pages.items():
            if tab == name:
                page.pack(fill="both", expand=True)
                self.tab_buttons[tab].configure(fg=TEXT, bg=CARD)
                self.tab_marks[tab].configure(bg=ACCENT)
            else:
                page.pack_forget()
                self.tab_buttons[tab].configure(fg=MUTED, bg=BG)
                self.tab_marks[tab].configure(bg=BG)
        self.active_tab = name

    # -- file choice -------------------------------------------------------
    def browse(self) -> None:
        path = filedialog.askopenfilename(
            title="Choose an executable",
            filetypes=[("Windows executables", "*.exe *.dll *.sys *.ocx *.cpl *.bin"),
                       ("All files", "*.*")],
        )
        if path:
            self.load_file(path)

    def pick_output(self) -> None:
        folder = filedialog.askdirectory(title="Choose the output folder")
        if folder:
            self.out_entry.delete(0, "end")
            self.out_entry.insert(0, folder)

    def _on_drop(self, path: str) -> None:
        target = Path(path)
        if target.is_dir():
            self.load_folder(target)
        else:
            self.load_file(path)

    def load_file(self, path: str) -> None:
        target = Path(path)
        if target.is_dir():
            return
        if not target.is_file():
            self.set_status(f"Not found: {target}", bad=True)
            return
        self.path = target
        self.mode = "file"
        self.folder = None
        try:
            size = target.stat().st_size
        except OSError:
            size = 0
        self.name_label.configure(text=target.name)
        self.meta_label.configure(text=f"{human_size(size)}  -  {target.parent}")
        self.hash_label.configure(text="")
        self.report = ""
        self.doc = {}
        self.output = None
        self.diff_text = ""
        self._fill_text(self.report_text, "Press Unpack to read this file.\n")
        self._fill_text(self.json_text, "")
        self._fill_text(self.diff_text_widget, "")
        self.findings_scroll.clear()
        self._clear_tree(self.files_tree)
        self._clear_tree(self.res_tree)
        self._remember(target)
        self.set_status(f"Selected {target.name}. Press Unpack.")

    def _remember(self, path: Path) -> None:
        text = str(path)
        self.recent = [item for item in self.recent if item.lower() != text.lower()]
        self.recent.insert(0, text)
        self.recent = self.recent[:8]
        self._refresh_recent()
        self._write_config()

    def _refresh_recent(self) -> None:
        menu = tk.Menu(self.recent_button, tearoff=0, bg=CARD, fg=TEXT,
                       activebackground=CARD2, activeforeground=ACCENT, bd=0,
                       font=FONT_SMALL)
        if not self.recent:
            menu.add_command(label="Nothing yet", state="disabled")
        for item in self.recent:
            menu.add_command(label=Path(item).name + f"   ({Path(item).parent})",
                             command=lambda p=item: self.load_file(p))
        menu.add_separator()
        menu.add_command(label="Clear list", command=self._clear_recent)
        self.recent_button.configure(menu=menu)

    def _clear_recent(self) -> None:
        self.recent = []
        self._refresh_recent()
        self._write_config()

    # -- the job -----------------------------------------------------------
    def _options(self) -> Options:
        return Options(
            want_strings=bool(self.option_vars["strings"].get()),
            carve=bool(self.option_vars["carve"].get()),
            deep=int(self._deep_level()) if self.option_vars["deep_on"].get() else 0,
            symbols=bool(self.option_vars["symbols"].get()),
            disasm=32 if self.option_vars["disasm"].get() else 0,
        )

    def _output_root(self, fallback: Path) -> Path:
        folder_text = self.out_entry.get().strip()
        return Path(folder_text) if folder_text else fallback

    def start_unpack(self) -> None:
        if self.busy:
            return
        if self.mode == "folder" and self.folder and self.folder.is_dir():
            self.start_batch()
            return
        if not self.path or not self.path.is_file():
            self.browse()
            return
        self._begin(f"Unpacking {self.path.name}...")
        self._write_config()
        thread = threading.Thread(
            target=self._work,
            args=(self.path, self._output_root(self.path.parent), self._options()),
            daemon=True,
        )
        thread.start()

    # -- folder mode -------------------------------------------------------
    @staticmethod
    def _folder_targets(folder: Path) -> list[Path]:
        try:
            return sorted(
                item for item in folder.iterdir()
                if item.is_file() and item.suffix.lower() in (".exe", ".dll", ".sys")
            )
        except OSError:
            return []

    def browse_folder(self) -> None:
        folder = filedialog.askdirectory(title="Choose a folder with executables")
        if folder:
            self.load_folder(Path(folder))

    def load_folder(self, folder: Path) -> None:
        targets = self._folder_targets(folder)
        if not targets:
            self.set_status(f"No .exe, .dll or .sys files in {folder.name}.", bad=True)
            return
        self.folder = folder
        self.mode = "folder"
        self.path = None
        self.batch = []
        self.name_label.configure(text=folder.name)
        self.meta_label.configure(text=f"{len(targets)} executable files in this folder")
        self.hash_label.configure(text="")
        self._clear_tree(self.batch_tree)
        self._clear_tree(self.files_tree)
        self._clear_tree(self.res_tree)
        self.findings_scroll.clear()
        self.tab_buttons["Batch"].configure(text="Batch")
        self._fill_text(self.report_text, "Press Unpack to read every executable in this folder.\n")
        self._fill_text(self.json_text, "")
        self.select_tab("Batch")
        self.set_status(f"{len(targets)} files ready. Press Unpack.")

    def start_batch(self) -> None:
        folder = self.folder
        if not folder:
            return
        targets = self._folder_targets(folder)
        if not targets:
            self.set_status("No .exe, .dll or .sys files in that folder.", bad=True)
            return
        self.batch = []
        self.stop_flag = False
        self._clear_tree(self.batch_tree)
        self.tab_buttons["Batch"].configure(text="Batch")
        self._begin(f"Unpacking {len(targets)} files...")
        self.stop_button.pack(side="right", padx=(0, 12))
        self._write_config()
        thread = threading.Thread(
            target=self._batch_work,
            args=(targets, self._output_root(folder), self._options()),
            daemon=True,
        )
        thread.start()

    def stop_batch(self) -> None:
        if not self.busy:
            return
        self.stop_flag = True
        self.set_status("Stopping after the current file...")

    def _batch_work(self, targets: list[Path], root_dir: Path, options: Options) -> None:
        for index, target in enumerate(targets, 1):
            if self.stop_flag:
                break
            self.root.after(0, self._batch_progress, index, len(targets), target.name)
            try:
                ok, doc, output, report = unpack_one(target, root_dir, options)
                entry = {"file": str(target), "ok": ok, "doc": doc, "output": output,
                         "report": report, "error": ""}
            except Exception as exc:
                entry = {"file": str(target), "ok": False, "doc": {}, "output": None,
                         "report": "", "error": f"{type(exc).__name__}: {exc}"}
            self.root.after(0, self._batch_add, entry)
        self.root.after(0, self._batch_done)

    def _batch_progress(self, index: int, total: int, name: str) -> None:
        self.status_label.configure(text=f"Unpacking {index} of {total}: {name}")

    def _batch_add(self, entry: dict) -> None:
        self.batch.append(entry)
        doc = entry["doc"] or {}
        pe = doc.get("pe") or {}
        if pe:
            machine = str(pe.get("machine", "?")).split(" (")[0]
            subsystem = str(pe.get("subsystem", "?")).replace("Windows ", "")
            fmt = f"{machine} / {subsystem}"
        elif doc.get("error"):
            fmt = "not a PE image"
        else:
            fmt = "unknown"
        names = ", ".join(item.get("name", "?") for item in doc.get("findings", [])) or "-"
        written = len(doc.get("extracted", []))
        output = Path(entry["output"]).name if entry["output"] else "-"
        index = len(self.batch) - 1
        tags = ("bad",) if not entry["ok"] else (("odd",) if index % 2 else ())
        self.batch_tree.insert("", "end", iid=f"b{index}", tags=tags,
                               values=(Path(entry["file"]).name, fmt, names, written, output))
        self.tab_buttons["Batch"].configure(text=f"Batch ({len(self.batch)})")

    def _batch_done(self) -> None:
        self.busy = False
        self.finished = True
        self.progress.stop()
        self.progress.pack_forget()
        self.stop_button.pack_forget()
        self.run_button.set_enabled(True)
        failed = sum(1 for item in self.batch if not item["ok"])
        total = len(self.batch)
        if self.batch:
            self.select_tab("Batch")
            self.batch_tree.selection_set("b0")
            self._show_batch_entry(self.batch[0])
        self.set_status(
            f"Done: {total} files, {failed} failed. Click a row to see its report.",
            good=not failed, bad=bool(failed),
        )

    def _on_batch_select(self, _event=None) -> None:
        selection = self.batch_tree.selection()
        if not selection:
            return
        try:
            index = int(selection[0][1:])
        except ValueError:
            return
        if 0 <= index < len(self.batch):
            entry = self.batch[index]
            self._show_batch_entry(entry)
            written = len((entry["doc"] or {}).get("extracted", []))
            plural = "file" if written == 1 else "files"
            self.set_status(
                f"{Path(entry['file']).name}: report in the Overview tab, "
                f"{written} {plural} written."
            )

    def _show_batch_entry(self, entry: dict) -> None:
        self.doc = entry["doc"] or {}
        self.report = entry["report"]
        self.output = entry["output"]
        self._fill_text(self.report_text, self.report or entry["error"] or "No report.")
        self._decorate_report()
        self._fill_text(self.json_text, json.dumps(self.doc, indent=2) if self.doc else "")
        self._refresh_files()
        self._show_resources()
        self._show_findings()

    def _open_batch_output(self, _event=None) -> None:
        selection = self.batch_tree.selection()
        if not selection:
            return
        try:
            entry = self.batch[int(selection[0][1:])]
        except (ValueError, IndexError):
            return
        if entry["output"] and Path(entry["output"]).is_dir():
            os.startfile(str(entry["output"]))  # noqa: S606

    def _deep_level(self) -> int:
        try:
            return max(1, min(4, int(self.deep_box.get())))
        except (tk.TclError, ValueError):
            return 1

    def _work(self, path: Path, root_dir: Path, options: Options) -> None:
        try:
            ok, doc, output, report = unpack_one(path, root_dir, options)
            self.root.after(0, self._done, ok, doc, output, report, "")
        except Exception as exc:  # keep the window alive whatever happens
            self.root.after(0, self._done, False, None, None, "", f"{type(exc).__name__}: {exc}")

    def _begin(self, message: str) -> None:
        self.busy = True
        self.finished = False
        self.fail_text = ""
        self.started = time.time()
        self.run_button.set_enabled(False)
        self.progress.pack(side="right", padx=18, pady=13)
        self.progress.start(12)
        self.set_status(message)
        self._tick()

    def _tick(self) -> None:
        if not self.busy:
            return
        self.status_label.configure(
            text=f"Working... {time.time() - self.started:.1f} s  (large files take a while)"
        )
        self.root.after(120, self._tick)

    def _done(self, ok: bool, doc: dict | None, output: Path | None, report: str,
              error: str) -> None:
        self.busy = False
        self.finished = True
        self.progress.stop()
        self.progress.pack_forget()
        self.run_button.set_enabled(True)
        if error or doc is None:
            self.fail_text = error or "unknown error"
            self.set_status(f"Failed: {self.fail_text}", bad=True)
            self._fill_text(self.report_text, "The job failed.\n\n" + self.fail_text + "\n")
            self.select_tab("Overview")
            return
        self.doc = doc
        self.report = report
        self.output = output
        self._show_doc()
        self.set_status(
            f"Done in {time.time() - self.started:.1f} s  -  "
            f"{len(doc.get('extracted', []))} files written. Open folder to see them.",
            good=True,
        )
        if self.output:
            self.hash_label.configure(text=f"Output: {self.output.name}")

    def _show_doc(self) -> None:
        self._fill_text(self.report_text, self.report)
        self._decorate_report()
        self._fill_text(self.json_text, json.dumps(self.doc, indent=2))
        self._refresh_files()
        self._show_resources()
        self._show_findings()
        self.select_tab("Overview")

    # -- panes -------------------------------------------------------------
    def _fill_text(self, widget: tk.Text, text: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    def _decorate_report(self) -> None:
        widget = self.report_text
        last = int(widget.index("end-1c").split(".")[0])
        for line in range(1, last + 1):
            content = widget.get(f"{line}.0", f"{line}.end")
            stripped = content.strip()
            if not stripped:
                continue
            if content.startswith("  [") or stripped.startswith("["):
                widget.tag_add("find", f"{line}.0", f"{line}.end")
            elif "MISMATCH" in content or stripped.startswith("- "):
                widget.tag_add("warn", f"{line}.0", f"{line}.end")
            elif stripped.endswith(":") and not content.startswith(" "):
                widget.tag_add("head", f"{line}.0", f"{line}.end")

    def _refresh_files(self) -> None:
        tree = self.files_tree
        self._clear_tree(tree)
        needle = self.filter_var.get().lower() if hasattr(self, "filter_var") else ""
        entries = self.doc.get("extracted", []) or []
        for index, entry in enumerate(entries):
            path = str(entry.get("path", ""))
            note = str(entry.get("note", ""))
            if needle and needle not in path.lower() and needle not in note.lower():
                continue
            shown = self._short_path(path)
            tree.insert("", "end", values=(shown, human_size(int(entry.get("bytes", 0))), note),
                        tags=("odd",) if index % 2 else (), iid=f"row{index}")
            tree.set(f"row{index}", "path", shown)
        count = len(tree.get_children())
        self.tab_buttons["Files"].configure(text=f"Files ({count})")

    def _short_path(self, path: str) -> str:
        if self.output:
            try:
                return str(Path(path).relative_to(self.output))
            except ValueError:
                pass
        return path

    def _show_resources(self) -> None:
        tree = self.res_tree
        self._clear_tree(tree)
        resources = self.doc.get("resources", []) or []
        for index, item in enumerate(resources):
            tree.insert("", "end", tags=("odd",) if index % 2 else (), values=(
                item.get("type", ""), item.get("name", ""),
                item.get("language", ""), human_size(int(item.get("size", 0))),
            ))
        self.tab_buttons["Resources"].configure(text=f"Resources ({len(resources)})")

    def _show_findings(self) -> None:
        self.findings_scroll.clear()
        findings = self.doc.get("findings", []) or []
        if not findings:
            tk.Label(self.findings_scroll.inner, text="No known packer or framework marker.",
                     bg=CARD, fg=MUTED, font=FONT).pack(anchor="w", pady=8)
        for finding in findings:
            self._finding_card(finding)
        self.tab_buttons["Findings"].configure(text=f"Findings ({len(findings)})")

    def _finding_card(self, finding: dict) -> None:
        certainty = str(finding.get("certainty", "")).lower()
        colour = {"certain": BAD, "likely": WARN, "maybe": ACCENT}.get(certainty, MUTED)
        card = tk.Frame(self.findings_scroll.inner, bg=CARD2)
        card.pack(fill="x", pady=(0, 8))
        top = tk.Frame(card, bg=CARD2)
        top.pack(fill="x", padx=12, pady=(10, 0))
        tk.Label(top, text=finding.get("name", "?"), bg=CARD2, fg=TEXT,
                 font=FONT_BOLD).pack(side="left")
        tk.Label(top, text=f"  {certainty.upper()}  ", bg=colour, fg=BG,
                 font=(FAMILY, 8, "bold")).pack(side="left", padx=(10, 0))
        tk.Label(top, text=finding.get("kind", ""), bg=CARD2, fg=DIM,
                 font=FONT_SMALL).pack(side="left", padx=(8, 0))
        tk.Label(card, text=finding.get("detail", ""), bg=CARD2, fg=MUTED, font=FONT_SMALL,
                 wraplength=680, justify="left").pack(anchor="w", padx=12, pady=(4, 0))
        step = finding.get("next_step")
        if step:
            tk.Label(card, text="Next: " + step, bg=CARD2, fg=ACCENT, font=FONT_SMALL,
                     wraplength=680, justify="left").pack(anchor="w", padx=12, pady=(2, 0))
        tk.Frame(card, bg=CARD2, height=8).pack(fill="x")

    def _clear_tree(self, tree: ttk.Treeview) -> None:
        for item in tree.get_children():
            tree.delete(item)

    # -- actions -----------------------------------------------------------
    def open_output(self) -> None:
        if self.output and self.output.is_dir():
            os.startfile(str(self.output))  # noqa: S606
        else:
            self.set_status("There is no output folder yet.", bad=True)

    def open_selected_file(self) -> None:
        selection = self.files_tree.selection()
        if not selection:
            return
        shown = self.files_tree.set(selection[0], "path")
        candidate = Path(shown)
        if not candidate.is_absolute() and self.output:
            candidate = self.output / shown
        try:
            os.startfile(str(candidate))  # noqa: S606
        except OSError as exc:
            self.set_status(f"Cannot open: {exc}", bad=True)

    def copy_report(self) -> None:
        text = self.report or self.diff_text
        if not text:
            self.set_status("Nothing to copy yet.", bad=True)
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.set_status("Report copied to the clipboard.", good=True)

    def start_diff(self) -> None:
        if self.busy:
            return
        if not self.path or not self.path.is_file():
            self.browse()
            return
        other = filedialog.askopenfilename(
            title="Choose the other build",
            filetypes=[("Windows executables", "*.exe *.dll *.sys"), ("All files", "*.*")],
        )
        if not other:
            return
        first, second = self.path, Path(other)
        self._begin(f"Comparing {first.name} with {second.name}...")
        thread = threading.Thread(target=self._diff_work, args=(first, second), daemon=True)
        thread.start()

    def _diff_work(self, first: Path, second: Path) -> None:
        try:
            text, doc = diff_files(first, second)
            folder = first.parent / f"{first.stem}_diff"
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "diff.txt").write_text(text, encoding="utf-8")
            (folder / "diff.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
            self.root.after(0, self._diff_done, text, folder, "")
        except Exception as exc:
            self.root.after(0, self._diff_done, "", None, f"{type(exc).__name__}: {exc}")

    def _diff_done(self, text: str, folder: Path | None, error: str) -> None:
        self.busy = False
        self.finished = True
        self.progress.stop()
        self.progress.pack_forget()
        self.run_button.set_enabled(True)
        if error:
            self.set_status(f"Compare failed: {error}", bad=True)
            self._fill_text(self.diff_text_widget, error + "\n")
            self.select_tab("Diff")
            return
        self.diff_text = text
        self._fill_text(self.diff_text_widget, text)
        self.select_tab("Diff")
        self.set_status(f"Compare done. Saved to {folder}", good=True)

    def set_status(self, message: str, *, good: bool = False, bad: bool = False) -> None:
        colour = GOOD if good else BAD if bad else MUTED
        self.status_label.configure(text=message, fg=colour)


# ------------------------------------------------------------------- start ---
def main() -> int:
    argv = [item for item in sys.argv[1:]]
    selftest = "--selftest" in argv
    auto = "--unpack" in argv
    argv = [item for item in argv if item not in ("--selftest", "--unpack")]
    initial = argv[0] if argv else None

    _dpi_aware()
    _enable_dark_mode()
    root = tk.Tk()
    app = App(root, initial, auto=auto)
    if selftest:
        root.after(60, app.start_unpack)
        root.after(200, lambda: _poll_selftest(app))
        root.after(180000, lambda: _selftest_timeout(app))
    root.mainloop()
    return app.exit_code


def _poll_selftest(app: App) -> None:
    if app.busy or not app.finished:
        app.root.after(200, lambda: _poll_selftest(app))
        return
    if app.fail_text:
        print("selftest failed:", app.fail_text)
        app.exit_code = 1
    else:
        print("selftest ok")
        print("drag and drop:", "on" if app.dropper.ok else "off")
        print("mode:", app.mode)
        if app.mode == "folder":
            print("batch:", len(app.batch),
                  "ok:", sum(1 for item in app.batch if item["ok"]))
            for item in app.batch:
                print("  ", Path(item["file"]).name, item["ok"],
                      len((item["doc"] or {}).get("extracted", [])))
        else:
            print("files:", len(app.doc.get("extracted", [])))
            print("findings:", [item.get("name") for item in app.doc.get("findings", [])])
        print("output:", app.output)
        app.exit_code = 0
    app.root.destroy()


def _selftest_timeout(app: App) -> None:
    if not app.finished:
        print("selftest timeout")
        app.exit_code = 1
        app.root.destroy()


if __name__ == "__main__":
    sys.exit(main())
