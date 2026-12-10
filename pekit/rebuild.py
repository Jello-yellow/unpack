"""Build a resource script and a module definition file from a PE file.

The output is a small kit that a user can compile with rc.exe/windres and
link.exe/gcc. It rebuilds the resources and the export table, not the code.
"""

from __future__ import annotations

import struct
from pathlib import Path

from .pe import PE
from .resources import EXTENSIONS, ResourceEntry, parse_version_info
from .util import sanitize

ID_PREFIX = {
    "ICON": "IDI",
    "CURSOR": "IDC",
    "BITMAP": "IDB",
    "MANIFEST": "IDR",
    "VERSION": "IDR",
    "RCDATA": "IDR",
    "HTML": "IDR",
    "FONT": "IDF",
    "STRING": "IDS",
    "MESSAGETABLE": "IDR",
    "DIALOG": "IDD",
    "MENU": "IDM",
    "ACCELERATOR": "IDA",
}

# Types that can go in an .rc file as RCDATA without conversion.
RCDATA_TYPES = {
    "RCDATA",
    "HTML",
    "FONT",
    "PLUGPLAY",
    "VXD",
    "DLGINIT",
    "TOOLBAR",
    "MESSAGETABLE",
}


# -- helpers ---------------------------------------------------------------


def _plain(name: str) -> str:
    return name[1:] if name.startswith("#") else name


def _number(name: str) -> int | None:
    text = _plain(name)
    return int(text) if text.isdigit() else None


def _quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _guard(root: Path, target: Path) -> Path:
    """Refuse to write outside the output folder."""
    base = root.resolve()
    resolved = target.resolve()
    if resolved != base and base not in resolved.parents:
        raise ValueError(f"refusing to write outside the output folder: {target}")
    return target


def _rel(path: Path, outdir: Path) -> str:
    return "../" + path.relative_to(outdir).as_posix()


class _Ids:
    """Give each resource a numeric ID or a #define name."""

    def __init__(self) -> None:
        self.exprs: dict[tuple[str, str], str] = {}
        self.defines: list[tuple[str, int]] = []
        self._taken: set[str] = set()
        self._next = 100

    def expr(self, entry: ResourceEntry) -> str:
        key = (entry.type_name, entry.name)
        if key in self.exprs:
            return self.exprs[key]
        number = _number(entry.name)
        if number is not None:
            token = str(number)
        else:
            prefix = ID_PREFIX.get(entry.type_name, "IDR")
            stem = sanitize(f"{entry.type_name}_{_plain(entry.name)}").upper()
            stem = stem.replace(".", "_").replace("-", "_")
            token = f"{prefix}_{stem}"[:64]
            suffix = 2
            base = token
            while token in self._taken:
                token = f"{base}_{suffix}"
                suffix += 1
            self._taken.add(token)
            value = self._next
            self._next += 1
            self.defines.append((token, value))
        self.exprs[key] = token
        return token


def _resource_file(entry: ResourceEntry, outdir: Path) -> Path:
    """Path that extract_resources() used for this entry."""
    extension = EXTENSIONS.get(entry.type_name, ".bin")
    filename = sanitize(f"{_plain(entry.name)}_{entry.language}") + extension
    return outdir / "resources" / sanitize(entry.type_name, "TYPE") / filename


def _string_table(blob: bytes, block: int) -> dict[int, str]:
    """Parse a STRINGTABLE resource. IDs start at (block - 1) * 16 + 1."""
    out: dict[int, str] = {}
    cursor = 0
    for index in range(16):
        if cursor + 2 > len(blob):
            break
        length = struct.unpack_from("<H", blob, cursor)[0]
        cursor += 2
        text = blob[cursor : cursor + length * 2].decode("utf-16-le", "replace")
        cursor += length * 2
        if text:
            out[(block - 1) * 16 + index + 1] = text
    return out


def _dib_to_bmp(dib: bytes) -> bytes:
    """Wrap a BITMAP resource (a DIB) in a .bmp file header."""
    if len(dib) < 40:
        return b""
    header_size = struct.unpack_from("<I", dib, 0)[0]
    bit_count = struct.unpack_from("<H", dib, 14)[0]
    colors_used = struct.unpack_from("<I", dib, 32)[0]
    if header_size < 12 or header_size > len(dib):
        return b""
    if bit_count <= 8:
        palette = (colors_used or (1 << bit_count)) * 4
    else:
        palette = 0
    pixel_offset = 14 + header_size + palette
    file_header = b"BM" + struct.pack("<IHHI", 14 + len(dib), 0, 0, pixel_offset)
    return file_header + dib


def _group_cursor_entries(group: bytes, cursors: list[ResourceEntry]) -> list[ResourceEntry]:
    """Cursor resources listed by a GROUP_CURSOR entry, in group order."""
    if len(group) < 6:
        return []
    _reserved, _type, count = struct.unpack_from("<HHH", group, 0)
    by_id: dict[int, ResourceEntry] = {}
    for entry in cursors:
        number = _number(entry.name)
        if number is not None:
            by_id[number] = entry
    images: list[ResourceEntry] = []
    for index in range(min(count, 64)):
        position = 6 + index * 14
        if position + 14 > len(group):
            break
        _w, _h, _planes, _bpp, _bytes, resource_id = struct.unpack_from(
            "<HHHHIH", group, position
        )
        entry = by_id.get(resource_id)
        if entry:
            images.append(entry)
    return images


def _build_cur(entries: list[ResourceEntry]) -> bytes:
    """Build a .cur file from RT_CURSOR resources (hotspot + DIB each)."""
    images: list[tuple[int, int, int, int, bytes]] = []
    for entry in entries:
        blob = entry.data
        if len(blob) < 4 + 40:
            continue
        hotspot_x, hotspot_y = struct.unpack_from("<HH", blob, 0)
        dib = blob[4:]
        width = struct.unpack_from("<i", dib, 4)[0]
        height = struct.unpack_from("<i", dib, 8)[0] // 2
        images.append((abs(width), abs(height), hotspot_x, hotspot_y, dib))
    if not images:
        return b""
    header = struct.pack("<HHH", 0, 2, len(images))
    directory = b""
    payload = b""
    offset = 6 + 16 * len(images)
    for width, height, hotspot_x, hotspot_y, dib in images:
        directory += struct.pack(
            "<BBBBHHII",
            width if width < 256 else 0,
            height if height < 256 else 0,
            0,
            0,
            hotspot_x,
            hotspot_y,
            len(dib),
            offset + len(payload),
        )
        payload += dib
    return header + directory + payload


def _leading_number(text: str) -> int:
    digits = ""
    for char in text.strip():
        if not char.isdigit():
            break
        digits += char
    return int(digits) if digits else 0


def _version_rc(info: dict, resource_id: str) -> list[str]:
    def quad(key: str) -> str:
        text = str(info.get(key, "")) or "0.0.0.0"
        parts = [_leading_number(part) for part in text.split(".")[:4]]
        parts += [0] * (4 - len(parts))
        # FILEVERSION takes four 16-bit numbers, so clamp anything bigger.
        return ", ".join(str(min(value, 0xFFFF)) for value in parts[:4])

    lines = [
        f"{resource_id} VERSIONINFO",
        f"FILEVERSION {quad('FileVersion')}",
        f"PRODUCTVERSION {quad('ProductVersion')}",
        "FILEFLAGSMASK 0x3fL",
        "FILEFLAGS 0x0L",
        "FILEOS 0x40004L",
        "FILETYPE 0x1L",
        "FILESUBTYPE 0x0L",
        "BEGIN",
        '    BLOCK "StringFileInfo"',
        "    BEGIN",
        '        BLOCK "040904b0"',
        "        BEGIN",
    ]
    for key in sorted(info):
        value = info[key]
        if not isinstance(value, str) or not key.isprintable():
            continue
        lines.append(f"            VALUE {_quote(key)}, {_quote(value)}")
    lines += [
        "        END",
        "    END",
        '    BLOCK "VARFILEINFO"',
        "    BEGIN",
        '        VALUE "Translation", 0x409, 1200',
        "    END",
        "END",
        "",
    ]
    return lines


def _dll_name(pe: PE) -> str:
    """Read the DLL name from the export directory, if there is one."""
    rva, _size = pe.data_dirs[0]
    if not rva:
        return ""
    offset = pe.rva_to_offset(rva)
    if offset is None or offset + 16 > len(pe.data):
        return ""
    name_rva = struct.unpack_from("<I", pe.data, offset + 12)[0]
    return pe.read_cstring_rva(name_rva)


# -- rc file ---------------------------------------------------------------


def _rc_text(pe: PE, resources: list[ResourceEntry], outdir: Path, ids: _Ids, files: list[dict]) -> str:
    lines = [
        "// Generated by unpack.py. Edit freely.",
        "// Paths point to the extracted files in ../resources, ../icons and ./files.",
        '#include "resource.h"',
        "",
    ]
    groups = [e for e in resources if e.type_name == "GROUP_ICON"]
    icons = [e for e in resources if e.type_name == "ICON"]
    if groups:
        for group in groups:
            plain = _plain(group.name)
            path = outdir / "icons" / (sanitize("icon_" + plain) + ".ico")
            if not path.is_file():
                lines.append(f"// icon group {group.name} has no rebuilt .ico; skipped")
                continue
            lines.append(f"{ids.expr(group)} ICON {_quote(_rel(path, outdir))}")
    elif icons:
        lines.append("// Raw icon images. Wrap each one in a .ico if rc.exe rejects them.")
        for entry in icons:
            path = _resource_file(entry, outdir)
            lines.append(f"{ids.expr(entry)} ICON {_quote(_rel(path, outdir))}")
    lines.append("")

    for entry in resources:
        if entry.type_name != "BITMAP":
            continue
        bmp = _dib_to_bmp(entry.data)
        if not bmp:
            continue
        path = outdir / "rebuild" / "files" / (sanitize(f"bitmap_{_plain(entry.name)}") + ".bmp")
        _guard(outdir, path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bmp)
        files.append({"path": str(path), "bytes": len(bmp), "note": "bitmap as .bmp"})
        lines.append(f"{ids.expr(entry)} BITMAP {_quote(_rel(path, outdir))}")

    cursor_groups = [e for e in resources if e.type_name == "GROUP_CURSOR"]
    cursors = [e for e in resources if e.type_name == "CURSOR"]
    if cursor_groups:
        for group in cursor_groups:
            cur = _build_cur(_group_cursor_entries(group.data, cursors))
            if not cur:
                continue
            name = sanitize(f"cursors_{_plain(group.name)}") + ".cur"
            path = outdir / "rebuild" / "files" / name
            _guard(outdir, path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(cur)
            files.append({"path": str(path), "bytes": len(cur), "note": "cursors as .cur"})
            lines.append(f"{ids.expr(group)} CURSOR {_quote(_rel(path, outdir))}")
    elif cursors:
        cur = _build_cur(cursors)
        if cur:
            path = outdir / "rebuild" / "files" / "cursors.cur"
            _guard(outdir, path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(cur)
            files.append({"path": str(path), "bytes": len(cur), "note": "cursors as .cur"})
            lines.append(f"{ids.expr(cursors[0])} CURSOR {_quote(_rel(path, outdir))}")
        else:
            for entry in cursors:
                path = _resource_file(entry, outdir)
                lines.append(f"// {ids.expr(entry)} CURSOR {_quote(_rel(path, outdir))}  // raw image, needs .cur")

    for entry in resources:
        if entry.type_name in RCDATA_TYPES:
            path = _resource_file(entry, outdir)
            lines.append(f"{ids.expr(entry)} RCDATA {_quote(_rel(path, outdir))}")

    for entry in resources:
        if entry.type_name == "MANIFEST":
            path = _resource_file(entry, outdir)
            lines.append(f"{ids.expr(entry)} 24 {_quote(_rel(path, outdir))}")

    dialog_count = sum(1 for entry in resources if entry.type_name == "DIALOG")
    if dialog_count:
        lines.append(f"// {dialog_count} DIALOG resource(s) not rebuilt: convert them by hand.")

    for entry in resources:
        if entry.type_name != "STRING":
            continue
        block = _number(entry.name) or 1
        table = _string_table(entry.data, block)
        if not table:
            continue
        lines.append("")
        lines.append(f"// STRINGTABLE block {block} ({entry.language})")
        lines.append("STRINGTABLE")
        lines.append("BEGIN")
        for string_id in sorted(table):
            lines.append(f"    {string_id} {_quote(table[string_id])}")
        lines.append("END")

    for entry in resources:
        if entry.type_name != "VERSION":
            continue
        info = parse_version_info(entry.data)
        if not info:
            lines.append(f"// VERSION resource {entry.name} could not be parsed")
            continue
        lines.append("")
        lines += _version_rc(info, ids.expr(entry))

    statements = [
        line
        for line in lines
        if line.strip() and not line.strip().startswith(("//", "#"))
    ]
    if not statements:
        return ""
    return "\n".join(lines).rstrip() + "\n"


def _header_text(ids: _Ids) -> str:
    lines = ["// Generated by unpack.py. Resource IDs used by app.rc.", ""]
    for name, value in ids.defines:
        lines.append(f"#define {name} {value}")
    if len(lines) == 2:
        lines.append("// No named resources.")
    return "\n".join(lines) + "\n"


# -- def file --------------------------------------------------------------


def _is_forwarder(pe: PE, export: dict) -> bool:
    """True when the export RVA points inside the export directory itself."""
    rva = export.get("rva") or 0
    dir_rva, dir_size = pe.data_dirs[0]
    return bool(rva and dir_rva and dir_rva <= rva < dir_rva + dir_size)


def _def_text(pe: PE) -> str:
    dll_name = _dll_name(pe)
    kind = "DLL" if pe.is_dll else "executable"
    lines = [f"; Generated by unpack.py. Export table of this {kind}.", ""]
    if dll_name:
        lines.append(f'LIBRARY "{dll_name}"')
    else:
        lines.append('; LIBRARY "yourdll"   ; set the output name')
    lines.append("")
    lines.append("EXPORTS")
    named = 0
    unnamed = 0
    base = pe.exports[0]["ordinal"] if pe.exports else 1
    for export in pe.exports:
        name = export.get("name") or ""
        if not name:
            unnamed += 1
            continue
        named += 1
        if _is_forwarder(pe, export):
            forwarder = export.get("forwarder") or "?"
            lines.append(f"; {name} is forwarded to {forwarder}")
            continue
        if base > 1:
            lines.append(f"    {name} @{export['ordinal']}")
        else:
            lines.append(f"    {name}")
    if not named:
        lines.append("; no named exports")
    if unnamed:
        lines.append(f"; {unnamed} export(s) have no name and were skipped")
    return "\n".join(lines) + "\n"


# -- build notes -----------------------------------------------------------


def _machine_flag(pe: PE) -> str:
    return {
        0x014C: "/machine:x86",
        0x8664: "/machine:x64",
        0xAA64: "/machine:arm64",
        0x01C4: "/machine:arm",
    }.get(pe.machine, "/machine:x64")


def _build_text(pe: PE, has_rc: bool) -> str:
    flag = _machine_flag(pe)
    target = "/dll" if pe.is_dll else ""
    out_name = "app.dll" if pe.is_dll else "app.exe"
    lines = [
        "Rebuild kit",
        "===========",
        "",
        "This kit rebuilds the resources and the export table. It does not",
        "rebuild the code: a compiler threw the source away.",
        "",
        "The .rc file refers to files in ../resources, ../icons and ./files.",
        "Keep the folder layout, or copy those files next to app.rc.",
        "",
        "MSVC (run inside this folder):",
    ]
    if has_rc:
        lines.append("  rc.exe /nologo /fo app.res app.rc")
    link = f"  link.exe /nologo {flag} /def:app.def /out:{out_name}"
    if has_rc:
        link += " app.res"
    lines.append(link)
    if not pe.is_dll:
        lines.append("  (add your .obj files to the link line; drop /def if you do not need the exports)")
    lines += [
        "",
        "MinGW (run inside this folder):",
    ]
    if has_rc:
        lines.append("  windres app.rc -O coff -o app.res")
    if pe.is_dll:
        lines.append("  gcc -shared app.def app.res -o app.dll")
    else:
        lines.append("  gcc app.def app.res -o app.exe")
    lines += [
        "",
        "Notes:",
        f"  - {pe.machine_name}: the machine flag above matches the input.",
        "  - app.def keeps the export names and ordinals of the input.",
        "  - DIALOG and MENU resources are not rebuilt; they are listed as comments.",
        "  - The .rc uses forward slashes. rc.exe accepts them.",
    ]
    return "\n".join(lines) + "\n"


# -- entry point -----------------------------------------------------------


def build_kit(pe: PE, resources: list[ResourceEntry], outdir: Path) -> list[dict]:
    """Write a rebuild kit under outdir/rebuild. Returns the files written."""
    outdir = outdir.resolve()
    folder = outdir / "rebuild"
    _guard(outdir, folder)
    folder.mkdir(parents=True, exist_ok=True)

    written: list[dict] = []
    ids = _Ids()

    rc_text = _rc_text(pe, resources, outdir, ids, written)
    header_text = _header_text(ids)
    def_text = _def_text(pe)

    files = [
        ("resource.h", header_text, "resource IDs"),
        ("app.def", def_text, "exports and ordinal list"),
    ]
    if rc_text:
        files.insert(0, ("app.rc", rc_text, "resource script"))
    files.append(("build.txt", _build_text(pe, bool(rc_text)), "build commands"))

    for name, text, note in files:
        path = folder / name
        _guard(outdir, path)
        path.write_text(text, encoding="utf-8")
        written.append({"path": str(path), "bytes": path.stat().st_size, "note": note})

    return written
