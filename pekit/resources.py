"""Resource tree walking, icon rebuilding and version-info parsing."""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass
from pathlib import Path

from .pe import PE
from .util import align, sanitize

TYPE_NAMES = {
    1: "CURSOR",
    2: "BITMAP",
    3: "ICON",
    4: "MENU",
    5: "DIALOG",
    6: "STRING",
    7: "FONTDIR",
    8: "FONT",
    9: "ACCELERATOR",
    10: "RCDATA",
    11: "MESSAGETABLE",
    12: "GROUP_CURSOR",
    14: "GROUP_ICON",
    16: "VERSION",
    17: "DLGINCLUDE",
    19: "PLUGPLAY",
    20: "VXD",
    21: "ANICURSOR",
    22: "ANIICON",
    23: "HTML",
    24: "MANIFEST",
    240: "DLGINIT",
    241: "TOOLBAR",
}

LANGUAGES = {
    0: "neutral",
    1033: "en-US",
    1031: "de-DE",
    1036: "fr-FR",
    1040: "it-IT",
    1043: "nl-NL",
    1046: "pt-BR",
    1049: "ru-RU",
    2052: "zh-CN",
    1028: "zh-TW",
    1041: "ja-JP",
    1042: "ko-KR",
    1034: "es-ES",
    1053: "sv-SE",
    1044: "no-NO",
    1030: "da-DK",
    1035: "fi-FI",
    1055: "tr-TR",
    1045: "pl-PL",
    1029: "cs-CZ",
}

EXTENSIONS = {
    "BITMAP": ".bmp",
    "ICON": ".bin",
    "CURSOR": ".bin",
    "GROUP_ICON": ".bin",
    "GROUP_CURSOR": ".bin",
    "VERSION": ".bin",
    "MANIFEST": ".manifest",
    "HTML": ".html",
    "DIALOG": ".bin",
    "STRING": ".bin",
    "RCDATA": ".bin",
    "FONT": ".bin",
    "MESSAGETABLE": ".bin",
}


@dataclass
class ResourceEntry:
    type_name: str
    name: str
    language: str
    rva: int
    size: int
    codepage: int
    data: bytes

    @property
    def label(self) -> str:
        return f"{self.type_name}/{self.name}"


def _type_name(raw: object) -> str:
    if isinstance(raw, int):
        return TYPE_NAMES.get(raw, f"TYPE_{raw}")
    return str(raw)


def _name_text(raw: object) -> str:
    return str(raw) if not isinstance(raw, int) else f"#{raw}"


def _lang_text(raw: object) -> str:
    if isinstance(raw, int):
        return LANGUAGES.get(raw, f"lang_{raw}")
    return str(raw)


def walk_resources(pe: PE) -> list[ResourceEntry]:
    """Walk the resource directory and return every leaf with its bytes."""
    rva, _size = pe.data_dirs[2]
    if not rva:
        return []
    base = pe.rva_to_offset(rva)
    if base is None:
        return []
    data = pe.data

    def entries(directory_offset: int):
        if directory_offset + 16 > len(data):
            return []
        _c, _t, _ma, _mi, named, numbered = struct.unpack_from(
            "<IIHHHH", data, directory_offset
        )
        out = []
        for index in range(named + numbered):
            position = directory_offset + 16 + index * 8
            if position + 8 > len(data):
                break
            name_raw, target = struct.unpack_from("<II", data, position)
            if name_raw & 0x80000000:
                string_offset = base + (name_raw & 0x7FFFFFFF)
                if string_offset + 2 > len(data):
                    continue
                length = struct.unpack_from("<H", data, string_offset)[0]
                name: object = data[string_offset + 2 : string_offset + 2 + length * 2].decode(
                    "utf-16-le", "replace"
                )
            else:
                name = name_raw
            out.append((name, target))
        return out

    found: list[ResourceEntry] = []

    def recurse(directory_offset: int, path: list[object], depth: int) -> None:
        if depth > 4:
            return
        for name, target in entries(directory_offset):
            if target & 0x80000000:
                recurse(base + (target & 0x7FFFFFFF), path + [name], depth + 1)
                continue
            leaf = base + target
            if leaf + 16 > len(data):
                continue
            data_rva, size, codepage, _reserved = struct.unpack_from("<IIII", data, leaf)
            offset = pe.rva_to_offset(data_rva)
            blob = data[offset : offset + size] if offset is not None else b""
            type_raw = path[0] if path else "UNKNOWN"
            name_raw = path[1] if len(path) > 1 else "1"
            lang_raw = path[2] if len(path) > 2 else 0
            found.append(
                ResourceEntry(
                    type_name=_type_name(type_raw),
                    name=_name_text(name_raw),
                    language=_lang_text(lang_raw),
                    rva=data_rva,
                    size=size,
                    codepage=codepage,
                    data=blob,
                )
            )

    recurse(base, [], 0)
    return found


def build_ico(images: list[tuple[int, int, int, int, bytes]]) -> bytes:
    """Build an .ico file from (width, height, bpp, planes, data) entries."""
    header = struct.pack("<HHH", 0, 1, len(images))
    directory = b""
    payload = b""
    offset = 6 + 16 * len(images)
    for width, height, bpp, planes, blob in images:
        directory += struct.pack(
            "<BBBBHHII",
            width if width < 256 else 0,
            height if height < 256 else 0,
            0,
            0,
            planes or 1,
            bpp,
            len(blob),
            offset + len(payload),
        )
        payload += blob
    return header + directory + payload


def parse_version_info(blob: bytes) -> dict:
    """Parse a VS_VERSIONINFO resource into a flat dict of strings."""
    result: dict[str, str] = {}

    def node(offset: int):
        if offset + 6 > len(blob):
            return None
        length, value_length, value_type = struct.unpack_from("<HHH", blob, offset)
        if length < 6 or offset + length > len(blob):
            return None
        end = offset + length
        cursor = offset + 6
        while cursor + 1 < end and blob[cursor : cursor + 2] != b"\x00\x00":
            cursor += 2
        key = blob[offset + 6 : cursor].decode("utf-16-le", "replace")
        value_offset = offset + align(cursor + 2 - offset)
        if value_type == 1:
            value: object = (
                blob[value_offset : value_offset + value_length * 2]
                .decode("utf-16-le", "replace")
                .rstrip("\x00")
            )
            value_bytes = value_length * 2
        else:
            value = blob[value_offset : value_offset + value_length]
            value_bytes = value_length
        child_offset = offset + align(value_offset + value_bytes - offset)
        return key, value, child_offset, end

    try:
        root = node(0)
        if not root:
            return result
        key, value, child, end = root
        if key != "VS_VERSION_INFO":
            return result
        if isinstance(value, bytes) and len(value) >= 52:
            ms, ls = struct.unpack_from("<II", value, 8)
            pms, pls = struct.unpack_from("<II", value, 16)
            result["FileVersion"] = f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
            result["ProductVersion"] = (
                f"{pms >> 16}.{pms & 0xFFFF}.{pls >> 16}.{pls & 0xFFFF}"
            )
        for _ in range(8):
            if child >= end:
                break
            child_node = node(child)
            if not child_node:
                break
            ckey, _cvalue, cchild, cend = child_node
            if ckey == "StringFileInfo":
                table = cchild
                while table < cend:
                    table_node = node(table)
                    if not table_node:
                        break
                    _tkey, _tvalue, tchild, tend = table_node
                    entry = tchild
                    while entry < tend:
                        entry_node = node(entry)
                        if not entry_node:
                            break
                        skey, svalue, _schild, send = entry_node
                        if skey and isinstance(svalue, str):
                            result[skey] = svalue
                        entry = send
                    table = tend
            child = cend
    except (struct.error, ValueError):
        return result
    return result


def extract_resources(pe: PE, outdir: Path, entries: list[ResourceEntry] | None = None) -> list[dict]:
    """Write resources to disk. Returns a list of {path, bytes, note}."""
    if entries is None:
        entries = walk_resources(pe)
    written: list[dict] = []
    target = outdir / "resources"
    target.mkdir(parents=True, exist_ok=True)

    for entry in entries:
        extension = EXTENSIONS.get(entry.type_name, ".bin")
        plain_name = entry.name.lstrip("#") if entry.name.startswith("#") else entry.name
        filename = sanitize(f"{plain_name}_{entry.language}") + extension
        directory = target / sanitize(entry.type_name, "TYPE")
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / filename
        path.write_bytes(entry.data)
        written.append({"path": str(path), "bytes": len(entry.data), "note": entry.type_name})

    _write_icons(pe, entries, outdir, written)
    _write_version(entries, outdir, written)
    _write_parsed(entries, outdir, written)
    return written


def _group_icon_images(group: bytes, icons: list[ResourceEntry]) -> list[tuple[int, int, int, int, bytes]]:
    if len(group) < 6:
        return []
    _reserved, _type, count = struct.unpack_from("<HHH", group, 0)
    by_id = {}
    for entry in icons:
        try:
            by_id[int(entry.name.lstrip("#"))] = entry
        except ValueError:
            continue
    images = []
    for index in range(min(count, 64)):
        position = 6 + index * 14
        if position + 14 > len(group):
            break
        width, height, _colors, _res, planes, bpp, _size, resource_id = struct.unpack_from(
            "<BBBBHHIH", group, position
        )
        entry = by_id.get(resource_id)
        if entry:
            images.append((width, height, bpp, planes, entry.data))
    return images


def _write_icons(pe: PE, entries: list[ResourceEntry], outdir: Path, written: list[dict]) -> None:
    groups = [e for e in entries if e.type_name == "GROUP_ICON"]
    icons = [e for e in entries if e.type_name == "ICON"]
    if not groups or not icons:
        return
    out = outdir / "icons"
    out.mkdir(parents=True, exist_ok=True)
    for group in groups:
        images = _group_icon_images(group.data, icons)
        if not images:
            continue
        plain = group.name.lstrip("#") if group.name.startswith("#") else group.name
        path = out / (sanitize("icon_" + plain) + ".ico")
        path.write_bytes(build_ico(images))
        written.append({"path": str(path), "bytes": path.stat().st_size, "note": "rebuilt icon group"})


def _write_version(entries: list[ResourceEntry], outdir: Path, written: list[dict]) -> None:
    for entry in entries:
        if entry.type_name != "VERSION":
            continue
        info = parse_version_info(entry.data)
        if not info:
            continue
        path = outdir / "version_info.txt"
        lines = [f"{key}: {value}" for key, value in sorted(info.items())]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        written.append({"path": str(path), "bytes": path.stat().st_size, "note": "version info"})
        return


def _write_parsed(entries: list[ResourceEntry], outdir: Path, written: list[dict]) -> None:
    """Write readable text for string tables, dialogs, messages and the manifest."""
    summary = resource_summary(entries)
    folder = outdir / "resources" / "parsed"
    folder.mkdir(parents=True, exist_ok=True)

    if summary["strings"]:
        path = folder / "strings_table.txt"
        lines = [f"{ident}\t{text}" for ident, text in sorted(summary["strings"].items())]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        written.append({"path": str(path), "bytes": path.stat().st_size, "note": "string table"})

    if summary["dialogs"]:
        path = folder / "dialogs.txt"
        lines = []
        for dialog in summary["dialogs"]:
            lines.append(f"[{dialog['name']}] {dialog['caption']!r} ({dialog['controls']} controls)")
            for control in dialog.get("items", []):
                lines.append(f"  {control['id']:>5} {control['class']:<14} {control['text']}")
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        written.append({"path": str(path), "bytes": path.stat().st_size, "note": "dialogs"})

    if summary["messages"]:
        path = folder / "messages.txt"
        lines = [f"{item['id']}\t{item['text']}" for item in summary["messages"]]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        written.append({"path": str(path), "bytes": path.stat().st_size, "note": "message table"})

    if summary["manifest"]:
        path = folder / "manifest.json"
        path.write_text(json.dumps(summary["manifest"], indent=2), encoding="utf-8")
        written.append({"path": str(path), "bytes": path.stat().st_size, "note": "manifest"})


def parse_string_table(blob: bytes, block_id: int = 1) -> dict[int, str]:
    """Read a STRINGTABLE block: 16 strings, IDs start at (block-1)*16+1."""
    result: dict[int, str] = {}
    if block_id < 1:
        return result
    base = (block_id - 1) * 16 + 1
    cursor = 0
    for index in range(16):
        if cursor + 2 > len(blob):
            break
        length = struct.unpack_from("<H", blob, cursor)[0]
        cursor += 2
        if length > 4096 or cursor + length * 2 > len(blob):
            break
        if length:
            result[base + index] = blob[cursor : cursor + length * 2].decode("utf-16-le", "replace")
        cursor += length * 2
    return result


def parse_message_table(blob: bytes) -> list[dict]:
    """Read an RT_MESSAGETABLE resource into a list of {id, text}."""
    messages: list[dict] = []
    if len(blob) < 4:
        return messages
    count = struct.unpack_from("<I", blob, 0)[0]
    for index in range(min(count, 4096)):
        base = 4 + index * 12
        if base + 12 > len(blob):
            break
        low, high, offset = struct.unpack_from("<III", blob, base)
        cursor = offset
        for _ in range(4096):
            if cursor + 4 > len(blob) or low > high:
                break
            length, flags = struct.unpack_from("<HH", blob, cursor)
            # Length counts the whole entry, header included.
            if length < 4 or cursor + length > len(blob):
                break
            payload = blob[cursor + 4 : cursor + length]
            if flags & 1:
                text = payload.decode("utf-16-le", "replace")
            else:
                text = payload.decode("latin-1", "replace")
            cursor += length
            messages.append({"id": low, "text": text.rstrip("\x00"), "flags": flags})
            low += 1
            if len(messages) >= 20000:
                break
    return messages


def _dialog_field(blob: bytes, offset: int) -> tuple[object, int]:
    """Read a menu, class or title field of a dialog template."""
    if offset + 2 > len(blob):
        return "", offset
    first = struct.unpack_from("<H", blob, offset)[0]
    if first == 0x0000:
        return "", offset + 2
    if first == 0xFFFF:
        if offset + 4 > len(blob):
            return "", offset + 2
        return ("atom", struct.unpack_from("<H", blob, offset + 2)[0]), offset + 4
    end = offset
    while end + 1 < len(blob) and blob[end : end + 2] != b"\x00\x00":
        end += 2
    return blob[offset:end].decode("utf-16-le", "replace"), end + 2


def parse_dialog(blob: bytes) -> dict:
    """Read a DLGTEMPLATE or DIALOGEX resource: caption, font and controls."""
    empty: dict = {"caption": "", "font": "", "controls": 0, "items": []}
    if len(blob) < 18:
        return empty
    extended = struct.unpack_from("<HH", blob, 0) == (1, 0xFFFF)
    cursor = 4 if extended else 0
    try:
        style, _exstyle, count = struct.unpack_from("<IIH", blob, cursor)
        _x, _y, _cx, _cy = struct.unpack_from("<hhhh", blob, cursor + 10)
    except struct.error:
        return empty
    cursor += 18
    _menu, cursor = _dialog_field(blob, cursor)
    _class, cursor = _dialog_field(blob, cursor)
    title, cursor = _dialog_field(blob, cursor)
    font = ""
    has_font = extended or bool(style & 0x40)
    if has_font and cursor + 8 <= len(blob):
        pointsize, _weight, _italic, _charset = struct.unpack_from("<HHBB", blob, cursor)
        cursor += 8
        face, cursor = _dialog_field(blob, cursor)
        if isinstance(face, str) and face:
            font = f"{face} {pointsize}pt"
    items: list[dict] = []
    for _ in range(min(count, 256)):
        cursor = (cursor + 3) & ~3
        if cursor + 18 > len(blob):
            break
        item_style, _item_ex = struct.unpack_from("<II", blob, cursor)
        _ix, _iy, _icx, _icy = struct.unpack_from("<hhhh", blob, cursor + 8)
        ident = struct.unpack_from("<H", blob, cursor + 16)[0]
        cursor += 24 if extended else 18  # DIALOGEX items carry a help ID
        klass, cursor = _dialog_field(blob, cursor)
        text, cursor = _dialog_field(blob, cursor)
        if cursor + 2 > len(blob):
            break
        extra = struct.unpack_from("<H", blob, cursor)[0]
        cursor += 2 + extra
        items.append(
            {
                "id": ident,
                "class": klass if isinstance(klass, str) else f"atom {klass[1]}",
                "text": text if isinstance(text, str) else "",
                "style": item_style,
            }
        )
    return {
        "caption": title if isinstance(title, str) else "",
        "font": font,
        "controls": count,
        "items": items,
        "extended": extended,
    }


def parse_manifest(blob: bytes) -> dict:
    """Read the fields of an application manifest that users care about."""
    import xml.etree.ElementTree as ET

    info: dict = {}
    try:
        root = ET.fromstring(blob.decode("utf-8-sig", "replace").strip())
    except (ET.ParseError, ValueError):
        return info

    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    dependencies: list[str] = []
    supported: list[str] = []
    for node in root.iter():
        name = local(node.tag)
        if name == "assemblyIdentity" and "identity" not in info:
            info["identity"] = {
                "name": node.attrib.get("name", ""),
                "version": node.attrib.get("version", ""),
                "processor": node.attrib.get("processorArchitecture", ""),
                "type": node.attrib.get("type", ""),
            }
        elif name == "requestedExecutionLevel":
            info["execution_level"] = node.attrib.get("level", "")
            info["ui_access"] = node.attrib.get("uiAccess", "")
        elif name == "dpiAware" and node.text:
            info["dpi_aware"] = node.text.strip()
        elif name == "dpiAwareness" and node.text:
            info["dpi_awareness"] = node.text.strip()
        elif name == "longPathAware" and node.text:
            info["long_path_aware"] = node.text.strip()
        elif name == "supportedOS":
            guid = node.attrib.get("Id", "")
            if guid:
                supported.append(guid)
        elif name == "dependentAssembly":
            for child in node:
                if local(child.tag) == "assemblyIdentity" and child.attrib.get("name"):
                    dependencies.append(child.attrib["name"])
    if dependencies:
        info["dependencies"] = dependencies
    if supported:
        info["supported_os"] = supported
    return info


def resource_summary(entries: list[ResourceEntry]) -> dict:
    """Parse the resource types that carry readable content."""
    strings: dict[int, str] = {}
    dialogs: list[dict] = []
    messages: list[dict] = []
    manifest: dict = {}
    manifest_text = ""
    counts: dict[str, int] = {}

    for entry in entries:
        counts[entry.type_name] = counts.get(entry.type_name, 0) + 1
        if entry.type_name == "STRING" and len(strings) < 4000:
            try:
                block = int(entry.name.lstrip("#"))
            except ValueError:
                block = 1
            strings.update(parse_string_table(entry.data, block))
        elif entry.type_name == "DIALOG" and len(dialogs) < 64:
            dialog = parse_dialog(entry.data)
            dialogs.append(
                {
                    "name": entry.name,
                    "caption": dialog["caption"],
                    "font": dialog["font"],
                    "controls": dialog["controls"],
                    "items": dialog["items"][:64],
                }
            )
        elif entry.type_name == "MESSAGETABLE" and len(messages) < 4000:
            messages.extend(parse_message_table(entry.data)[:2000])
        elif entry.type_name == "MANIFEST" and not manifest:
            manifest = parse_manifest(entry.data)
            manifest_text = entry.data.decode("utf-8-sig", "replace")[:4000]

    return {
        "counts": counts,
        "strings": dict(sorted(strings.items())[:4000]),
        "dialogs": dialogs,
        "messages": messages[:4000],
        "manifest": manifest,
        "manifest_text": manifest_text,
    }
