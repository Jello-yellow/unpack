"""Compare two builds of a Windows program and say what changed.

Only differences are reported. The text output is short; the dict is meant
for scripts (``report.json`` style).

    text, doc = diff_files(Path("app_v1.exe"), Path("app_v2.exe"))
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from .pe import PE, PEError
from .resources import walk_resources
from .util import human_size

#: Longer lists are cut in the text form; the dict keeps everything.
MAX_LIST = 20

HEADER_FIELDS = (
    ("machine_name", "machine"),
    ("subsystem_name", "subsystem"),
    ("pe64", "PE32+"),
    ("entry_point", "entry point"),
    ("image_base", "image base"),
    ("checksum", "checksum"),
    ("characteristics", "file flags"),
    ("dll_characteristics", "DLL flags"),
    ("timestamp", "linker timestamp"),
    ("size_of_image", "image size"),
)

HEX_FIELDS = {
    "entry_point",
    "image_base",
    "checksum",
    "characteristics",
    "dll_characteristics",
    "size_of_image",
    "virtual_address",
    "virtual_size",
    "raw_size",
    "raw_pointer",
    "rva",
}

SECTION_FIELDS = (
    "virtual_address",
    "virtual_size",
    "raw_size",
    "raw_pointer",
    "entropy",
    "flags",
    "sha256",
)


# -- small helpers ---------------------------------------------------------


def _sha256(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def _short(value: str, width: int = 12) -> str:
    return value[:width]


def _show(field: str, value: object) -> str:
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return f"{value:.2f}"
    if isinstance(value, int) and field in HEX_FIELDS:
        return f"0x{value:x}"
    return str(value)


def _pairs(old: list[str], new: list[str]) -> tuple[list[str], list[str]]:
    old_set, new_set = set(old), set(new)
    return sorted(old_set - new_set), sorted(new_set - old_set)


def _count_line(label: str, added: int, removed: int, changed: int = 0) -> str:
    bits = []
    if added:
        bits.append(f"{added} added")
    if removed:
        bits.append(f"{removed} removed")
    if changed:
        bits.append(f"{changed} changed")
    return f"{label}: {', '.join(bits)}" if bits else f"{label}: no change"


def _items(lines: list[str], prefix: str, values: list[str]) -> None:
    for value in values[:MAX_LIST]:
        lines.append(f"  {prefix}{value}")
    if len(values) > MAX_LIST:
        lines.append(f"  ... and {len(values) - MAX_LIST} more")


# -- per-file views --------------------------------------------------------


def _section_map(pe: PE) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for section in pe.sections:
        key = section.name
        if key in out:
            index = 2
            while f"{section.name}#{index}" in out:
                index += 1
            key = f"{section.name}#{index}"
        out[key] = {
            "virtual_address": section.virtual_address,
            "virtual_size": section.virtual_size,
            "raw_pointer": section.raw_pointer,
            "raw_size": section.raw_size,
            "entropy": round(section.entropy, 4),
            "flags": section.flags,
            "sha256": section.sha256,
        }
    return out


def _import_map(modules) -> dict[str, list[str]]:
    return {module.name: sorted(module.functions) for module in modules}


def _export_map(pe: PE) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for export in pe.exports:
        key = export["name"] or f"ordinal {export['ordinal']}"
        out[key] = {
            "ordinal": export["ordinal"],
            "rva": export["rva"],
            "forwarder": export["forwarder"],
        }
    return out


def _resource_map(pe: PE) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for entry in walk_resources(pe):
        key = f"{entry.type_name}/{entry.name}/{entry.language}"
        out[key] = {
            "type": entry.type_name,
            "name": entry.name,
            "language": entry.language,
            "size": entry.size,
            "sha256": _sha256(entry.data),
        }
    return out


def _rich_builds(pe: PE) -> list[int]:
    """Read build numbers from ``pe.rich`` when that attribute exists."""
    rich = getattr(pe, "rich", None)
    if not rich:
        return []
    entries = rich.get("entries", []) if isinstance(rich, dict) else rich
    builds: list[int] = []
    for item in entries or []:
        if isinstance(item, dict):
            build = item.get("build")
        elif isinstance(item, (list, tuple)) and item:
            build = item[0] & 0xFFFF
        else:
            build = None
        if isinstance(build, int):
            builds.append(build)
    return sorted(set(builds))


def _pdb_info(pe: PE) -> dict | None:
    """First CodeView PDB record, when the debug directory has one."""
    for entry in getattr(pe, "debug_entries", None) or []:
        if isinstance(entry, dict) and entry.get("pdb"):
            return entry["pdb"]
    return None


# -- the comparison --------------------------------------------------------


def _compare_headers(pe_a: PE, pe_b: PE) -> list[dict]:
    changes = []
    for field, label in HEADER_FIELDS:
        value_a = getattr(pe_a, field, None)
        value_b = getattr(pe_b, field, None)
        if value_a == value_b:
            continue
        changes.append(
            {
                "field": field,
                "label": label,
                "a": value_a,
                "b": value_b,
                "text": f"{label}: {_show(field, value_a)} -> {_show(field, value_b)}",
            }
        )
    return changes


def _compare_sections(pe_a: PE, pe_b: PE) -> tuple[list[dict], list[str], list[str]]:
    old, new = _section_map(pe_a), _section_map(pe_b)
    added, removed = _pairs(list(old), list(new))
    changed = []
    for name in sorted(set(old) & set(new)):
        fields = [
            {"field": field, "a": old[name][field], "b": new[name][field]}
            for field in SECTION_FIELDS
            if old[name][field] != new[name][field]
        ]
        if fields:
            changed.append({"name": name, "changes": fields})
    return changed, added, removed


def _compare_imports(modules_a, modules_b) -> dict:
    old, new = _import_map(modules_a), _import_map(modules_b)
    added_modules, removed_modules = _pairs(list(old), list(new))
    added_functions: list[str] = []
    removed_functions: list[str] = []
    changed_modules: list[str] = []
    for module in sorted(set(old) & set(new)):
        added, removed = _pairs(old[module], new[module])
        added_functions.extend(f"{module}!{name}" for name in added)
        removed_functions.extend(f"{module}!{name}" for name in removed)
        if added or removed:
            changed_modules.append(module)
    return {
        "added_modules": added_modules,
        "removed_modules": removed_modules,
        "added_functions": added_functions,
        "removed_functions": removed_functions,
        "changed_modules": changed_modules,
    }


def _compare_exports(pe_a: PE, pe_b: PE) -> dict:
    old, new = _export_map(pe_a), _export_map(pe_b)
    added, removed = _pairs(list(old), list(new))
    changed = [
        {
            "name": name,
            "a": old[name],
            "b": new[name],
        }
        for name in sorted(set(old) & set(new))
        if old[name] != new[name]
    ]
    return {"added": added, "removed": removed, "changed": changed}


def _compare_resources(pe_a: PE, pe_b: PE) -> dict:
    old, new = _resource_map(pe_a), _resource_map(pe_b)
    added, removed = _pairs(list(old), list(new))
    changed = []
    for key in sorted(set(old) & set(new)):
        if old[key]["sha256"] != new[key]["sha256"]:
            changed.append(
                {
                    "key": key,
                    "size_a": old[key]["size"],
                    "size_b": new[key]["size"],
                }
            )
    return {"added": added, "removed": removed, "changed": changed}


def diff_pe(pe_a: PE, data_a: bytes, pe_b: PE, data_b: bytes) -> dict:
    """Compare two parsed images. Returns the JSON-serializable dict."""
    changed_sections, added_sections, removed_sections = _compare_sections(pe_a, pe_b)
    imports = _compare_imports(pe_a.imports, pe_b.imports)
    delay = _compare_imports(pe_a.delay_imports, pe_b.delay_imports)

    overlay_a = pe_a.overlay()
    overlay_b = pe_b.overlay()

    rich_a, rich_b = _rich_builds(pe_a), _rich_builds(pe_b)
    rich_added, rich_removed = _pairs([str(b) for b in rich_a], [str(b) for b in rich_b])
    pdb_a, pdb_b = _pdb_info(pe_a), _pdb_info(pe_b)

    other: list[str] = []
    if len(data_a) != len(data_b):
        other.append(f"file size: {human_size(len(data_a))} -> {human_size(len(data_b))}")
    if pdb_a != pdb_b:
        other.append(
            f"PDB: {(pdb_a or {}).get('name', 'none')} -> {(pdb_b or {}).get('name', 'none')}"
        )
    if rich_added or rich_removed:
        other.append(
            "Rich header builds added: "
            + (", ".join(rich_added) if rich_added else "none")
            + "; removed: "
            + (", ".join(rich_removed) if rich_removed else "none")
        )

    return {
        "file_a": None,
        "file_b": None,
        "size_a": len(data_a),
        "size_b": len(data_b),
        "sha256_a": _sha256(data_a),
        "sha256_b": _sha256(data_b),
        "identical": data_a == data_b,
        "error_a": None,
        "error_b": None,
        "sections": {
            "headers": _compare_headers(pe_a, pe_b),
            "imports": {
                **imports,
                "delay_added_modules": delay["added_modules"],
                "delay_removed_modules": delay["removed_modules"],
                "delay_added_functions": delay["added_functions"],
                "delay_removed_functions": delay["removed_functions"],
            },
            "exports": _compare_exports(pe_a, pe_b),
            "resources": _compare_resources(pe_a, pe_b),
            "sections_changed": changed_sections,
            "sections_added": added_sections,
            "sections_removed": removed_sections,
            "overlay": {
                "size_a": len(overlay_a),
                "size_b": len(overlay_b),
                "sha256_a": _sha256(overlay_a),
                "sha256_b": _sha256(overlay_b),
                "changed": _sha256(overlay_a) != _sha256(overlay_b),
            },
            "other": other,
        },
        "rich": {
            "builds_a": rich_a,
            "builds_b": rich_b,
            "added": [int(b) for b in rich_added],
            "removed": [int(b) for b in rich_removed],
        },
        "pdb": {"a": pdb_a, "b": pdb_b},
    }


def summary_line(doc: dict) -> str:
    """One line that says how much changed."""
    sections = doc.get("sections") or {}
    changed = sections.get("sections_changed") or []
    imports = sections.get("imports") or {}
    parts = []
    if changed:
        parts.append(f"{len(changed)} section{'s' if len(changed) != 1 else ''} changed")
    if sections.get("sections_added") or sections.get("sections_removed"):
        parts.append(
            f"{len(sections.get('sections_added') or [])} section(s) added, "
            f"{len(sections.get('sections_removed') or [])} removed"
        )
    touched = (
        len(imports.get("added_modules") or [])
        + len(imports.get("removed_modules") or [])
        + len(imports.get("added_functions") or [])
        + len(imports.get("removed_functions") or [])
    )
    if touched:
        parts.append(f"{touched} import change{'s' if touched != 1 else ''}")
    if (sections.get("resources") or {}).get("changed"):
        parts.append("resources changed")
    return "; ".join(parts) or "no structural difference found"


def _error_doc(path_a: Path, path_b: Path, data_a: bytes | None, data_b: bytes | None, error_a, error_b) -> dict:
    return {
        "file_a": str(path_a),
        "file_b": str(path_b),
        "size_a": len(data_a) if data_a is not None else 0,
        "size_b": len(data_b) if data_b is not None else 0,
        "sha256_a": _sha256(data_a) if data_a is not None else None,
        "sha256_b": _sha256(data_b) if data_b is not None else None,
        "identical": data_a is not None and data_a == data_b,
        "error_a": error_a,
        "error_b": error_b,
        "sections": {
            "headers": [],
            "imports": {
                "added_modules": [],
                "removed_modules": [],
                "added_functions": [],
                "removed_functions": [],
                "changed_modules": [],
                "delay_added_modules": [],
                "delay_removed_modules": [],
                "delay_added_functions": [],
                "delay_removed_functions": [],
            },
            "exports": {"added": [], "removed": [], "changed": []},
            "resources": {"added": [], "removed": [], "changed": []},
            "sections_changed": [],
            "sections_added": [],
            "sections_removed": [],
            "overlay": {"size_a": 0, "size_b": 0, "sha256_a": None, "sha256_b": None, "changed": False},
            "other": [],
        },
        "rich": {"builds_a": [], "builds_b": [], "added": [], "removed": []},
        "pdb": {"a": None, "b": None},
    }


def _text(doc: dict) -> list[str]:
    lines = [
        f"Compare: {doc['file_a']}",
        f"     to: {doc['file_b']}",
        f"Size: {human_size(doc['size_a'])} -> {human_size(doc['size_b'])}",
        f"SHA256: {_short(doc['sha256_a'] or 'none')} -> {_short(doc['sha256_b'] or 'none')}",
        "",
    ]

    if doc.get("error_a"):
        lines.append(f"A is not a PE image: {doc['error_a']}")
    if doc.get("error_b"):
        lines.append(f"B is not a PE image: {doc['error_b']}")
    if doc.get("error_a") or doc.get("error_b"):
        if doc["identical"]:
            lines.append("The two files are byte-for-byte identical.")
        return lines

    if doc["identical"]:
        lines.append("No differences. The two files are identical.")
        return lines

    sections = doc["sections"]
    headers = sections["headers"]
    if headers:
        lines.append("Headers:")
        for change in headers:
            lines.append(f"  - {change['text']}")
    else:
        lines.append("Headers: no change")

    changed = sections["sections_changed"]
    added = sections["sections_added"]
    removed = sections["sections_removed"]
    if changed or added or removed:
        lines.append(_count_line("Sections", len(added), len(removed), len(changed)))
        for entry in changed:
            fields = ", ".join(
                f"{change['field']} {_show(change['field'], change['a'])} -> "
                f"{_show(change['field'], change['b'])}"
                for change in entry["changes"]
            )
            lines.append(f"  - {entry['name']}: {fields}")
        _items(lines, "added: ", added)
        _items(lines, "removed: ", removed)
    else:
        lines.append("Sections: no change")

    imports = sections["imports"]
    if any(imports.get(key) for key in imports):
        lines.append(_count_line("Imports", len(imports["added_modules"]), len(imports["removed_modules"])))
        _items(lines, "module added: ", imports["added_modules"])
        _items(lines, "module removed: ", imports["removed_modules"])
        _items(lines, "function added: ", imports["added_functions"])
        _items(lines, "function removed: ", imports["removed_functions"])
    else:
        lines.append("Imports: no change")

    exports = sections["exports"]
    if exports["added"] or exports["removed"] or exports["changed"]:
        lines.append(
            _count_line("Exports", len(exports["added"]), len(exports["removed"]), len(exports["changed"]))
        )
        _items(lines, "added: ", exports["added"])
        _items(lines, "removed: ", exports["removed"])
        _items(lines, "changed: ", [entry["name"] for entry in exports["changed"]])
    else:
        lines.append("Exports: no change")

    resources = sections["resources"]
    if resources["added"] or resources["removed"] or resources["changed"]:
        lines.append(
            _count_line(
                "Resources", len(resources["added"]), len(resources["removed"]), len(resources["changed"])
            )
        )
        _items(lines, "added: ", resources["added"])
        _items(lines, "removed: ", resources["removed"])
        _items(lines, "changed: ", [entry["key"] for entry in resources["changed"]])
    else:
        lines.append("Resources: no change")

    overlay = sections["overlay"]
    if overlay["changed"]:
        lines.append(
            f"Overlay: {human_size(overlay['size_a'])} -> {human_size(overlay['size_b'])}"
        )
    else:
        lines.append("Overlay: no change")

    if sections["other"]:
        lines.append("Other:")
        for note in sections["other"]:
            lines.append(f"  - {note}")

    lines.append("")
    lines.append(f"Summary: {summary_line(doc)}")
    return lines


def diff_files(path_a: Path, path_b: Path) -> tuple[str, dict]:
    """Compare two files. Returns (text, doc); never raises for a bad input."""
    try:
        data_a = Path(path_a).read_bytes()
    except OSError as exc:
        doc = _error_doc(Path(path_a), Path(path_b), None, None, f"cannot read file ({exc})", None)
        doc["file_a"] = str(path_a)
        doc["file_b"] = str(path_b)
        return "\n".join(_text(doc)) + "\n", doc
    try:
        data_b = Path(path_b).read_bytes()
    except OSError as exc:
        doc = _error_doc(Path(path_a), Path(path_b), data_a, None, None, f"cannot read file ({exc})")
        return "\n".join(_text(doc)) + "\n", doc

    pe_a = pe_b = None
    error_a = error_b = None
    try:
        pe_a = PE(data_a)
    except PEError as exc:
        error_a = str(exc)
    try:
        pe_b = PE(data_b)
    except PEError as exc:
        error_b = str(exc)

    if pe_a is None or pe_b is None:
        doc = _error_doc(Path(path_a), Path(path_b), data_a, data_b, error_a, error_b)
        return "\n".join(_text(doc)) + "\n", doc

    doc = diff_pe(pe_a, data_a, pe_b, data_b)
    doc["file_a"] = str(path_a)
    doc["file_b"] = str(path_b)
    return "\n".join(_text(doc)) + "\n", doc
