"""Reader for .NET (ECMA-335) metadata: names, references and embedded resources.

The tool only needs to *read* the metadata, so it walks the ``#~`` table stream
directly. Every table in the stream has to be measured to find the ones we want,
which is why the table list below is complete even though only a few tables are
used.
"""

from __future__ import annotations

import struct
from pathlib import Path

from .pe import PE
from .util import sanitize

MAX_TYPES = 2000
MAX_NAMES_PER_TYPE = 200
MAX_REFS = 2000
MAX_RESOURCE_TOTAL = 256 * 1024 * 1024

# Table id -> (name, columns). Column kinds:
#   u8/u16/u32         fixed width integers
#   str/guid/blob      heap indexes
#   ix:Table           simple table index
#   ci:Group           coded index
TABLES: dict[int, tuple[str, list[str]]] = {
    0x00: ("Module", ["u16", "str", "guid", "guid", "guid"]),
    0x01: ("TypeRef", ["ci:ResolutionScope", "str", "str"]),
    0x02: ("TypeDef", ["u32", "str", "str", "ci:TypeDefOrRef", "ix:Field", "ix:MethodDef"]),
    0x03: ("FieldPtr", ["ix:Field"]),
    0x04: ("Field", ["u16", "str", "blob"]),
    0x05: ("MethodPtr", ["ix:MethodDef"]),
    0x06: ("MethodDef", ["u32", "u16", "u16", "str", "blob", "ix:Param"]),
    0x07: ("ParamPtr", ["ix:Param"]),
    0x08: ("Param", ["u16", "u16", "str"]),
    0x09: ("InterfaceImpl", ["ix:TypeDef", "ci:TypeDefOrRef"]),
    0x0A: ("MemberRef", ["ci:MemberRefParent", "str", "blob"]),
    0x0B: ("Constant", ["u8", "u8", "ci:HasConstant", "blob"]),
    0x0C: ("CustomAttribute", ["ci:HasCustomAttribute", "ci:CustomAttributeType", "blob"]),
    0x0D: ("FieldMarshal", ["ci:HasFieldMarshal", "blob"]),
    0x0E: ("DeclSecurity", ["u16", "ci:HasDeclSecurity", "blob"]),
    0x0F: ("ClassLayout", ["u16", "u32", "ix:TypeDef"]),
    0x10: ("FieldLayout", ["u32", "ix:Field"]),
    0x11: ("StandAloneSig", ["blob"]),
    0x12: ("EventMap", ["ix:TypeDef", "ix:Event"]),
    0x13: ("EventPtr", ["ix:Event"]),
    0x14: ("Event", ["u16", "str", "ci:TypeDefOrRef"]),
    0x15: ("PropertyMap", ["ix:TypeDef", "ix:Property"]),
    0x16: ("PropertyPtr", ["ix:Property"]),
    0x17: ("Property", ["u16", "str", "blob"]),
    0x18: ("MethodSemantics", ["u16", "ix:MethodDef", "ci:HasSemantics"]),
    0x19: ("MethodImpl", ["ix:TypeDef", "ci:MethodDefOrRef", "ci:MethodDefOrRef"]),
    0x1A: ("ModuleRef", ["str"]),
    0x1B: ("TypeSpec", ["blob"]),
    0x1C: ("ImplMap", ["u16", "ci:MemberForwarded", "str", "ix:ModuleRef"]),
    0x1D: ("FieldRVA", ["u32", "ix:Field"]),
    0x1E: ("ENCLog", ["u32", "u32"]),
    0x1F: ("ENCMap", ["u32"]),
    0x20: ("Assembly", ["u32", "u16", "u16", "u16", "u16", "u32", "blob", "str", "str"]),
    0x21: ("AssemblyProcessor", ["u32"]),
    0x22: ("AssemblyOS", ["u32", "u32", "u32"]),
    0x23: ("AssemblyRef", ["u16", "u16", "u16", "u16", "u32", "blob", "str", "str", "blob"]),
    0x24: ("AssemblyRefProcessor", ["u32", "ix:AssemblyRef"]),
    0x25: ("AssemblyRefOS", ["u32", "u32", "u32", "ix:AssemblyRef"]),
    0x26: ("File", ["u32", "str", "blob"]),
    0x27: ("ExportedType", ["u32", "u32", "str", "str", "ci:Implementation"]),
    0x28: ("ManifestResource", ["u32", "u32", "str", "ci:Implementation"]),
    0x29: ("NestedClass", ["ix:TypeDef", "ix:TypeDef"]),
    0x2A: ("GenericParam", ["u16", "u16", "ci:TypeOrMethodDef", "str"]),
    0x2B: ("MethodSpec", ["ci:MethodDefOrRef", "blob"]),
    0x2C: ("GenericParamConstraint", ["ix:GenericParam", "ci:TypeDefOrRef"]),
}

SIMPLE = {name: table for table, (name, _columns) in TABLES.items()}

# Coded index groups, in tag order (ECMA-335 II.24.2.6). 0 = tag not used.
CODED: dict[str, tuple[tuple[int, ...], int]] = {
    "TypeDefOrRef": ((0x02, 0x01, 0x1B), 2),
    "HasConstant": ((0x04, 0x08, 0x17), 2),
    "HasCustomAttribute": (
        (0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14,
         0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B),
        5,
    ),
    "HasFieldMarshal": ((0x04, 0x08), 1),
    "HasDeclSecurity": ((0x02, 0x06, 0x20), 2),
    "MemberRefParent": ((0x02, 0x01, 0x1A, 0x06, 0x1B), 3),
    "HasSemantics": ((0x14, 0x17), 1),
    "MethodDefOrRef": ((0x06, 0x0A), 1),
    "MemberForwarded": ((0x04, 0x06), 1),
    "Implementation": ((0x26, 0x23, 0x27), 2),
    "CustomAttributeType": ((0, 0, 0x06, 0x0A, 0, 0, 0, 0), 3),
    "ResolutionScope": ((0x00, 0x1A, 0x23, 0x01), 2),
    "TypeOrMethodDef": ((0x02, 0x06), 1),
}

PRIMITIVE_WIDTH = {"u8": 1, "u16": 2, "u32": 4}


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def _clr(pe: PE) -> dict | None:
    """Read the CLR header and the metadata root. Returns offsets, not objects."""
    rva, size = pe.data_dirs[14]
    if not rva or size < 24:
        return None
    header = pe.rva_to_offset(rva)
    data = pe.data
    if header is None or header + 72 > len(data):
        return None
    try:
        _cb, major, minor = struct.unpack_from("<IHH", data, header)
        metadata_rva, metadata_size = struct.unpack_from("<II", data, header + 8)
        flags = _u32(data, header + 16)
        entry_token = _u32(data, header + 20)
        resource_rva, resource_size = struct.unpack_from("<II", data, header + 24)
    except struct.error:
        return None

    root = pe.rva_to_offset(metadata_rva)
    if root is None or root + 20 > len(data) or data[root : root + 4] != b"BSJB":
        return None
    try:
        version_length = _u32(data, root + 12)
        if version_length < 8 or root + 16 + version_length > len(data):
            return None
        runtime = (
            data[root + 16 : root + 16 + version_length - 1]
            .split(b"\x00")[0]
            .decode("ascii", "replace")
        )
        cursor = root + 16 + version_length
        _stream_flags, stream_count = struct.unpack_from("<HH", data, cursor)
        cursor += 4
        streams: dict[str, tuple[int, int]] = {}
        for _ in range(min(stream_count, 32)):
            if cursor + 8 > len(data):
                break
            offset, stream_size = struct.unpack_from("<II", data, cursor)
            cursor += 8
            end = data.find(b"\x00", cursor, cursor + 40)
            if end < 0:
                break
            name = data[cursor:end].decode("ascii", "replace")
            cursor += ((end - cursor) + 4) & ~3
            streams[name] = (root + offset, stream_size)
    except struct.error:
        return None

    return {
        "runtime": runtime,
        "flags": flags,
        "entry_token": entry_token,
        "metadata_offset": root,
        "metadata_size": metadata_size,
        "resources": (resource_rva, resource_size),
        "streams": streams,
    }


def _table_widths(rows: dict[int, int], heap_sizes: int) -> dict[int, dict]:
    """Measure every table so the wanted rows can be located."""
    layout: dict[int, dict] = {}
    for table, (name, columns) in TABLES.items():
        width = 0
        specs: list[dict] = []
        for column in columns:
            if column in PRIMITIVE_WIDTH:
                size, kind, arg = PRIMITIVE_WIDTH[column], "int", column
            elif column == "str":
                size, kind, arg = (4 if heap_sizes & 0x01 else 2), "heap", "str"
            elif column == "guid":
                size, kind, arg = (4 if heap_sizes & 0x02 else 2), "heap", "guid"
            elif column == "blob":
                size, kind, arg = (4 if heap_sizes & 0x04 else 2), "heap", "blob"
            elif column.startswith("ix:"):
                target = SIMPLE[column[3:]]
                size = 2 if rows.get(target, 0) < 0x10000 else 4
                kind, arg = "index", column[3:]
            elif column.startswith("ci:"):
                group = column[3:]
                targets, bits = CODED[group]
                top = max((rows.get(t, 0) for t in targets if t), default=0)
                size = 2 if top < (1 << (16 - bits)) else 4
                kind, arg = "coded", group
            else:  # pragma: no cover - the table above only uses known kinds
                raise ValueError(f"unknown column kind {column}")
            specs.append({"name": arg, "offset": width, "width": size, "kind": kind})
            width += size
        layout[table] = {"name": name, "width": width, "columns": specs}
    return layout


class _TableStream:
    """Random access to rows of a #~ or #- stream."""

    def __init__(
        self,
        data: bytes,
        base: int,
        rows: dict[int, int],
        heap_sizes: int,
        strings_base: int | None,
    ) -> None:
        self.data = data
        self.rows = rows
        self.layout = _table_widths(rows, heap_sizes)
        self.starts: dict[int, int] = {}
        self.strings_base = strings_base
        self._strings: dict[int, str] = {}
        cursor = base
        for table in sorted(self.layout):
            if rows.get(table):
                self.starts[table] = cursor
                cursor += rows[table] * self.layout[table]["width"]

    def has(self, table: int) -> bool:
        return bool(self.rows.get(table))

    def read(self, table: int, row: int, column: int) -> int | str | tuple[int, int]:
        """Read one column of one 1-based row. Returns 0/'' when out of range."""
        if not (1 <= row <= self.rows.get(table, 0)):
            return ""
        layout = self.layout.get(table)
        if layout is None or column >= len(layout["columns"]):
            return ""
        spec = layout["columns"][column]
        position = self.starts.get(table, 0) + (row - 1) * layout["width"] + spec["offset"]
        if position + spec["width"] > len(self.data) or position < 0:
            return ""
        raw = int.from_bytes(self.data[position : position + spec["width"]], "little")
        if spec["kind"] == "int" or spec["kind"] == "heap":
            if spec["kind"] == "heap" and spec["name"] == "str":
                return self.string(raw)
            return raw
        if spec["kind"] == "index":
            return raw
        targets, bits = CODED[spec["name"]]
        if not bits:
            return (0, 0)
        tag = raw & ((1 << bits) - 1)
        return (targets[tag] if tag < len(targets) else 0, raw >> bits)

    def string(self, index: int) -> str:
        if not index or self.strings_base is None:
            return ""
        cached = self._strings.get(index)
        if cached is not None:
            return cached
        position = self.strings_base + index
        if position >= len(self.data):
            return ""
        end = self.data.find(b"\x00", position, min(len(self.data), position + 1024))
        if end < 0:
            end = min(len(self.data), position + 1024)
        text = self.data[position:end].decode("utf-8", "replace")
        self._strings[index] = text
        return text

    def integer(self, table: int, row: int, column: int) -> int:
        value = self.read(table, row, column)
        return value if isinstance(value, int) else 0

    def coded(self, table: int, row: int, column: int) -> tuple[int, int]:
        value = self.read(table, row, column)
        return value if isinstance(value, tuple) else (0, 0)

    def text(self, table: int, row: int, column: int) -> str:
        value = self.read(table, row, column)
        return value if isinstance(value, str) else ""


def _read_tables(pe: PE, clr: dict) -> tuple[_TableStream, dict[int, int]] | None:
    data = pe.data
    location = clr["streams"].get("#~") or clr["streams"].get("#-")
    if not location:
        return None
    base, size = location
    if base + 24 > len(data) or size < 24:
        return None
    try:
        heap_sizes = data[base + 6]
        valid = _u64(data, base + 8)
        cursor = base + 24
        rows: dict[int, int] = {}
        for table in range(64):
            if valid & (1 << table):
                if cursor + 4 > len(data):
                    break
                rows[table] = _u32(data, cursor)
                cursor += 4
        if cursor > base + size + 8:  # tolerate a short size field
            return None
    except struct.error:
        return None

    strings = clr["streams"].get("#Strings")
    return _TableStream(data, cursor, rows, heap_sizes, strings[0] if strings else None), rows


def _pointer_target(stream: _TableStream, pointer_table: int, index: int) -> int:
    """Rows in a #- stream may go through a pointer table."""
    if stream.has(pointer_table) and 0 < index <= stream.rows[pointer_table]:
        return stream.integer(pointer_table, index, 0)
    return index


def _type_ref_name(stream: _TableStream, parent: tuple[int, int]) -> str:
    table, row = parent
    if not row:
        return ""
    if table == 0x02:
        name, namespace = stream.text(0x02, row, 1), stream.text(0x02, row, 2)
    elif table == 0x01:
        name, namespace = stream.text(0x01, row, 1), stream.text(0x01, row, 2)
    elif table == 0x1A:
        return stream.text(0x1A, row, 0)
    else:
        return ""
    return f"{namespace}.{name}" if namespace else name


def _version(stream: _TableStream, table: int, row: int, first: int = 0) -> str:
    parts = [stream.integer(table, row, first + i) for i in range(4)]
    return ".".join(str(part) for part in parts)


def _entry_point(stream: _TableStream, token: int) -> str | None:
    if not token:
        return None
    table = (token >> 24) & 0xFF
    row = token & 0xFFFFFF
    if table == 0x06 and row:
        return stream.text(0x06, row, 3) or f"token 0x{token:08x}"
    if table == 0x2B and row:
        method, method_row = stream.coded(0x2B, row, 0)
        if method == 0x06 and method_row:
            return stream.text(0x06, method_row, 3) or f"token 0x{token:08x}"
    return f"token 0x{token:08x}"


def _resource_size(pe: PE, clr: dict, offset: int) -> int:
    """Embedded resources are length-prefixed inside the CLR resource blob."""
    rva = clr["resources"][0]
    base = pe.rva_to_offset(rva) if rva else None
    if base is None or offset < 0 or base + offset + 4 > len(pe.data):
        return 0
    try:
        return _u32(pe.data, base + offset)
    except struct.error:
        return 0


def read_metadata(pe: PE) -> dict | None:
    """Read the .NET metadata tables. Returns None for a non-.NET file."""
    clr = _clr(pe)
    if clr is None:
        return None
    parsed = _read_tables(pe, clr)
    if parsed is None:
        return None
    stream, rows = parsed

    try:
        module_name = stream.text(0x00, 1, 1) if stream.has(0x00) else ""

        assembly = None
        if stream.has(0x20):
            assembly = {
                "name": stream.text(0x20, 1, 7),
                "version": _version(stream, 0x20, 1, 1),
                "culture": stream.text(0x20, 1, 8),
                "flags": stream.integer(0x20, 1, 5),
            }

        assembly_refs: list[str] = []
        for row in range(1, min(stream.rows.get(0x23, 0), MAX_REFS) + 1):
            name = stream.text(0x23, row, 6)
            if name:
                assembly_refs.append(f"{name}, {_version(stream, 0x23, row)}")

        type_refs: list[str] = []
        for row in range(1, min(stream.rows.get(0x01, 0), MAX_REFS) + 1):
            name, namespace = stream.text(0x01, row, 1), stream.text(0x01, row, 2)
            if name:
                type_refs.append(f"{namespace}.{name}" if namespace else name)

        member_refs: list[str] = []
        for row in range(1, min(stream.rows.get(0x0A, 0), MAX_REFS) + 1):
            name = stream.text(0x0A, row, 1)
            if not name:
                continue
            parent = _type_ref_name(stream, stream.coded(0x0A, row, 0))
            member_refs.append(f"{parent}::{name}" if parent else name)

        field_rows = stream.rows.get(0x04, 0)
        method_rows = stream.rows.get(0x06, 0)
        type_count = stream.rows.get(0x02, 0)

        types: list[dict] = []
        for row in range(1, min(type_count, MAX_TYPES) + 1):
            field_start = _pointer_target(stream, 0x03, stream.integer(0x02, row, 4))
            method_start = _pointer_target(stream, 0x05, stream.integer(0x02, row, 5))
            if row < type_count:
                field_end = _pointer_target(stream, 0x03, stream.integer(0x02, row + 1, 4))
                method_end = _pointer_target(stream, 0x05, stream.integer(0x02, row + 1, 5))
            else:
                field_end, method_end = field_rows + 1, method_rows + 1

            methods: list[str] = []
            for method_row in range(max(method_start, 1), min(method_end, method_rows + 1)):
                name = stream.text(0x06, method_row, 3)
                if name:
                    methods.append(name)
                if len(methods) >= MAX_NAMES_PER_TYPE:
                    break

            fields: list[str] = []
            for field_row in range(max(field_start, 1), min(field_end, field_rows + 1)):
                name = stream.text(0x04, field_row, 1)
                if name:
                    fields.append(name)
                if len(fields) >= MAX_NAMES_PER_TYPE:
                    break

            types.append(
                {
                    "namespace": stream.text(0x02, row, 2),
                    "name": stream.text(0x02, row, 1),
                    "flags": stream.integer(0x02, row, 0),
                    "methods": methods,
                    "fields": fields,
                }
            )

        resources: list[dict] = []
        for row in range(1, min(stream.rows.get(0x28, 0), MAX_REFS) + 1):
            implementation = stream.coded(0x28, row, 3)
            if implementation[1]:  # a File row: the data lives in another file
                continue
            offset = stream.integer(0x28, row, 0)
            resources.append(
                {
                    "name": stream.text(0x28, row, 2),
                    "size": _resource_size(pe, clr, offset),
                    "offset": offset,
                }
            )

        counts = {
            TABLES[table][0]: count
            for table, count in sorted(rows.items())
            if table in TABLES and count
        }

        return {
            "runtime": clr["runtime"],
            "assembly": assembly,
            "module_name": module_name,
            "type_count": type_count,
            "method_count": method_rows,
            "field_count": field_rows,
            "types": types,
            "assembly_refs": assembly_refs,
            "type_refs": type_refs,
            "member_refs": member_refs,
            "resources": resources,
            "entry_point": _entry_point(stream, clr["entry_token"]),
            "flags": clr["flags"],
            "table_rows": counts,
        }
    except (struct.error, ValueError, IndexError, RecursionError):
        return None


def extract_embedded_resources(pe: PE, outdir: Path) -> list[dict]:
    """Write managed resources that are stored inside this file."""
    info = read_metadata(pe)
    clr = _clr(pe)
    if not info or not clr:
        return []
    rva = clr["resources"][0]
    base = pe.rva_to_offset(rva) if rva else None
    if base is None:
        return []

    target = outdir / "dotnet_resources"
    written: list[dict] = []
    total = 0
    for resource in info["resources"]:
        size = resource["size"]
        offset = resource["offset"]
        if size <= 0 or total + size > MAX_RESOURCE_TOTAL:
            continue
        # Each embedded resource starts with its own 4-byte length prefix.
        start = base + offset + 4
        if start + size > len(pe.data):
            continue
        blob = pe.data[start : start + size]
        name = sanitize(resource["name"] or f"resource_{offset:x}")
        if not Path(name).suffix:
            name += ".bin"
        destination = target / name
        target.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(blob)
        total += len(blob)
        written.append({"path": str(destination), "bytes": len(blob), "note": "managed resource"})
    return written
