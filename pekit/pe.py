"""Minimal PE/COFF parser: headers, sections, directories, imports, exports."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

from .util import entropy as calc_entropy


class PEError(Exception):
    """Raised when the file is not a readable PE image."""


MACHINES = {
    0x014C: "x86 (i386)",
    0x0166: "MIPS R4000",
    0x01C0: "ARM",
    0x01C4: "ARMv7 (Thumb-2)",
    0x0200: "IA64",
    0x8664: "x64 (AMD64)",
    0xAA64: "ARM64",
    0x5032: "RISC-V 32",
    0x5064: "RISC-V 64",
}

SUBSYSTEMS = {
    0: "unknown",
    1: "native",
    2: "Windows GUI",
    3: "Windows console",
    5: "OS/2 console",
    7: "POSIX console",
    8: "native Win9x",
    9: "Windows CE",
    10: "EFI application",
    11: "EFI boot driver",
    12: "EFI runtime driver",
    13: "EFI ROM",
    14: "Xbox",
    16: "Windows boot application",
}

DIRECTORIES = [
    "export",
    "import",
    "resource",
    "exception",
    "security/certificate",
    "base relocation",
    "debug",
    "architecture",
    "global pointer",
    "TLS",
    "load config",
    "bound import",
    "IAT",
    "delay import",
    "CLR/.NET header",
    "reserved",
]

SECTION_FLAGS = [
    (0x00000020, "CODE"),
    (0x00000040, "INIT_DATA"),
    (0x00000080, "UNINIT_DATA"),
    (0x02000000, "DISCARDABLE"),
    (0x04000000, "NOT_CACHED"),
    (0x08000000, "NOT_PAGED"),
    (0x10000000, "SHARED"),
    (0x20000000, "EXECUTE"),
    (0x40000000, "READ"),
    (0x80000000, "WRITE"),
]


DEBUG_TYPES = {
    0: "unknown",
    1: "COFF",
    2: "CodeView (PDB)",
    3: "FPO",
    4: "Misc",
    5: "Exception",
    6: "Fixup",
    7: "OMAP to source",
    8: "OMAP from source",
    9: "Borland",
    11: "CLSID",
    12: "VC feature",
    13: "POGO",
    14: "ILTCG",
    16: "Repro",
    17: "embedded portable PDB",
    19: "PDB checksum",
    20: "EX DLL characteristics",
    24: "embedded portable PDB (new)",
}

DLL_FLAGS = [
    (0x0001, "no relocations"),
    (0x0020, "large address aware"),
    (0x0040, "32-bit"),
    (0x0080, "debug stripped"),
    (0x0100, "system"),
    (0x0200, "DLL"),
    (0x0400, "removable run from swap"),
    (0x1000, "system file"),
    (0x2000, "DLL"),
    (0x4000, "run from swap only"),
    (0x8000, "terminal server aware"),
]

FILE_FLAGS = [
    (0x0001, "relocations stripped"),
    (0x0002, "executable image"),
    (0x0020, "large address aware"),
    (0x0100, "32-bit machine"),
    (0x0200, "debug info stripped"),
    (0x0400, "removable run from swap"),
    (0x0800, "network run from swap"),
    (0x1000, "system file"),
    (0x2000, "DLL"),
    (0x4000, "uniprocessor only"),
]

def flags_text(characteristics: int) -> str:
    names = [name for bit, name in SECTION_FLAGS if characteristics & bit]
    return " ".join(names) or "-"


def file_flags_text(characteristics: int) -> str:
    names = [name for bit, name in FILE_FLAGS if characteristics & bit]
    return ", ".join(names) or "-"


def _der_node(blob: bytes, offset: int = 0, depth: int = 0):
    """Read one ASN.1 DER element. Return (tag, children, value, next) or None."""
    if depth > 24 or offset + 2 > len(blob):
        return None
    tag = blob[offset]
    first = blob[offset + 1]
    cursor = offset + 2
    if first & 0x80:
        count = first & 0x7F
        if not 0 < count <= 4 or cursor + count > len(blob):
            return None
        length = int.from_bytes(blob[cursor : cursor + count], "big")
        cursor += count
    else:
        length = first
    end = cursor + length
    if end > len(blob):
        return None
    if tag & 0x20:  # constructed: recurse into the children
        children = []
        position = cursor
        while position < end and len(children) < 512:
            child = _der_node(blob, position, depth + 1)
            if child is None or child[3] <= position:
                break
            children.append(child)
            position = child[3]
        return tag, children, blob[cursor:end], end
    return tag, [], blob[cursor:end], end


def _der_walk(node, out: list) -> None:
    out.append(node)
    for child in node[1]:
        _der_walk(child, out)


def _der_oid(node) -> str | None:
    tag, children, value, _end = node
    if tag != 0x06 or not value:
        return None
    parts = [value[0] // 40, value[0] % 40]
    number = 0
    for byte in value[1:]:
        number = (number << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(number)
            number = 0
    return ".".join(str(part) for part in parts)


def _der_text(node) -> str | None:
    tag, _children, value, _end = node
    if tag in (0x0C, 0x13, 0x16, 0x14, 0x1A):  # UTF8, printable, IA5, T61, visible
        return value.decode("utf-8", "replace")
    if tag == 0x1E:  # BMPString
        return value.decode("utf-16-be", "replace")
    return None


def _der_time(node) -> str:
    """Format a UTCTime or GeneralizedTime value as a readable date."""
    tag, _children, value, _end = node
    if tag not in (0x17, 0x18):
        return ""
    text = value.decode("ascii", "replace").strip("Z")
    try:
        if tag == 0x17 and len(text) >= 12:  # YYMMDDHHMMSS
            year = int(text[0:2])
            year += 1900 if year >= 50 else 2000
            return f"{year:04d}-{text[2:4]}-{text[4:6]} {text[6:8]}:{text[8:10]}:{text[10:12]} UTC"
        if tag == 0x18 and len(text) >= 14:  # YYYYMMDDHHMMSS
            return f"{text[0:4]}-{text[4:6]}-{text[6:8]} {text[8:10]}:{text[10:12]}:{text[12:14]} UTC"
    except ValueError:
        pass
    return text


def _der_cn(node) -> list[str]:
    """Return every common name below a node, in document order."""
    flat: list = []
    _der_walk(node, flat)
    names = []
    for index, item in enumerate(flat):
        if _der_oid(item) != "2.5.4.3":
            continue
        for follow in flat[index + 1 : index + 3]:
            text = _der_text(follow)
            if text:
                names.append(text)
                break
    return names


def _der_certificates(root) -> list[dict]:
    """Find the X.509 certificates in a PKCS#7 blob and read their names."""
    flat: list = []
    _der_walk(root, flat)
    certificates = []
    for node in flat:
        if node[0] != 0x30 or len(node[1]) != 3:
            continue
        tbs, algorithm, signature = node[1]
        if tbs[0] != 0x30 or algorithm[0] != 0x30 or signature[0] != 0x03:
            continue
        serial = b""
        names: list[str] = []
        for child in tbs[1]:
            if child[0] == 0x02 and not serial:
                serial = child[2]
            elif child[0] == 0x30:
                names.extend(_der_cn(child))
        if not names:
            continue
        times: list[str] = []
        inside: list = []
        _der_walk(tbs, inside)
        is_ca = False
        for index, item in enumerate(inside):
            stamp = _der_time(item)
            if stamp:
                times.append(stamp)
            if _der_oid(item) == "2.5.29.19":  # basic constraints
                for follow in inside[index + 1 : index + 3]:
                    if follow[0] == 0x04 and b"\x01\x01\xff" in follow[2]:
                        is_ca = True
        certificates.append(
            {
                "serial": serial.hex(),
                "issuer": names[0],
                "subject": names[-1] if len(names) > 1 else names[0],
                "not_before": times[0] if times else "",
                "not_after": times[1] if len(times) > 1 else "",
                "is_ca": is_ca,
            }
        )
    return certificates


@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_pointer: int
    raw_size: int
    characteristics: int
    entropy: float = 0.0
    sha256: str = ""

    @property
    def span(self) -> int:
        return max(self.virtual_size, self.raw_size)

    @property
    def flags(self) -> str:
        return flags_text(self.characteristics)


@dataclass
class ImportModule:
    name: str
    functions: list[str] = field(default_factory=list)


class PE:
    """Read-only view of a Portable Executable file."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.sections: list[Section] = []
        self.data_dirs: list[tuple[int, int]] = [(0, 0)] * 16
        self.imports: list[ImportModule] = []
        self.delay_imports: list[ImportModule] = []
        self.exports: list[dict] = []
        self.parse()

    # -- low level ---------------------------------------------------------
    def _u16(self, offset: int) -> int:
        if offset + 2 > len(self.data):
            raise PEError("unexpected end of file")
        return struct.unpack_from("<H", self.data, offset)[0]

    def _u32(self, offset: int) -> int:
        if offset + 4 > len(self.data):
            raise PEError("unexpected end of file")
        return struct.unpack_from("<I", self.data, offset)[0]

    def rva_to_offset(self, rva: int) -> int | None:
        if rva < 0:
            return None
        if rva < self.size_of_headers and rva < len(self.data):
            return rva
        for section in self.sections:
            if section.virtual_address <= rva < section.virtual_address + section.span:
                delta = rva - section.virtual_address
                if delta < section.raw_size:
                    return section.raw_pointer + delta
                return None
        return None

    def read_rva(self, rva: int, size: int) -> bytes:
        offset = self.rva_to_offset(rva)
        if offset is None:
            return b""
        return self.data[offset : offset + size]

    def read_cstring_rva(self, rva: int, limit: int = 512) -> str:
        offset = self.rva_to_offset(rva)
        if offset is None:
            return ""
        end = self.data.find(b"\x00", offset, offset + limit)
        if end < 0:
            end = min(offset + limit, len(self.data))
        return self.data[offset:end].decode("utf-8", "replace")

    # -- parsing -----------------------------------------------------------
    def parse(self) -> None:
        data = self.data
        if len(data) < 0x40 or data[:2] != b"MZ":
            raise PEError("missing MZ (DOS) signature")

        pe_offset = self._u32(0x3C)
        if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
            raise PEError("missing PE signature")

        coff = pe_offset + 4
        (
            machine,
            section_count,
            timestamp,
            _sym_ptr,
            _sym_count,
            opt_size,
            _characteristics,
        ) = struct.unpack_from("<HHIIIHH", data, coff)

        optional = coff + 20
        magic = self._u16(optional)
        if magic not in (0x10B, 0x20B):
            raise PEError(f"unknown optional header magic 0x{magic:04x}")
        self.pe64 = magic == 0x20B

        self.machine = machine
        self.machine_name = MACHINES.get(machine, f"unknown (0x{machine:04x})")
        self.characteristics = _characteristics
        self.timestamp = timestamp
        self.entry_point = self._u32(optional + 16)
        self.image_base = (
            struct.unpack_from("<Q", data, optional + 24)[0]
            if self.pe64
            else self._u32(optional + 28)
        )
        self.section_alignment = self._u32(optional + 32)
        self.file_alignment = self._u32(optional + 36)
        self.size_of_image = self._u32(optional + 56)
        self.size_of_headers = self._u32(optional + 60)
        self.subsystem = self._u16(optional + 68)
        self.subsystem_name = SUBSYSTEMS.get(self.subsystem, f"unknown ({self.subsystem})")
        self.dll_characteristics = self._u16(optional + 70)
        self.checksum = self._u32(optional + 64)
        directory_count = self._u32(optional + (108 if self.pe64 else 92))
        directory_offset = optional + (112 if self.pe64 else 96)

        self.data_dirs = []
        for index in range(16):
            if index < directory_count and directory_offset + index * 8 + 8 <= len(data):
                rva, size = struct.unpack_from("<II", data, directory_offset + index * 8)
            else:
                rva, size = 0, 0
            self.data_dirs.append((rva, size))

        section_table = optional + opt_size
        for index in range(section_count):
            header = section_table + index * 40
            if header + 40 > len(data):
                raise PEError("section table is truncated")
            raw_name = data[header : header + 8]
            name = raw_name.split(b"\x00")[0].decode("latin-1", "replace")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
                "<IIII", data, header + 8
            )
            characteristics = self._u32(header + 36)
            body = data[raw_pointer : raw_pointer + raw_size]
            self.sections.append(
                Section(
                    name=name or f"<{index}>",
                    virtual_address=virtual_address,
                    virtual_size=virtual_size,
                    raw_pointer=raw_pointer,
                    raw_size=raw_size,
                    characteristics=characteristics,
                    entropy=calc_entropy(body),
                    sha256=hashlib.sha256(body).hexdigest(),
                )
            )

        self.imports = self._parse_imports(1, 20)
        self.delay_imports = self._parse_imports(13, 32)
        self.exports = self._parse_exports()
        self._checksum_offset = optional + 64
        self.rich = self._parse_rich(pe_offset)
        self.debug_entries = self._parse_debug()
        self.tls_callbacks = self._parse_tls()
        self.exception_count = self.data_dirs[3][1] // 12 if self.data_dirs[3][1] else 0
        self.signature = self._parse_certificates()
        self.checksum_computed = self.compute_checksum()

    def _parse_imports(self, directory_index: int, descriptor_size: int) -> list[ImportModule]:
        rva, _size = self.data_dirs[directory_index]
        modules: list[ImportModule] = []
        if not rva:
            return modules
        offset = self.rva_to_offset(rva)
        if offset is None:
            return modules

        step = 8 if self.pe64 else 4
        flag = 1 << (63 if self.pe64 else 31)
        for index in range(4096):
            desc = offset + index * descriptor_size
            if desc + descriptor_size > len(self.data):
                break
            original, _ts, _fwd, name_rva, first = struct.unpack_from(
                "<IIIII", self.data, desc
            )
            if not (original or name_rva or first):
                break
            module = ImportModule(self.read_cstring_rva(name_rva) or f"module{index}")
            thunk_rva = original or first
            thunk_offset = self.rva_to_offset(thunk_rva) if thunk_rva else None
            if thunk_offset is not None:
                for slot in range(65536):
                    position = thunk_offset + slot * step
                    if position + step > len(self.data):
                        break
                    value = struct.unpack_from("<Q" if self.pe64 else "<I", self.data, position)[0]
                    if value == 0:
                        break
                    if value & flag:
                        module.functions.append(f"#{value & 0xFFFF}")
                    else:
                        hint_name = value & 0x7FFFFFFF
                        module.functions.append(
                            self.read_cstring_rva(hint_name + 2) or f"rva_0x{value:x}"
                        )
            modules.append(module)
        return modules

    def _parse_exports(self) -> list[dict]:
        rva, _size = self.data_dirs[0]
        if not rva:
            return []
        offset = self.rva_to_offset(rva)
        if offset is None or offset + 40 > len(self.data):
            return []
        (
            _flags,
            _ts,
            _major,
            _minor,
            name_rva,
            base,
            function_count,
            name_count,
            functions_rva,
            names_rva,
            ordinals_rva,
        ) = struct.unpack_from("<IIHHIIIIIII", self.data, offset)

        dll_name = self.read_cstring_rva(name_rva)
        functions_off = self.rva_to_offset(functions_rva)
        names_off = self.rva_to_offset(names_rva)
        ordinals_off = self.rva_to_offset(ordinals_rva)

        by_ordinal: dict[int, str] = {}
        if names_off is not None and ordinals_off is not None:
            for index in range(min(name_count, 65536)):
                name_off = names_off + index * 4
                ord_off = ordinals_off + index * 2
                if name_off + 4 > len(self.data) or ord_off + 2 > len(self.data):
                    break
                fn_name_rva = struct.unpack_from("<I", self.data, name_off)[0]
                ordinal_index = struct.unpack_from("<H", self.data, ord_off)[0]
                by_ordinal[ordinal_index] = self.read_cstring_rva(fn_name_rva)

        out: list[dict] = []
        if functions_off is not None:
            for index in range(min(function_count, 65536)):
                entry = functions_off + index * 4
                if entry + 4 > len(self.data):
                    break
                fn_rva = struct.unpack_from("<I", self.data, entry)[0]
                out.append(
                    {
                        "ordinal": base + index,
                        "name": by_ordinal.get(index, ""),
                        "rva": fn_rva,
                        "forwarder": self.read_cstring_rva(fn_rva) if fn_rva else "",
                    }
                )
        return out

    def _parse_rich(self, pe_offset: int) -> dict | None:
        """Read the Rich header that MSVC puts between the DOS stub and PE header."""
        if pe_offset <= 0x40:
            return None
        blob = self.data[0x40:pe_offset]
        marker = blob.find(b"Rich")
        if marker < 8 or marker + 8 > len(blob):
            return None
        key = struct.unpack_from("<I", blob, marker + 4)[0]
        body = None
        for offset in range(0, max(0, marker - 15), 4):
            if struct.unpack_from("<I", blob, offset)[0] ^ key == 0x536E6144:  # 'DanS'
                body = offset + 16
                break
        if body is None:
            return None
        entries = []
        cursor = body
        while cursor + 8 <= marker and len(entries) < 256:
            comp_id = struct.unpack_from("<I", blob, cursor)[0] ^ key
            count = struct.unpack_from("<I", blob, cursor + 4)[0] ^ key
            entries.append({"product": comp_id >> 16, "build": comp_id & 0xFFFF, "count": count})
            cursor += 8
        builds = sorted({entry["build"] for entry in entries if entry["build"]})
        return {"key": key, "entries": entries, "builds": builds}

    def _parse_debug(self) -> list[dict]:
        rva, size = self.data_dirs[6]
        offset = self.rva_to_offset(rva) if rva else None
        if offset is None:
            return []
        found = []
        for index in range(min(size // 28, 64)):
            base = offset + index * 28
            if base + 28 > len(self.data):
                break
            _chars, stamp, _major, _minor, dtype, data_size, data_rva, data_ptr = struct.unpack_from(
                "<IIHHIIII", self.data, base
            )
            entry: dict = {
                "type": DEBUG_TYPES.get(dtype, f"type {dtype}"),
                "type_id": dtype,
                "timestamp": stamp,
                "size": data_size,
            }
            if dtype == 2 and data_size >= 24:
                body_offset = data_ptr or self.rva_to_offset(data_rva)
                body = self.data[body_offset : body_offset + data_size] if body_offset else b""
                if body[:4] == b"RSDS" and len(body) >= 24:
                    guid_bytes = body[4:20]
                    age = struct.unpack_from("<I", body, 20)[0]
                    path = body[24:].split(b"\x00")[0].decode("utf-8", "replace")
                    guid = (
                        guid_bytes[:4][::-1].hex()
                        + "-"
                        + guid_bytes[4:6][::-1].hex()
                        + "-"
                        + guid_bytes[6:8][::-1].hex()
                        + "-"
                        + guid_bytes[8:10].hex()
                        + "-"
                        + guid_bytes[10:16].hex()
                    ).upper()
                    entry["pdb"] = {
                        "guid": guid,
                        "age": age,
                        "path": path,
                        "name": path.replace("/", "\\").rsplit("\\", 1)[-1],
                    }
            found.append(entry)
        return found

    def _parse_tls(self) -> list[int]:
        rva, _size = self.data_dirs[9]
        offset = self.rva_to_offset(rva) if rva else None
        if offset is None:
            return []
        pointer = 8 if self.pe64 else 4
        callbacks_at = offset + (24 if self.pe64 else 12)
        if callbacks_at + pointer > len(self.data):
            return []
        address = struct.unpack_from("<Q" if self.pe64 else "<I", self.data, callbacks_at)[0]
        if not address:
            return []
        table = self.rva_to_offset(address - self.image_base)
        if table is None:
            return []
        callbacks = []
        for index in range(64):
            position = table + index * pointer
            if position + pointer > len(self.data):
                break
            value = struct.unpack_from("<Q" if self.pe64 else "<I", self.data, position)[0]
            if not value:
                break
            callbacks.append(value - self.image_base)
        return callbacks

    def _parse_certificates(self) -> dict | None:
        """Read the Authenticode blob and the names inside the first certificate."""
        rva, size = self.data_dirs[4]
        if not rva or size <= 8:
            return None
        if rva >= len(self.data):
            return None
        blob = self.data[rva : rva + min(size, len(self.data) - rva)]
        records = []
        cursor = 0
        while cursor + 8 <= len(blob) and len(records) < 8:
            length, revision, kind = struct.unpack_from("<IHH", blob, cursor)
            if length < 8 or cursor + length > len(blob):
                break
            records.append(
                {"revision": revision, "type": kind, "blob": blob[cursor + 8 : cursor + length]}
            )
            cursor += (length + 7) & ~7
        if not records:
            return {"present": True, "size": size}

        info: dict = {
            "present": True,
            "size": size,
            "records": len(records),
            "type": records[0]["type"],
            "certificates": 0,
            "names": [],
            "chain": [],
            "issuer": "",
            "subject": "",
            "not_before": "",
            "not_after": "",
            "sha256": hashlib.sha256(records[0]["blob"]).hexdigest(),
        }
        node = _der_node(records[0]["blob"])
        if node is None:
            return info
        certificates = _der_certificates(node)
        info["certificates"] = len(certificates)
        info["chain"] = [cert["subject"] for cert in certificates]
        if certificates:
            signer = next((cert for cert in certificates if not cert["is_ca"]), certificates[0])
            info["subject"] = signer["subject"]
            info["issuer"] = signer["issuer"]
            info["not_before"] = signer["not_before"]
            info["not_after"] = signer["not_after"]
            info["serial"] = signer["serial"]
            info["names"] = [cert["subject"] for cert in certificates]
        return info

    def compute_checksum(self) -> int:
        """Return the PE checksum the file should have."""
        data = self.data
        total = 0
        skip = getattr(self, "_checksum_offset", -1)
        for index in range(0, len(data) - 1, 2):
            word = 0 if index in (skip, skip + 2) else data[index] | (data[index + 1] << 8)
            total += word
            total = (total & 0xFFFF) + (total >> 16)
        if len(data) % 2:
            total += data[-1]
            total = (total & 0xFFFF) + (total >> 16)
        total = (total & 0xFFFF) + (total >> 16)
        return (total + len(data)) & 0xFFFFFFFF

    @property
    def checksum_ok(self) -> bool:
        return bool(self.checksum) and self.checksum == self.checksum_computed

    @property
    def pdb(self) -> dict | None:
        for entry in self.debug_entries:
            if entry.get("pdb"):
                return entry["pdb"]
        return None

    @property
    def file_flags(self) -> str:
        return file_flags_text(self.characteristics)

    # -- derived views -----------------------------------------------------
    @property
    def is_dll(self) -> bool:
        return bool(self.characteristics & 0x2000)

    def section_of_rva(self, rva: int) -> Section | None:
        for section in self.sections:
            if section.virtual_address <= rva < section.virtual_address + section.span:
                return section
        return None

    def overlay_offset(self) -> int:
        end = 0
        for section in self.sections:
            if section.raw_size:
                end = max(end, section.raw_pointer + section.raw_size)
        return min(end, len(self.data))

    def overlay(self) -> bytes:
        return self.data[self.overlay_offset() :]

    @property
    def total_imports(self) -> int:
        return sum(len(module.functions) for module in self.imports)

    def summary_line(self) -> str:
        bits = "PE32+" if self.pe64 else "PE32"
        kind = "DLL" if self.is_dll else "executable"
        return f"{bits} {kind}, {self.machine_name}, {self.subsystem_name}"
