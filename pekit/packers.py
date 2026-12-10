"""Format and packer detection, plus the extractors that work without helpers."""

from __future__ import annotations

import io
import json
import marshal
import re
import struct
import sys
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from .pe import PE
from .util import Budget, human_size, safe_join, sanitize

# Magic values for released CPython versions. 3.7-3.14 use a 2-byte value
# followed by CR LF; the running interpreter always wins when it matches.
PYC_MAGIC = {
    (3, 7): 3394,
    (3, 8): 3413,
    (3, 9): 3425,
    (3, 10): 3439,
    (3, 11): 3495,
    (3, 12): 3531,
    (3, 13): 3571,
    (3, 14): 3627,
}

PYI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"

PYI_TYPES = {
    "s": (".pyc", "script (marshalled code)"),
    "m": (".pyc", "module (marshalled code)"),
    "M": (".pyc", "module (marshalled code)"),
    "b": (".bin", "binary or archive"),
    "x": (".bin", "data file"),
    "z": (".pyz", "PYZ archive"),
    "Z": (".pyz", "PYZ archive"),
    "a": (".bin", "PKG archive"),
    "d": (".bin", "dependency"),
}


@dataclass
class Finding:
    kind: str  # format | packer | anomaly
    name: str
    certainty: str  # certain | likely | possible
    detail: str
    next_step: str = ""


def _has(data: bytes, needle: bytes) -> bool:
    return data.find(needle) >= 0


def find_pyinstaller(data: bytes) -> tuple[int, int] | None:
    """Return (archive_start, cookie_offset) for a PyInstaller CArchive.

    The cookie sits at the end of the archive. Its package length counts
    backwards from the end of the cookie, which gives the archive start.
    """
    position = data.rfind(PYI_MAGIC)
    if position < 0 or position + 88 > len(data):
        return None
    package_length = struct.unpack_from("!I", data, position + 8)[0]
    archive_start = position + 88 - package_length
    if not 0 <= archive_start <= position or package_length < 88:
        return None
    return archive_start, position


def dotnet_info(pe: PE) -> dict | None:
    """Read the CLR metadata root (BSJB) and list its streams."""
    rva, size = pe.data_dirs[14]
    if not rva or size < 16:
        return None
    header = pe.rva_to_offset(rva)
    if header is None or header + 16 > len(pe.data):
        return None
    try:
        runtime_major, runtime_minor = struct.unpack_from("<HH", pe.data, header + 4)
        flags = struct.unpack_from("<I", pe.data, header + 16)[0] if header + 20 <= len(pe.data) else 0
        metadata_rva, metadata_size = struct.unpack_from("<II", pe.data, header + 8)
    except struct.error:
        return None
    offset = pe.rva_to_offset(metadata_rva)
    if offset is None or offset + 20 > len(pe.data):
        return None
    if pe.data[offset : offset + 4] != b"BSJB":
        return None
    try:
        major, minor, _reserved, version_length = struct.unpack_from("<HHII", pe.data, offset + 4)
        version = (
            pe.data[offset + 16 : offset + 16 + version_length]
            .split(b"\x00")[0]
            .decode("ascii", "replace")
        )
        cursor = offset + 16 + version_length
        _flags, stream_count = struct.unpack_from("<HH", pe.data, cursor)
        cursor += 4
        streams = []
        for _ in range(min(stream_count, 16)):
            stream_offset, stream_size = struct.unpack_from("<II", pe.data, cursor)
            cursor += 8
            end = pe.data.find(b"\x00", cursor, cursor + 32)
            if end < 0:
                break
            name = pe.data[cursor:end].decode("ascii", "replace")
            cursor += ((end - cursor) + 4) & ~3
            streams.append({"name": name, "offset": stream_offset, "size": stream_size})
    except struct.error:
        return None
    return {
        "runtime": f"{runtime_major}.{runtime_minor}",
        "version": version,
        "metadata_size": metadata_size,
        "flags": flags,
        "streams": streams,
    }


def detect(pe: PE | None, data: bytes) -> list[Finding]:
    """Name the file format and any packer or protector that is visible."""
    findings: list[Finding] = []
    section_names = [s.name for s in pe.sections] if pe else []
    lowered = {name.lower() for name in section_names}

    def starts(prefix: str) -> bool:
        return any(name.startswith(prefix) for name in lowered)

    # -- protectors and packers -------------------------------------------
    if starts("upx") or _has(data, b"UPX!") or _has(data, b"This file is packed with the UPX"):
        findings.append(
            Finding(
                "packer",
                "UPX",
                "certain",
                "UPX section names or marker found.",
                "Try `upx -d <file>` first; if the header is modified, unpack by hand.",
            )
        )
    if starts(".themida") or starts(".winlice") or _has(data, b".themida"):
        findings.append(
            Finding(
                "packer",
                "Themida / WinLicense",
                "likely",
                "Themida section names found. Code is virtualized and encrypted.",
                "Static unpacking is not possible. Trace at run time (x64dbg + Scylla) to dump.",
            )
        )
    if starts(".vmp") or _has(data, b".vmp0") or _has(data, b"VMProtect"):
        findings.append(
            Finding(
                "packer",
                "VMProtect",
                "likely",
                "VMProtect sections or marker found.",
                "Protected code runs in a virtual machine. Dump at run time, then repair imports.",
            )
        )
    if starts(".aspack") or starts(".adata") or _has(data, b"ASPack"):
        findings.append(
            Finding("packer", "ASPack", "likely", "ASPack section names found.", "Use a generic PE unpacker or dump at run time.")
        )
    if starts(".mpress") or _has(data, b"MPRESS"):
        findings.append(
            Finding("packer", "MPRESS", "likely", "MPRESS sections found.", "Dump at run time, then rebuild the import table.")
        )
    if starts(".enigma") or _has(data, b"Enigma protector"):
        findings.append(
            Finding("packer", "Enigma Protector", "likely", "Enigma sections found.", "Protected; dump at run time and repair imports.")
        )
    if starts(".petite") or _has(data, b"petite"):
        findings.append(
            Finding("packer", "Petite", "possible", "Petite marker found.", "Unpack with a generic PE unpacker.")
        )

    # -- high entropy sections --------------------------------------------
    if pe:
        for section in pe.sections:
            if section.raw_size >= 8192 and section.entropy >= 7.2 and not section.name.startswith(".rsrc"):
                findings.append(
                    Finding(
                        "anomaly",
                        f"High entropy in {section.name}",
                        "likely",
                        f"Entropy {section.entropy:.2f}/8.0 over {human_size(section.raw_size)} "
                        "means compressed or encrypted content.",
                        "Packed or encrypted data. Look for a stub that decompresses it at run time.",
                    )
                )
                break

    # -- installers --------------------------------------------------------
    if _has(data, b"NullsoftInst"):
        findings.append(
            Finding(
                "format",
                "NSIS installer",
                "certain",
                "NSIS header string found.",
                "Extract with 7-Zip (`7z x file.exe`) or nsisunpack; the payload is LZMA/bzip2.",
            )
        )
    if _has(data, b"Inno Setup Setup Data") or _has(data, b"Inno Setup"):
        findings.append(
            Finding(
                "format",
                "Inno Setup installer",
                "likely",
                "Inno Setup marker found.",
                "Extract with `innoextract` (cross-platform, no install needed).",
            )
        )
    if _has(data, b"InstallShield"):
        findings.append(
            Finding("format", "InstallShield installer", "possible", "InstallShield marker found.", "Extract with 7-Zip or `unshield` for CAB payloads.")
        )

    # -- frameworks --------------------------------------------------------
    has_clr_header = bool(pe and pe.data_dirs[14][1])
    imports_mscoree = bool(pe and any(m.name.lower() == "mscoree.dll" for m in pe.imports))
    if has_clr_header or imports_mscoree:
        info = dotnet_info(pe) if pe else None
        detail = ".NET assembly"
        if info:
            detail += f" (runtime {info['version']}, metadata streams: " + ", ".join(
                s["name"] for s in info["streams"]
            ) + ")"
        elif has_clr_header:
            detail += " (CLR header present, metadata not read)"
        findings.append(
            Finding(
                "format",
                ".NET assembly",
                "certain",
                detail,
                "Open with ILSpy or dnSpy: File > Open > Save code. IL is close to the original C#.",
            )
        )

    if find_pyinstaller(data) is not None:
        findings.append(
            Finding(
                "format",
                "PyInstaller bundle",
                "certain",
                "PyInstaller CArchive cookie found in the overlay.",
                "Extracted with this tool. Bytecode still needs a decompiler (pycdc, decompyle3).",
            )
        )

    if _has(data, b"app.asar") or _has(data, b"chrome_100_percent.pak") or find_asar(data) is not None:
        findings.append(
            Finding(
                "format",
                "Electron application",
                "likely",
                "Electron/asar markers found.",
                "app.asar is extracted when present. The JavaScript is readable; native modules are not.",
            )
        )

    if _has(data, b"Go build ID:") or _has(data, b"Go buildinf:") or _has(data, b"go1."):
        findings.append(
            Finding(
                "format",
                "Go binary",
                "likely",
                "Go build markers found.",
                "Use `go tool nm` / `go tool objdump`, or Ghidra with the Go plugin.",
            )
        )

    if _has(data, b"rustc/") or _has(data, b"/rustc/") or _has(data, b"cargo/registry"):
        findings.append(
            Finding(
                "format",
                "Rust binary",
                "likely",
                "Rust compiler paths found in the strings.",
                "Symbols are often present: use `nm` or Ghidra.",
            )
        )

    if _has(data, b"Embarcadero") or _has(data, b"Borland") or _has(data, b"SOFTWARE\\Borland"):
        findings.append(
            Finding(
                "format",
                "Delphi / C++ Builder",
                "likely",
                "Delphi runtime marker found.",
                "Use IDR (Interactive Delphi Reconstructor) for form and class recovery.",
            )
        )

    if _has(data, b"Microsoft Visual C++") or _has(data, b"MSVCP") or _has(data, b"VCRUNTIME"):
        findings.append(
            Finding("format", "MSVC C/C++", "likely", "Visual C++ runtime names found.", "Use Ghidra or IDA with the PDB search.")
        )

    if _has(data, b"Py_Initialize") or _has(data, b"python3") or _has(data, b"python31"):
        if not find_pyinstaller(data):
            findings.append(
                Finding("format", "Embedded Python", "possible", "Python runtime strings found.", "Look for a _MEIPASS folder or an embedded zip.")
            )

    return findings


def find_asar(data: bytes) -> int | None:
    """Return the offset of an asar header embedded in the file."""
    position = 0
    while True:
        position = data.find(b'{"files"', position)
        if position < 0:
            return None
        start = position - 12
        if start >= 0:
            first, header_size = struct.unpack_from("<II", data, start)
            if first == 4 and 8 < header_size < 64 * 1024 * 1024 and start + 8 + header_size <= len(data):
                return start
        position += 1


def extract_asar(data: bytes, start: int, outdir: Path) -> list[dict]:
    """Extract every file inside an asar bundle."""
    written: list[dict] = []
    first, header_size = struct.unpack_from("<II", data, start)
    if first != 4:
        return written
    raw = data[start + 8 : start + 8 + header_size]
    text = raw[4:].decode("utf-8", "ignore") if len(raw) > 4 else ""
    try:
        header, _end = json.JSONDecoder().raw_decode(text)
    except ValueError:
        return written

    base = start + 8 + header_size
    target = outdir / "asar"
    budget = Budget()

    def walk(node: dict, path: Path, depth: int) -> None:
        if depth > 32 or len(written) >= 5000:
            return
        files = node.get("files")
        if not isinstance(files, dict):
            return
        for name, child in files.items():
            if not isinstance(child, dict):
                continue
            if "files" in child:
                folder = safe_join(path, name)
                if folder is not None:
                    walk(child, folder, depth + 1)
                continue
            if child.get("unpacked"):
                continue
            try:
                offset = int(child.get("offset", 0))
                size = int(child.get("size", 0))
            except (TypeError, ValueError):
                continue
            if offset < 0 or size < 0 or base + offset + size > len(data):
                continue
            if not budget.take(size, 0):
                continue
            destination = safe_join(path, name)
            if destination is None:
                continue
            blob = data[base + offset : base + offset + size]
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(blob)
            written.append({"path": str(destination), "bytes": len(blob), "note": "asar entry"})

    try:
        walk(header, target, 0)
    except (OSError, ValueError):
        pass
    return written


def pyc_magic(version: int) -> bytes:
    """Return the 4 magic bytes for a Python version, or b'' when unknown."""
    major = version >> 16
    minor = (version >> 8) & 0xFF
    if sys.version_info[:2] == (major, minor):
        import importlib.util

        return importlib.util.MAGIC_NUMBER
    value = PYC_MAGIC.get((major, minor))
    if value is None:
        return b""
    return value.to_bytes(2, "little") + b"\r\n"


def pyc_version(magic: bytes) -> str:
    """Name the Python version that a 4-byte pyc magic belongs to."""
    if len(magic) < 2:
        return "unknown"
    value = struct.unpack_from("<H", magic, 0)[0]
    for (major, minor), known in PYC_MAGIC.items():
        if known == value:
            return f"{major}.{minor}"
    return f"magic {value}"


def pyc_header(version: int) -> bytes:
    """Build a 16-byte .pyc header (magic, flags, mtime, size) or b''."""
    magic = pyc_magic(version)
    return magic + b"\x00" * 12 if magic else b""


def _pyc_header(version: int) -> bytes:
    return pyc_header(version)


def _python_version(packed: int) -> tuple[int, int]:
    """PyInstaller 6 stores 314 for 3.14; older builds store a packed int."""
    if packed >= 100:
        return packed // 100, packed % 100
    return packed >> 16, (packed >> 8) & 0xFF


def extract_pyinstaller(
    data: bytes, start: int, cookie: int, outdir: Path
) -> tuple[list[dict], dict]:
    """Extract a PyInstaller CArchive. Returns (files, archive info)."""
    written: list[dict] = []
    package_length, toc_offset, toc_length, py_version, py_lib = struct.unpack_from(
        "!IIII64s", data, cookie + 8
    )
    major, minor = _python_version(py_version)
    info = {
        "package_size": package_length,
        "python_version": f"{major}.{minor}",
        "python_library": py_lib.split(b"\x00")[0].decode("utf-8", "replace"),
        "entries": 0,
    }
    target = outdir / "pyinstaller"
    target.mkdir(parents=True, exist_ok=True)
    header = _pyc_header((major << 16) | (minor << 8))
    info["pyc_magic"] = header[:4].hex()
    info["pyc_version"] = pyc_version(header[:4]) if header else f"{major}.{minor}"
    if not header:
        info["pyc_note"] = (
            f"No known .pyc magic for Python {major}.{minor}; the .pyc files have no header."
        )

    cursor = start + toc_offset
    end = min(cursor + toc_length, len(data))
    count = 0
    while cursor + 18 <= end:
        entry_length, offset, compressed, uncompressed, compressed_flag, type_byte = struct.unpack_from(
            "!IIIIBc", data, cursor
        )
        if entry_length < 18 or cursor + entry_length > len(data):
            break
        name = data[cursor + 18 : cursor + entry_length].rstrip(b"\x00").decode("utf-8", "replace")
        cursor += entry_length
        count += 1
        blob = data[start + offset : start + offset + compressed]
        if compressed_flag:
            try:
                blob = zlib.decompress(blob)
            except zlib.error:
                pass
        type_text = type_byte.decode("latin-1", "replace")
        if type_text == "o" or not name or compressed == 0:
            continue  # option marker such as pyi-contents-directory
        extension, label = PYI_TYPES.get(type_text, (".bin", f"type {type_text}"))
        if type_text == "b" and Path(name).suffix:
            extension = Path(name).suffix

        if extension == ".pyc" and header and blob[:4] not in (header[:4], b"\x00\x00\x00\x00"):
            payload = header + blob
        else:
            payload = blob

        directory = target / sanitize(Path(name).parent.as_posix() if "/" in name else "", "root")
        directory.mkdir(parents=True, exist_ok=True)
        file_name = Path(name).name
        if not file_name.lower().endswith(extension):
            file_name += extension
        path = directory / sanitize(file_name)
        path.write_bytes(payload)
        written.append({"path": str(path), "bytes": len(payload), "note": label})

        if extension == ".pyz":
            written.extend(_extract_pyz(payload, target / "pyz_modules", header))

    info["entries"] = count
    return written, info


def _extract_pyz(blob: bytes, folder: Path, header: bytes) -> list[dict]:
    """Extract modules from a PYZ archive (PyInstaller's zlib container).

    Layout: 'PYZ\\0', pyc magic (4), TOC offset (4, big endian), 5 unused bytes,
    then zlib-compressed marshalled code objects, then a marshalled TOC list of
    ``(name, (typecode, offset, length))``.
    """
    written: list[dict] = []
    if blob[:4] != b"PYZ\x00" or len(blob) < 17:
        return _extract_zip(blob, folder)
    magic = blob[4:8]
    toc_offset = struct.unpack_from("!I", blob, 8)[0]
    if not 0 < toc_offset < len(blob):
        return written
    try:
        table = marshal.loads(blob[toc_offset:])
    except (ValueError, EOFError, TypeError):
        return written
    if not isinstance(table, (list, tuple)):
        return written

    pyc_magic = header[:4] if header else magic
    for item in table:
        try:
            name = item[0]
            _typecode, offset, length = item[1][0], item[1][1], item[1][2]
        except (IndexError, TypeError):
            continue
        if not isinstance(name, str) or not length:
            continue
        payload = blob[offset : offset + length]
        try:
            payload = zlib.decompress(payload)
        except zlib.error:
            pass
        destination = folder.joinpath(*[sanitize(part) for part in name.split(".")])
        destination = destination.with_suffix(".pyc")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(pyc_magic + b"\x00" * 12 + payload)
        written.append({"path": str(destination), "bytes": destination.stat().st_size, "note": "PYZ module"})
    return written


def _extract_zip(blob: bytes, folder: Path) -> list[dict]:
    written: list[dict] = []
    budget = Budget()
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            for member in archive.infolist()[:5000]:
                if member.is_dir():
                    continue
                safe = sanitize(Path(member.filename).name)
                if not safe or not budget.take(member.file_size, len(blob)):
                    continue
                destination = safe_join(folder, safe)
                if destination is None:
                    continue
                folder.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(archive.read(member))
                written.append(
                    {"path": str(destination), "bytes": destination.stat().st_size, "note": "zip entry"}
                )
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError):
        pass
    return written


GO_BUILDINFO = b"\xff Go buildinf:"
GO_MODINFO = "\xff Go modinfo"
GO_HEADER_SIZE = 32
RUST_CRATE = re.compile(rb"cargo/registry/src/[^/\x00]+/([A-Za-z0-9_.+-]+?)-(\d[A-Za-z0-9_.+-]*)/")
RUST_VERSION = re.compile(rb"rustc(?:\s+version)?[- ](\d+\.\d+\.\d+)")


def _go_varint(data: bytes, offset: int) -> tuple[int, int]:
    """Decode an unsigned LEB128 value. Returns (value, bytes used)."""
    value = 0
    shift = 0
    for index in range(10):
        if offset + index >= len(data):
            return 0, 0
        byte = data[offset + index]
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, index + 1
        shift += 7
    return 0, 0


def _go_inline_string(data: bytes, offset: int) -> tuple[str, int]:
    """Read the varint-length-prefixed string that Go 1.18+ stores inline."""
    length, used = _go_varint(data, offset)
    if not used or length <= 0 or offset + used + length > len(data):
        return "", offset
    text = data[offset + used : offset + used + length].decode("utf-8", "replace")
    return text, offset + used + length


def _go_pointer_string(
    pe: PE, data: bytes, address: int, pointer_size: int, order: str
) -> str:
    """Read a Go string header at a virtual address (Go 1.17 and older)."""
    position = pe.rva_to_offset(address - pe.image_base)
    if position is None or position + pointer_size * 2 > len(data):
        return ""
    fmt = "Q" if pointer_size == 8 else "I"
    data_address = struct.unpack_from(order + fmt, data, position)[0]
    length = struct.unpack_from(order + fmt, data, position + pointer_size)[0]
    if length <= 0 or length > 8 * 1024 * 1024:
        return ""
    start = pe.rva_to_offset(data_address - pe.image_base)
    if start is None or start + length > len(data):
        return ""
    return data[start : start + length].decode("utf-8", "replace")


def _parse_modinfo(text: str) -> dict:
    info: dict = {"path": "", "module": "", "module_version": "", "deps": []}
    if text.startswith(GO_MODINFO):
        text = text[len(GO_MODINFO) :]
    for line in text.splitlines()[:5000]:
        parts = line.split("\t")
        if not parts or not parts[0]:
            continue
        if parts[0] == "path" and len(parts) > 1:
            info["path"] = parts[1]
        elif parts[0] == "mod" and len(parts) > 1:
            info["module"] = parts[1]
            info["module_version"] = parts[2] if len(parts) > 2 else ""
        elif parts[0] == "dep" and len(parts) > 1:
            info["deps"].append(parts[1] + ((" " + parts[2]) if len(parts) > 2 else ""))
    info["deps"] = info["deps"][:500]
    return info


def go_info(pe: PE | None, data: bytes) -> dict | None:
    """Read the Go build info blob (version, module path, dependencies).

    Header (32 bytes): magic(14), pointer size, flags, two pointers.
    Flag 0x2 means the two strings sit inline after the header, each with a
    varint length. Flag 0x1 means big-endian pointers.
    """
    magic = data.find(GO_BUILDINFO)
    if magic < 0 or magic + GO_HEADER_SIZE > len(data):
        return None
    pointer_size = 8 if data[magic + 14] == 8 else 4
    flags = data[magic + 15]
    version = ""
    modinfo = ""
    if flags & 0x2:
        version, cursor = _go_inline_string(data, magic + GO_HEADER_SIZE)
        modinfo, _ = _go_inline_string(data, cursor)
    elif pe is not None:
        order = ">" if flags & 0x1 else "<"
        fmt = "Q" if pointer_size == 8 else "I"
        version_address = struct.unpack_from(order + fmt, data, magic + 16)[0]
        module_address = struct.unpack_from(order + fmt, data, magic + 16 + pointer_size)[0]
        version = _go_pointer_string(pe, data, version_address, pointer_size, order)
        modinfo = _go_pointer_string(pe, data, module_address, pointer_size, order)

    if len(modinfo) >= 33 and modinfo[-17] == "\n":
        modinfo = modinfo[16:-16]  # strip the cmd/go sentinels

    info: dict = {
        "version": version.strip("\x00"),
        "path": "",
        "module": "",
        "module_version": "",
        "deps": [],
    }
    info.update(_parse_modinfo(modinfo))
    if not info["version"]:
        match = re.search(rb"go1\.[0-9]+(?:\.[0-9]+)?", data[magic : magic + 512])
        if match:
            info["version"] = match.group(0).decode("ascii", "replace")
    if not info["path"]:
        match = re.search(rb"\npath\t([^\n\x00]{1,200})", data)
        if match:
            info["path"] = match.group(1).decode("utf-8", "replace")
    return info


def rust_info(data: bytes) -> dict | None:
    """Collect crate names and the rustc version from the strings."""
    crates: dict[str, str] = {}
    for match in RUST_CRATE.finditer(data):
        name = match.group(1).decode("ascii", "replace")
        version = match.group(2).decode("ascii", "replace")
        crates.setdefault(name, version)
        if len(crates) >= 500:
            break
    version = ""
    match = RUST_VERSION.search(data[: 4 * 1024 * 1024])
    if match:
        version = match.group(1).decode("ascii", "replace")
    if not crates and not version and b"rustc/" not in data[: 8 * 1024 * 1024]:
        return None
    return {
        "rustc": version,
        "crates": [{"name": name, "version": value} for name, value in sorted(crates.items())],
    }
