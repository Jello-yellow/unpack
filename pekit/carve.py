"""Find and open archives that are embedded in a file.

The input is untrusted, so every write goes through a size budget and a name
check. Formats that Python cannot open (7z, RAR, CAB) are reported with the
command that opens them.
"""

from __future__ import annotations

import bz2
import io
import lzma
import struct
import zipfile
import zlib
from pathlib import Path

from .util import Budget, human_size, safe_join, sanitize

MAX_FILES = 2000
MAX_HITS = 16
MAX_NESTED_READ = 64 * 1024 * 1024

# (kind, signature, note for formats we cannot open ourselves)
SIGNATURES = [
    ("zip", b"PK\x03\x04", ""),
    ("gzip", b"\x1f\x8b\x08", ""),
    ("bzip2", b"BZh", ""),
    ("xz", b"\xfd7zXZ\x00", ""),
    ("7z", b"7z\xbc\xaf\x27\x1c", "7-Zip archive: run `7z x` on the carved slice."),
    ("rar", b"Rar!\x1a\x07", "RAR archive: run `7z x` or `unrar x` on the carved slice."),
    ("cab", b"MSCF", "Windows cabinet: run `expand <file> -F:* <folder>`."),
]


def _plausible(kind: str, region: bytes, position: int) -> bool:
    if kind == "bzip2":
        return position + 3 < len(region) and 0x31 <= region[position + 3] <= 0x39
    return True


def _inflate(kind: str, blob: bytes, budget: Budget) -> bytes | None:
    """Decompress gzip/zlib/bzip2/xz data, or return None."""
    limit = min(budget.remaining(), 256 * 1024 * 1024)
    if limit <= 0:
        return None
    try:
        if kind == "gzip":
            engine = zlib.decompressobj(31)
        elif kind == "zlib":
            engine = zlib.decompressobj()
        elif kind == "bzip2":
            engine = bz2.BZ2Decompressor()
        elif kind == "xz":
            engine = lzma.LZMADecompressor(format=lzma.FORMAT_AUTO)
        else:
            return None

        out = bytearray()
        pending = blob
        for _ in range(4096):
            piece = engine.decompress(pending, 1 << 20)
            out.extend(piece)
            if len(out) > limit:
                return None
            if engine.eof:
                return bytes(out)
            if kind in ("gzip", "zlib"):
                pending = engine.unconsumed_tail
            else:
                if getattr(engine, "needs_input", False):
                    break
                pending = b""
            if not pending:
                break
        if out and kind in ("bzip2", "xz"):
            return bytes(out)
        return None
    except (OSError, EOFError, ValueError, zlib.error, lzma.LZMAError):
        return None


def _extract_zip(blob: bytes, target: Path, budget: Budget, note: str) -> list[dict]:
    written: list[dict] = []
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            for info in archive.infolist()[:MAX_FILES]:
                if info.is_dir() or info.file_size < 0:
                    continue
                destination = safe_join(target, *Path(info.filename.replace("\\", "/")).parts)
                if destination is None:
                    continue
                if not budget.take(info.file_size, len(blob)):
                    continue
                try:
                    data = archive.read(info)
                except (RuntimeError, zipfile.BadZipFile, OSError):
                    continue
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data)
                written.append(
                    {"path": str(destination), "bytes": len(data), "note": note or "zip entry"}
                )
                if len(written) >= MAX_FILES:
                    break
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
        pass
    return written


def _extract_stream(kind: str, blob: bytes, target: Path, budget: Budget) -> list[dict]:
    data = _inflate(kind, blob, budget)
    if data is None or not budget.take(len(data), len(blob)):
        return []
    target.mkdir(parents=True, exist_ok=True)
    path = target / f"content_{kind}.bin"
    path.write_bytes(data)
    return [{"path": str(path), "bytes": len(data), "note": f"{kind} stream ({human_size(len(data))})"}]


def find_embedded_pe(data: bytes, start: int = 0) -> list[int]:
    """Return offsets of PE images that start after `start`."""
    offsets: list[int] = []
    position = max(0, start)
    while len(offsets) < 32:
        position = data.find(b"MZ", position)
        if position < 0:
            break
        if position + 0x40 <= len(data):
            lfanew = struct.unpack_from("<I", data, position + 0x3C)[0]
            header = position + lfanew
            if (
                0 < lfanew < 0x1000
                and header + 24 <= len(data)
                and data[header : header + 4] == b"PE\x00\x00"
                and position != 0
            ):
                offsets.append(position)
        position += 1
    return offsets


def carve_blob(
    data: bytes,
    outdir: Path,
    start: int = 0,
    depth: int = 0,
    budget: Budget | None = None,
    max_depth: int = 2,
    skip: set[str] | None = None,
) -> dict:
    """Look for archives in `data[start:]`, write what can be opened.

    Returns {"files": [...], "found": [...], "embedded": [...]}.
    """
    budget = budget or Budget()
    region = data[start:]
    skip = skip or set()
    result: dict = {"files": [], "found": [], "embedded": []}
    if not region:
        return result

    for kind, signature, advice in SIGNATURES:
        if kind in skip:
            continue
        position = 0
        hits = 0
        while hits < MAX_HITS:
            position = region.find(signature, position)
            if position < 0:
                break
            here = position
            position += 1
            if not _plausible(kind, region, here):
                continue
            hits += 1
            absolute = start + here
            label = f"{kind}_at_0x{absolute:x}"
            target = outdir / sanitize(label)

            if kind == "zip":
                written = _extract_zip(region[here:], target, budget, "zip entry")
            elif kind in ("gzip", "bzip2", "xz"):
                written = _extract_stream(kind, region[here:], target, budget)
            else:
                # Keep a slice so the user can open it with an external tool.
                if not budget.take(min(len(region) - here, 32 * 1024 * 1024), 0):
                    continue
                target.mkdir(parents=True, exist_ok=True)
                path = target / f"{kind}.bin"
                path.write_bytes(region[here : here + 32 * 1024 * 1024])
                written = [
                    {"path": str(path), "bytes": path.stat().st_size, "note": advice or kind}
                ]

            if written:
                result["files"].extend(written)
                result["found"].append(
                    {
                        "kind": kind,
                        "offset": absolute,
                        "files": len(written),
                        "note": advice or f"{len(written)} file(s)",
                    }
                )
                if depth < max_depth:
                    result["files"].extend(_recurse(written, budget, depth, max_depth))

    for offset in find_embedded_pe(data, start):
        path = safe_join(outdir, f"embedded_0x{offset:x}.bin")
        if path is None or not budget.take(min(len(data) - offset, MAX_NESTED_READ), 0):
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data[offset:])
        entry = {"path": str(path), "bytes": path.stat().st_size, "note": "embedded PE image"}
        result["files"].append(entry)
        result["embedded"].append({"offset": offset, "path": str(path), "bytes": path.stat().st_size})

    return result


def _recurse(written: list[dict], budget: Budget, depth: int, max_depth: int) -> list[dict]:
    """Look inside files that were just written, one level down."""
    extra: list[dict] = []
    for entry in written:
        path = Path(entry["path"])
        try:
            if not path.is_file() or path.stat().st_size > MAX_NESTED_READ:
                continue
            blob = path.read_bytes()
        except OSError:
            continue
        if not any(signature in blob for _kind, signature, _advice in SIGNATURES):
            continue
        nested = carve_blob(
            blob,
            path.parent / (path.stem + "_carved"),
            depth=depth + 1,
            budget=budget,
            max_depth=max_depth,
        )
        extra.extend(nested["files"])
        if len(extra) > MAX_FILES:
            break
    return extra
