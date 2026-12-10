"""Read the payload of an NSIS (Nullsoft) installer with the standard library.

An NSIS installer is a PE file with an overlay made of three parts:

* a 28-byte ``firstheader`` (flags, signature, header size, total size),
* a compressed header block that lists every script entry and every string,
* a data block that holds the compressed contents of the files.

The header block is either compressed on its own (default) or part of one
stream that also holds the data (``/COMPRESSWHOLE``).  The stream and the data
chunks use zlib, bzip2 or LZMA.  Python can read all three, so this module
needs no helper tool and never runs the installer.

The entry that extracts a file holds two useful numbers: the string id of the
file name and the offset of the data chunk.  String ids count wide characters
(2 bytes each) in a wide installer and bytes in an old ANSI one.  Rather than
depending on the opcode number, which changes with the NSIS build options,
this module scores every entry type and keeps the one that points at real
names and real chunks.
"""

from __future__ import annotations

import bz2
import lzma
import re
import struct
import zlib
from collections import Counter
from pathlib import Path


MAGIC = b"NullsoftInst"
SIG = 0xDEADBEEF
FIRSTHEADER_SIZE = 28
ENTRY_SIZE = 28

MAX_FILES = 5000
MAX_TOTAL = 512 * 1024 * 1024

FLAG_NAMES = {
    0x01: "uninstaller",
    0x02: "silent",
    0x04: "no CRC",
    0x08: "force CRC",
}

# Index of the fixed variables, see Source/exehead/util.c in NSIS.
VARIABLE_NAMES = {
    21: "$INSTDIR",
    22: "$OUTDIR",
    23: "$EXEDIR",
    24: "$LANGUAGE",
    25: "$TEMP",
    26: "$PLUGINSDIR",
    27: "$EXEPATH",
    29: "$HWNDPARENT",
}

VERSION_PATTERN = re.compile(rb"Nullsoft Install System v([0-9][0-9A-Za-z.\-]{0,20})")

_BAD_CHARS = re.compile(r"[^A-Za-z0-9._+-]+")
_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}


def _u16(data: bytes, offset: int, default: int = 0) -> int:
    if offset < 0 or offset + 2 > len(data):
        return default
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int, default: int = 0) -> int:
    if offset < 0 or offset + 4 > len(data):
        return default
    return struct.unpack_from("<I", data, offset)[0]


def _pointer_size(data: bytes) -> int:
    """Pointer size of the target stub, taken from the PE machine field."""
    if data[:2] != b"MZ":
        return 4
    header = _u32(data, 0x3C)
    machine = _u16(data, header + 4)
    return 8 if machine in (0x8664, 0xAA64, 0x0200) else 4


def _sniff(blob: bytes) -> str:
    """Guess the compressor from the first bytes of a stream."""
    if blob[:3] == b"BZh":
        return "bzip2"
    if len(blob) > 1 and blob[0] == 0x78 and ((blob[0] << 8) | blob[1]) % 31 == 0:
        return "zlib"
    return "lzma"


def _decompress(blob: bytes, limit: int = MAX_TOTAL) -> tuple[bytes, str]:
    """Decompress zlib, bzip2 or LZMA data. Returns (bytes, compressor name)."""
    kind = _sniff(blob)
    if kind == "zlib":
        try:
            engine = zlib.decompressobj()
            return engine.decompress(blob, limit), kind
        except zlib.error:
            pass
        # Old NSIS zlib builds store raw deflate data without the wrapper.
        try:
            engine = zlib.decompressobj(-15)
            out = engine.decompress(blob, limit)
            if out:
                return out, "deflate"
        except zlib.error:
            pass
    elif kind == "bzip2":
        try:
            return bz2.BZ2Decompressor().decompress(blob, max_length=limit), kind
        except (OSError, ValueError):
            pass
    else:
        prop = blob[0] if blob else 0
        if prop < 9 * 5 * 5 and len(blob) >= 5:
            lc = prop % 9
            rest = prop // 9
            lp = rest % 5
            pb = rest // 5
            dictionary = _u32(blob, 1)
            if 4096 <= dictionary <= 1 << 30:
                filters = [
                    {
                        "id": lzma.FILTER_LZMA1,
                        "dict_size": dictionary,
                        "lc": lc,
                        "lp": lp,
                        "pb": pb,
                    }
                ]
                try:
                    engine = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
                    return engine.decompress(blob[5:], max_length=limit), kind
                except (lzma.LZMAError, ValueError, EOFError):
                    pass
    # Last resort: raw deflate, used by the zlib stub of old NSIS versions.
    try:
        engine = zlib.decompressobj(-15)
        out = engine.decompress(blob, limit)
        if out:
            return out, "deflate"
    except zlib.error:
        pass
    raise ValueError("unknown or damaged compression stream")


def _find_firstheader(data: bytes) -> int | None:
    """Return the offset of the firstheader, or None."""
    position = 0
    while True:
        position = data.find(MAGIC, position)
        if position < 0:
            return None
        start = position - 8
        if start >= 0:
            flags, signature = struct.unpack_from("<II", data, start)
            header_size = _u32(data, start + 20)
            total_size = _u32(data, start + 24)
            if (
                signature == SIG
                and flags & 0xFFFFFFF0 == 0
                and 0 < header_size < 64 * 1024 * 1024
                and FIRSTHEADER_SIZE < total_size <= len(data) - start + 16
            ):
                return start
        position += 1


def _load(data: bytes, want_data: bool) -> dict:
    """Read the header block and, if asked, the data block."""
    start = _find_firstheader(data)
    if start is None:
        raise ValueError("no NSIS firstheader found")
    flags = _u32(data, start)
    header_size = _u32(data, start + 20)
    body = start + FIRSTHEADER_SIZE
    first = _u32(data, body)
    header = b""
    datablock = b""
    mode = "unknown"
    compressor = "none"

    if first & 0x80000000:
        size = first & 0x7FFFFFFF
        if 4 <= size <= len(data) - body - 4:
            try:
                out, compressor = _decompress(data[body + 4 : body + 4 + size], header_size)
            except ValueError:
                out = b""
            if len(out) == header_size:
                header = out
                mode = "separate"
                data_start = body + 4 + size
                datablock = data[data_start:] if want_data else b""
    elif 0 < first == header_size and body + 4 + first <= len(data):
        # Uncompressed build: the header follows a plain length field.
        header = data[body + 4 : body + 4 + first]
        mode = "stored"
        datablock = data[body + 4 + first :] if want_data else b""

    if not header:
        # One stream for header and data (/COMPRESSWHOLE).
        limit = MAX_TOTAL if want_data else header_size + 4 + 1024
        try:
            out, compressor = _decompress(data[body:], limit)
        except ValueError:
            out = b""
        if len(out) >= 4 and _u32(out, 0) == header_size and len(out) >= 4 + header_size:
            header = out[4 : 4 + header_size]
            datablock = out[4 + header_size :] if want_data else b""
            mode = "whole"
        elif len(out) >= header_size:
            header = out[:header_size]
            datablock = out[header_size:] if want_data else b""
            mode = "whole-raw"
        elif out:
            header = out
            mode = "partial"

    if not header:
        raise ValueError("NSIS header block could not be decompressed")

    return {
        "start": start,
        "flags": flags,
        "header_size": header_size,
        "body": body,
        "header": header,
        "data": datablock,
        "mode": mode,
        "compressor": compressor,
    }


def _block_table(header: bytes, pointer: int) -> list[tuple[int, int]]:
    """The block list at the top of the header: offset and count pairs."""
    step = pointer + 4
    reader = "<Q" if pointer == 8 else "<I"
    blocks: list[tuple[int, int]] = []
    for index in range(8):
        position = 4 + index * step
        if position + step > len(header):
            break
        offset = struct.unpack_from(reader, header, position)[0]
        count = _u32(header, position + pointer)
        blocks.append((offset, count))
    return blocks


def _entry_block(header: bytes, blocks: list[tuple[int, int]]) -> tuple[int, int]:
    """Offset and count of the script entries: block 2 (after pages, sections)."""
    if len(blocks) < 4:
        return 0, 0
    offset, count = blocks[2]
    if offset + count * ENTRY_SIZE > len(header):
        count = max(0, (len(header) - offset) // ENTRY_SIZE)
    return offset, count


def _string_block(header: bytes, blocks: list[tuple[int, int]]) -> bytes:
    """The string table: block 3 up to the start of block 4."""
    if len(blocks) < 4:
        return b""
    offset = blocks[3][0]
    end = blocks[4][0] if len(blocks) > 4 else 0
    if not 0 <= offset < len(header):
        return b""
    if not offset < end <= len(header):
        end = len(header)
    return header[offset:end]


def _is_wide(strings: bytes) -> bool:
    sample = strings[:64]
    if sample[:2] == b"\x00\x00":
        return True
    pairs = sample[1::2]
    return bool(pairs) and pairs.count(0) > len(pairs) * 0.7


def _read_string(strings: bytes, index: int, wide: bool) -> str:
    """Read one entry of the string table by its id (char or byte offset)."""
    offset = index * 2 if wide else index
    if offset < 0 or offset >= len(strings):
        return ""
    if wide:
        end = offset
        while end + 1 < len(strings) and strings[end : end + 2] != b"\x00\x00":
            end += 2
        try:
            return strings[offset:end].decode("utf-16-le", "replace")
        except UnicodeDecodeError:
            return ""
    end = strings.find(b"\x00", offset)
    if end < 0:
        end = min(offset + 512, len(strings))
    return strings[offset:end].decode("latin-1", "replace")


def _resolve_codes(text: str, wide: bool) -> str:
    """Replace NSIS escape codes with the variable name or a placeholder.

    A code is one marker char plus the encoded value: one wide char (two
    bytes) in a wide installer, two chars in an old ANSI one.  The value uses
    DECODE_SHORT from NSIS: seven bits of each byte, high byte first.
    """
    result: list[str] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\x04" and index + 1 < len(text):
            result.append(text[index + 1])
            index += 2
        elif char in ("\x02", "\x03"):
            if wide:
                if index + 1 >= len(text):
                    break
                packed = ord(text[index + 1])
                value = (((packed >> 8) & 0x7F) << 7) | (packed & 0x7F)
                step = 2
            else:
                if index + 2 >= len(text):
                    break
                value = ((ord(text[index + 2]) & 0x7F) << 7) | (ord(text[index + 1]) & 0x7F)
                step = 3
            if char == "\x03":
                result.append(VARIABLE_NAMES.get(value, f"$VAR{value}"))
            else:
                result.append(f"$SHELL{value}")
            index += step
        else:
            result.append(char)
            index += 1
    return "".join(result)


def _looks_like_name(name: str) -> bool:
    """True for text that can be a file path, not a fragment or a message."""
    if not 3 <= len(name) <= 260:
        return False
    if name[0] in ".\\/:":
        return False
    if any(char.isspace() for char in name):
        return False
    if any(ord(char) < 32 for char in name):
        return False
    if sum(char.isalnum() for char in name) < 3:
        return False
    return any(mark in name for mark in (".", "\\", "/"))


def _chunk(datablock: bytes, offset: int) -> bytes | None:
    """Read one data chunk: 4-byte length, high bit set when compressed."""
    if offset < 0 or offset + 4 > len(datablock):
        return None
    raw = _u32(datablock, offset)
    size = raw & 0x7FFFFFFF
    if size == 0 or offset + 4 + size > len(datablock):
        return None
    blob = datablock[offset + 4 : offset + 4 + size]
    if raw & 0x80000000:
        try:
            out, _kind = _decompress(blob)
            return out
        except ValueError:
            return None
    return blob


def _entries(header: bytes, offset: int, count: int):
    for index in range(count):
        position = offset + index * ENTRY_SIZE
        if position + ENTRY_SIZE > len(header):
            return
        which = _u32(header, position)
        offsets = struct.unpack_from("<6i", header, position + 4)
        yield which, offsets


def _pick_entry_type(
    header: bytes, offset: int, count: int, strings: bytes, wide: bool, datablock: bytes
) -> int | None:
    """Choose the entry type that extracts files, by checking its arguments."""
    scores: Counter[int] = Counter()
    for which, offsets in _entries(header, offset, count):
        name = _resolve_codes(_read_string(strings, offsets[1], wide), wide)
        if not _looks_like_name(name):
            continue
        if _chunk(datablock, offsets[2]) is None:
            continue
        scores[which] += 1
    if not scores:
        return None
    which, hits = scores.most_common(1)[0]
    return which if hits >= 2 else None


def _safe_part(text: str) -> str:
    """Make one path part safe, keeping '+' so names stay close to the real one."""
    cleaned = _BAD_CHARS.sub("_", text).strip("._-")
    cleaned = cleaned[:120]
    if not cleaned:
        return ""
    stem = cleaned.split(".")[0]
    if stem.upper() in _RESERVED:
        cleaned = "_" + cleaned
    return cleaned


def _file_name(name: str) -> list[str]:
    """Turn an NSIS output path into safe path parts."""
    text = name.replace("/", "\\")
    parts: list[str] = []
    for part in text.split("\\"):
        if part in ("", ".", ".."):
            continue
        if len(part) == 2 and part[1] == ":":
            continue
        clean = _safe_part(part)
        if clean:
            parts.append(clean)
    return parts


def _version(data: bytes) -> str:
    match = VERSION_PATTERN.search(data[: min(len(data), 2 * 1024 * 1024)])
    if match:
        return match.group(1).decode("ascii", "replace").strip()
    return ""


def find_nsis(data: bytes) -> dict | None:
    """Return a short description of an NSIS installer, or None.

    The header block is decompressed to learn the compressor and whether the
    stubs stores wide strings, so this costs one header, not the whole file.
    """
    if MAGIC not in data:
        return None
    try:
        loaded = _load(data, want_data=False)
    except ValueError:
        return None
    pointer = _pointer_size(data)
    header = loaded["header"]
    blocks = _block_table(header, pointer)
    strings = _string_block(header, blocks)
    return {
        "firstheader": loaded["start"],
        "flags": loaded["flags"],
        "flag_names": [name for bit, name in FLAG_NAMES.items() if loaded["flags"] & bit],
        "compressor": loaded["compressor"],
        "header_size": loaded["header_size"],
        "mode": loaded["mode"],
        "target": "x64" if pointer == 8 else "x86",
        "unicode": _is_wide(strings),
        "version": _version(data),
    }


def extract_nsis(data: bytes, outdir, budget=None) -> tuple[list[dict], dict]:
    """Extract every file the installer would write.

    Returns the written entries and an info dict.  When the layout is not
    supported, the entry list is empty and ``info['note']`` says why.
    """
    root = Path(outdir) / "nsis"
    written: list[dict] = []
    info: dict = {
        "files": 0,
        "bytes": 0,
        "note": "",
        "firstheader": None,
        "compressor": "",
        "mode": "",
        "version": _version(data),
    }

    pointer = _pointer_size(data)
    info["target"] = "x64" if pointer == 8 else "x86"
    try:
        loaded = _load(data, want_data=True)
    except ValueError as exc:
        info["note"] = str(exc)
        return written, info

    info["firstheader"] = loaded["start"]
    info["compressor"] = loaded["compressor"]
    info["mode"] = loaded["mode"]
    info["flags"] = loaded["flags"]

    header = loaded["header"]
    datablock = loaded["data"]
    blocks = _block_table(header, pointer)
    if len(blocks) < 4:
        info["note"] = "header is too short for an NSIS block table"
        return written, info

    strings = _string_block(header, blocks)
    wide = _is_wide(strings)
    info["unicode"] = wide
    entry_offset, entry_count = _entry_block(header, blocks)
    info["entries"] = entry_count

    if not datablock:
        info["note"] = "the data block is empty or was not reached"
        return written, info

    which = _pick_entry_type(header, entry_offset, entry_count, strings, wide, datablock)
    if which is None:
        info["note"] = "no file entries with a readable name and data were found"
        return written, info
    info["entry_type"] = which

    used_names: set[str] = set()
    used_offsets: set[int] = set()
    total = 0
    skipped = 0

    for _which, offsets in _entries(header, entry_offset, entry_count):
        if _which != which:
            continue
        if len(written) >= MAX_FILES:
            info["note"] = f"stopped at {MAX_FILES} files"
            break
        data_offset = offsets[2]
        if data_offset in used_offsets:
            continue
        name = _resolve_codes(_read_string(strings, offsets[1], wide), wide)
        if not _looks_like_name(name):
            skipped += 1
            continue
        blob = _chunk(datablock, data_offset)
        if blob is None:
            skipped += 1
            continue
        parts = _file_name(name)
        if not parts:
            skipped += 1
            continue
        used_offsets.add(data_offset)
        filename = "_".join(parts)
        stem, dot, suffix = filename.rpartition(".")
        if dot and stem:
            base, extension = stem, "." + suffix
        else:
            base, extension = filename, ""
        candidate = base + extension
        number = 2
        while candidate.lower() in used_names:
            candidate = f"{base}_{number}{extension}"
            number += 1
        used_names.add(candidate.lower())

        size = len(blob)
        if budget is not None and hasattr(budget, "take") and not budget.take(size):
            info["note"] = "stopped at the size budget"
            break
        if total + size > MAX_TOTAL:
            info["note"] = "stopped at the size limit"
            break
        target = root / candidate
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(blob)
        total += size
        written.append({"path": str(target), "bytes": size, "note": "NSIS file"})

    info["files"] = len(written)
    info["bytes"] = total
    if skipped and not info["note"]:
        info["note"] = f"{skipped} entries had no usable name or data"
    if not written and not info["note"]:
        info["note"] = "no files were found in the data block"
    return written, info
