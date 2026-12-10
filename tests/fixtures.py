"""Build small PE files for the tests, so no sample is needed."""

from __future__ import annotations

import struct


def minimal_pe(
    section_data: bytes = b"\xcc" * 32,
    overlay: bytes = b"",
    dll: bool = False,
) -> bytes:
    """Return a valid PE32+ file with one .text section and an optional overlay."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    characteristics = 0x0022 | (0x2000 if dll else 0)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, characteristics)

    optional = bytearray(0xF0)
    struct.pack_into("<H", optional, 0, 0x20B)
    struct.pack_into("<I", optional, 16, 0x1000)  # entry point RVA
    struct.pack_into("<Q", optional, 24, 0x140000000)  # image base
    struct.pack_into("<I", optional, 32, 0x1000)  # section alignment
    struct.pack_into("<I", optional, 36, 0x200)  # file alignment
    struct.pack_into("<I", optional, 56, 0x2000)  # size of image
    struct.pack_into("<I", optional, 60, 0x200)  # size of headers
    struct.pack_into("<H", optional, 68, 3)  # console subsystem
    struct.pack_into("<I", optional, 108, 16)  # number of data directories

    section = struct.pack(
        "<8sIIIIIIHHI",
        b".text",
        0x200,
        0x1000,
        0x200,
        0x200,
        0,
        0,
        0,
        0,
        0x60000020,
    )

    headers = bytes(dos) + b"PE\x00\x00" + coff + bytes(optional) + section
    body = section_data[:0x200].ljust(0x200, b"\xcc")
    return headers.ljust(0x200, b"\x00") + body + overlay


def zip_bytes(members: dict[str, bytes]) -> bytes:
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()
