"""Optional disassembly of the entry point.

The tool has no hard dependency on capstone. If capstone is installed, a short
listing is written; if not, the user is told how to add it.
"""

from __future__ import annotations

from .pe import PE

MAX_BYTES = 4096


def available() -> bool:
    try:
        import capstone  # noqa: F401
    except ImportError:
        return False
    return True


def disassemble(pe: PE, count: int = 64) -> dict:
    """Return {"ok", "note", "text"} for the bytes at the entry point."""
    try:
        from capstone import CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
    except ImportError:
        return {"ok": False, "note": "Install capstone (`python -m pip install capstone`) to use --disasm."}

    offset = pe.rva_to_offset(pe.entry_point)
    if offset is None:
        return {"ok": False, "note": "Entry point is not backed by file data."}

    machine = pe.machine
    try:
        if machine == 0x8664:
            engine = Cs(CS_ARCH_X86, CS_MODE_64)
        elif machine == 0x014C:
            engine = Cs(CS_ARCH_X86, CS_MODE_32)
        elif machine == 0xAA64:
            engine = Cs(CS_ARCH_ARM64, 0)
        else:
            return {"ok": False, "note": f"No capstone mode for machine 0x{machine:04x}."}
    except Exception as exc:  # capstone raises its own error type
        return {"ok": False, "note": f"capstone could not start: {exc}"}

    engine.detail = False
    size = min(count * 8, MAX_BYTES)
    code = pe.data[offset : offset + size]
    if not code:
        return {"ok": False, "note": "No code bytes at the entry point."}

    lines = [f"Entry point RVA 0x{pe.entry_point:x} (file offset 0x{offset:x})", ""]
    total = 0
    try:
        for instruction in engine.disasm(code, pe.image_base + pe.entry_point):
            lines.append(f"0x{instruction.address:016x}  {instruction.mnemonic:<8} {instruction.op_str}")
            total += 1
            if total >= count:
                break
    except Exception as exc:
        return {"ok": False, "note": f"capstone failed on these bytes: {exc}"}
    if total == 0:
        return {"ok": False, "note": "capstone decoded no instruction at the entry point."}
    return {"ok": True, "note": f"{total} instructions", "text": "\n".join(lines) + "\n"}
