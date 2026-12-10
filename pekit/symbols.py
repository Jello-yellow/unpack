"""Ask the Microsoft symbol server for the PDB that a file points to.

This needs the network, so it only runs when the user asks for it (--symbols).
Nothing from the input file is executed.
"""

from __future__ import annotations

import urllib.error
import urllib.request
from pathlib import Path

from .pe import PE
from .util import safe_join

SYMBOL_SERVER = "https://msdl.microsoft.com/download/symbols"
PDB_MAGIC = b"Microsoft C/C++ MSF 7.00"


def symbol_url(pdb: dict) -> str | None:
    """Build the symbol-server URL for a PDB reference."""
    name = pdb.get("name") or ""
    guid = (pdb.get("guid") or "").replace("-", "").upper()
    age = int(pdb.get("age") or 0)
    if not name or len(guid) != 32:
        return None
    return f"{SYMBOL_SERVER}/{name}/{guid}{age:x}/{name}"


def download(pe: PE, outdir: Path, timeout: float = 60.0) -> dict:
    """Download the PDB for `pe` into outdir/'symbols'. Return what happened."""
    pdb = pe.pdb
    if not pdb:
        return {"ok": False, "note": "No PDB reference in the debug directory."}
    url = symbol_url(pdb)
    if not url:
        return {"ok": False, "note": "PDB reference is incomplete (no name or GUID)."}

    target = safe_join(outdir / "symbols", pdb["name"])
    if target is None:
        return {"ok": False, "note": "Unsafe PDB name in the debug entry.", "url": url}

    request = urllib.request.Request(
        url, headers={"User-Agent": "unpack-py/2 (PE inspection tool)"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            blob = response.read(400 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        return {"ok": False, "url": url, "note": f"Symbol server said HTTP {exc.code}."}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"ok": False, "url": url, "note": f"Could not download: {exc}"}

    if not blob:
        return {"ok": False, "url": url, "note": "Symbol server returned an empty file."}
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(blob)

    if blob[:4] == b"MSCF":
        cabinet = target.with_suffix(".cab")
        target.rename(cabinet)
        return {
            "ok": False,
            "url": url,
            "path": str(cabinet),
            "bytes": len(blob),
            "note": "The server sent a CAB. Run `expand <file>.cab <folder>` to get the PDB.",
        }

    if not blob.startswith(PDB_MAGIC):
        return {
            "ok": False,
            "url": url,
            "path": str(target),
            "bytes": len(blob),
            "note": "The download is not a PDB file (no MSF 7.00 header).",
        }

    return {
        "ok": True,
        "url": url,
        "path": str(target),
        "bytes": len(blob),
        "note": "Public PDB saved. Load it in WinDbg or Ghidra.",
    }
