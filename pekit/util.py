"""Small shared helpers."""

from __future__ import annotations

import math
import re
from pathlib import Path

_BAD_CHARS = re.compile(r"[^A-Za-z0-9._-]+")
_ASCII = re.compile(rb"[\x20-\x7e\t]{4,}")
_UTF16 = re.compile(rb"(?:[\x20-\x7e\t]\x00){4,}")

# Total bytes this tool will write from one input file. This keeps a zip bomb
# or a hostile overlay from filling the disk.
MAX_TOTAL = 512 * 1024 * 1024
MAX_RATIO = 200


def sanitize(name: object, fallback: str = "unnamed") -> str:
    """Turn arbitrary text into a safe file name."""
    text = _BAD_CHARS.sub("_", str(name)).strip("._-")
    return text[:120] or fallback


def human_size(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    for unit in ("KB", "MB", "GB"):
        n /= 1024.0
        if n < 1024:
            return f"{n:.1f} {unit}"
    return f"{n:.1f} TB"


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0.0 - 8.0)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    result = 0.0
    for c in counts:
        if c:
            p = c / total
            result -= p * math.log2(p)
    return result


def strings(data: bytes, min_len: int = 4, limit: int = 0) -> list[str]:
    """Printable ASCII and UTF-16LE strings, in file order."""
    hits: list[tuple[int, str]] = []
    for m in _ASCII.finditer(data):
        hits.append((m.start(), m.group().decode("ascii", "replace")))
    for m in _UTF16.finditer(data):
        hits.append((m.start(), m.group().decode("utf-16-le", "replace")))
    hits.sort(key=lambda item: item[0])
    out = [text for _, text in hits]
    if limit:
        out = out[:limit]
    return out


def align(value: int, boundary: int = 4) -> int:
    return (value + boundary - 1) & ~(boundary - 1)


class Budget:
    """Cap the bytes written from one input, and refuse absurd expansions."""

    def __init__(self, limit: int = MAX_TOTAL, ratio: int = MAX_RATIO) -> None:
        self.limit = limit
        self.ratio = ratio
        self.used = 0

    def remaining(self) -> int:
        return max(0, self.limit - self.used)

    def take(self, size: int, source_size: int = 0) -> bool:
        """Reserve `size` bytes. Return False when the cap is reached."""
        if size < 0:
            return False
        if source_size and size > source_size * self.ratio:
            return False
        if self.used + size > self.limit:
            return False
        self.used += size
        return True


def safe_join(root: Path, *parts: object) -> Path | None:
    """Join names under root, or return None when the result escapes root."""
    target = root
    for part in parts:
        if part in ("", ".", None):
            continue
        cleaned = sanitize(part, "")
        if not cleaned or cleaned in (".", ".."):
            continue
        target = target / cleaned
    try:
        resolved = target.resolve()
        root_resolved = root.resolve()
    except OSError:
        return None
    if resolved == root_resolved:
        return target
    if not resolved.is_relative_to(root_resolved):
        return None
    return target
