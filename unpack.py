#!/usr/bin/env python3
"""unpack.py - inspect a Windows executable and extract what can be extracted.

Usage:
    python unpack.py app.exe
    python unpack.py app.exe --out build/app
    python unpack.py app.exe --deep --symbols
    python unpack.py --dir ./samples
    python unpack.py app.exe --list --strings
    python unpack.py old.exe --diff new.exe

Double-click unpack.bat, or run `python unpack.py` with no arguments, to get a
prompt you can drop a file into.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, replace
from pathlib import Path

from pekit import (
    PE,
    PEError,
    ReportInput,
    build_report,
    detect,
    dotnet_info,
    extract_asar,
    extract_pyinstaller,
    find_asar,
    walk_resources,
    extract_resources,
)
from pekit.carve import carve_blob
from pekit.diff import diff_files
from pekit.disasm import disassemble
from pekit.dotnet import extract_embedded_resources, read_metadata
from pekit.nsis import extract_nsis, find_nsis
from pekit.packers import find_pyinstaller, go_info, rust_info
from pekit.rebuild import build_kit
from pekit.resources import resource_summary
from pekit.symbols import download
from pekit.util import Budget, human_size, strings

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2


@dataclass
class Options:
    list_only: bool = False
    want_strings: bool = False
    quiet: bool = False
    carve: bool = True
    deep: int = 0
    symbols: bool = False
    disasm: int = 0


def looks_like_pe(path: Path) -> bool:
    """Cheap check so recursion only opens real PE files."""
    try:
        with path.open("rb") as handle:
            head = handle.read(0x40)
            if len(head) < 0x40 or head[:2] != b"MZ":
                return False
            offset = int.from_bytes(head[0x3C:0x40], "little")
            handle.seek(offset)
            return handle.read(4) == b"PE\x00\x00"
    except OSError:
        return False


def unpack_one(
    target: Path,
    out_root: Path,
    opts: Options,
    depth: int = 0,
    seen: set[str] | None = None,
) -> tuple[bool, dict, Path, str]:
    """Unpack one file. Returns (ok, json doc, output folder, report text)."""
    seen = seen if seen is not None else set()
    data = target.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest in seen:
        return True, {"skipped": "already unpacked in this run", "file": str(target)}, out_root, ""

    pe = None
    error = None
    try:
        pe = PE(data)
    except PEError as exc:
        error = str(exc)

    findings = detect(pe, data)
    resources = walk_resources(pe) if pe else []
    summary = resource_summary(resources) if resources else {}
    dotnet = dotnet_info(pe) if pe else None
    tables = read_metadata(pe) if pe else None
    if dotnet and tables:
        merged = dict(dotnet)
        merged.update(tables)
        merged["streams"] = dotnet.get("streams", [])
        dotnet = merged
    elif tables:
        dotnet = tables

    output = out_root / f"{target.stem}_unpacked"
    extracted: list[dict] = []
    rebuild_files: list[dict] = []
    carved = None
    archive = None
    symbols = None
    disasm_result = None
    listing = None
    nested: list[dict] = []
    warnings: list[str] = []

    pyinstaller_at = find_pyinstaller(data)
    asar_at = find_asar(data)
    nsis_at = find_nsis(data)

    if not opts.list_only:
        output.mkdir(parents=True, exist_ok=True)
        budget = Budget()

        if pe:
            extracted.extend(extract_resources(pe, output, resources))
            overlay = pe.overlay()
            if overlay:
                (output / "overlay.bin").write_bytes(overlay)
                extracted.append(
                    {
                        "path": str(output / "overlay.bin"),
                        "bytes": len(overlay),
                        "note": "data after last section",
                    }
                )

        if pyinstaller_at is not None:
            start, cookie = pyinstaller_at
            files, info = extract_pyinstaller(data, start, cookie, output)
            extracted.extend(files)
            archive = info
            if archive.get("pyc_note"):
                warnings.append(archive["pyc_note"])
            version_text = (
                f"Python {info['python_version']}\n"
                f"bytecode header: {info.get('pyc_version', 'unknown')}\n"
                "Decompile with pycdc (pycdas shows the bytecode).\n"
            )
            (output / "pyinstaller" / "python_version.txt").write_text(version_text, encoding="utf-8")
            extracted.append(
                {
                    "path": str(output / "pyinstaller" / "python_version.txt"),
                    "bytes": len(version_text),
                    "note": "Python version note",
                }
            )

        if asar_at is not None:
            extracted.extend(extract_asar(data, asar_at, output))

        if nsis_at is not None:
            files, info = extract_nsis(data, output, budget)
            extracted.extend(files)
            listing = {
                "version": info.get("version", ""),
                "compressor": info.get("compressor", ""),
                "files": len(files),
                "note": info.get("note", ""),
            }

        if pe and tables:
            extracted.extend(extract_embedded_resources(pe, output))

        if pe:
            rebuild_files = build_kit(pe, resources, output)

        if opts.symbols and pe:
            symbols = download(pe, output)
            if not symbols.get("ok"):
                warnings.append(f"Symbols: {symbols.get('note', 'not downloaded')}")

        if opts.disasm and pe:
            disasm_result = disassemble(pe, opts.disasm)
            if disasm_result.get("ok"):
                path = output / "disasm.txt"
                path.write_text(disasm_result["text"], encoding="utf-8")
                extracted.append({"path": str(path), "bytes": path.stat().st_size, "note": "disassembly"})
            else:
                warnings.append(f"Disassembly: {disasm_result.get('note', 'skipped')}")

        skip = set()
        if archive:
            skip.add("zip")
        if listing:
            skip.update({"zip", "gzip", "bzip2", "xz"})
        if opts.carve and pe:
            carved = carve_blob(
                data,
                output / "carved",
                start=pe.overlay_offset(),
                budget=budget,
                max_depth=1,
                skip=skip,
            )
            extracted.extend(carved["files"])
        elif opts.carve:
            carved = carve_blob(data, output / "carved", budget=budget, max_depth=1, skip=skip)
            extracted.extend(carved["files"])

        if not pe:
            (output / "raw.bin").write_bytes(data)
            extracted.append({"path": str(output / "raw.bin"), "bytes": len(data), "note": "whole file"})

        if opts.want_strings:
            text = "\n".join(strings(data))
            (output / "strings.txt").write_text(text + "\n", encoding="utf-8")
            extracted.append(
                {"path": str(output / "strings.txt"), "bytes": len(text), "note": "printable strings"}
            )

        if opts.deep and depth < opts.deep:
            candidates: list[Path] = []
            for entry in extracted:
                path = Path(entry["path"])
                if path.suffix.lower() in (".exe", ".dll", ".sys", ".bin") and path not in candidates:
                    if looks_like_pe(path):
                        candidates.append(path)
            for path in candidates[:8]:
                sub_digest = hashlib.sha256(path.read_bytes()).hexdigest()
                if sub_digest in seen or sub_digest == digest:
                    continue
                ok, subdoc, sub_output, _text = unpack_one(
                    path,
                    output / "nested",
                    replace(opts, quiet=True, symbols=False, deep=opts.deep),
                    depth + 1,
                    seen,
                )
                nested.append(
                    {
                        "path": str(path),
                        "output": str(sub_output),
                        "ok": ok,
                        "findings": [item.get("name") for item in subdoc.get("findings", [])],
                    }
                )

    state = ReportInput(
        pe=pe,
        error=error,
        findings=findings,
        resources=resources,
        resource_summary=summary,
        dotnet=dotnet,
        archive=archive,
        extracted=extracted,
        carved=carved,
        rebuild=rebuild_files,
        symbols=symbols,
        disasm=disasm_result,
        go=go_info(pe, data),
        rust=rust_info(data),
        nsis=listing,
        nested=nested,
        warnings=warnings,
        depth=depth,
    )
    report, doc = build_report(target, data, state)

    if not opts.list_only:
        (output / "report.txt").write_text(report, encoding="utf-8")
        (output / "report.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")

    seen.add(digest)
    return True, doc, output, report


def ask_for_file() -> int:
    """Prompt for one file. Used when the script starts with no arguments."""
    print("unpack - inspect a Windows exe")
    print("Type or drag in an .exe or .dll path, then press Enter.")
    print()
    try:
        answer = input("File: ").strip().strip('"')
    except (EOFError, KeyboardInterrupt):
        print()
        return EXIT_USAGE
    if not answer:
        print("No file given.")
        return EXIT_USAGE

    target = Path(answer)
    if not target.is_file():
        print(f"error: {target} not found")
        return EXIT_USAGE

    try:
        ok, doc, output, report = unpack_one(target, target.parent, Options())
    except (OSError, MemoryError) as exc:
        print(f"error: {target}: {exc}")
        return EXIT_FAILED

    if report:
        print()
        print(report)
        print(f"Output: {output}")
        count = len(doc.get("extracted", []))
        total = sum(item.get("bytes", 0) for item in doc.get("extracted", []))
        print(f"Files written: {count} ({human_size(total)})")
    return EXIT_OK if ok else EXIT_FAILED


def run_diff(target: Path, other: Path, out: Path | None, quiet: bool, as_json: bool) -> int:
    text, doc = diff_files(target, other)
    folder = out or (target.parent / f"{target.stem}_diff")
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "diff.txt").write_text(text, encoding="utf-8")
    (folder / "diff.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
    if as_json:
        print(json.dumps(doc, indent=2))
    elif not quiet:
        print(text)
        print(f"Output: {folder}")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="unpack",
        description="Inspect a Windows exe and extract resources, overlay, installers, PyInstaller and .NET content.",
    )
    parser.add_argument("target", nargs="?", help="exe/dll to inspect")
    parser.add_argument("--dir", help="inspect every exe/dll in this folder")
    parser.add_argument("-o", "--out", help="output folder (default: <name>_unpacked)")
    parser.add_argument("--list", action="store_true", help="report only, write nothing")
    parser.add_argument("--strings", action="store_true", help="also dump printable strings")
    parser.add_argument("--no-carve", action="store_true", help="do not look for archives in the overlay")
    parser.add_argument(
        "--deep",
        nargs="?",
        type=int,
        const=1,
        default=0,
        metavar="LEVELS",
        help="also unpack PE files found inside (default levels: 1)",
    )
    parser.add_argument("--symbols", action="store_true", help="download public PDB symbols (needs network)")
    parser.add_argument(
        "--disasm",
        nargs="?",
        type=int,
        const=32,
        default=0,
        metavar="COUNT",
        help="disassemble the entry point (needs capstone)",
    )
    parser.add_argument("--diff", metavar="OTHER", help="compare with another build of the same file")
    parser.add_argument("--json", action="store_true", help="print the JSON report instead of text")
    parser.add_argument("-q", "--quiet", action="store_true", help="no report on stdout")
    args = parser.parse_args(argv)

    if not args.target and not args.dir:
        return ask_for_file()
    if args.diff and args.dir:
        parser.error("--diff compares one file with another; do not use --dir")

    if args.diff:
        target = Path(args.target)
        other = Path(args.diff)
        for path in (target, other):
            if not path.is_file():
                print(f"error: {path} not found", file=sys.stderr)
                return EXIT_USAGE
        out = Path(args.out) if args.out else None
        return run_diff(target, other, out, args.quiet, args.json)

    targets: list[Path] = []
    if args.dir:
        folder = Path(args.dir)
        if not folder.is_dir():
            print(f"error: {folder} is not a folder", file=sys.stderr)
            return EXIT_USAGE
        targets = sorted(
            p for p in folder.iterdir() if p.is_file() and p.suffix.lower() in (".exe", ".dll", ".sys")
        )
        if not targets:
            print(f"error: no .exe/.dll/.sys files in {folder}", file=sys.stderr)
            return EXIT_USAGE
    else:
        target = Path(args.target)
        if not target.is_file():
            print(f"error: {target} not found", file=sys.stderr)
            return EXIT_USAGE
        targets = [target]

    opts = Options(
        list_only=args.list,
        want_strings=args.strings,
        quiet=args.quiet,
        carve=not args.no_carve,
        deep=max(0, args.deep),
        symbols=args.symbols,
        disasm=max(0, args.disasm),
    )
    out_root = Path(args.out) if args.out else None

    failed = 0
    documents: list[dict] = []
    for target in targets:
        root = out_root or target.parent
        try:
            ok, doc, output, report = unpack_one(target, root, opts)
        except (OSError, MemoryError) as exc:
            print(f"error: {target}: {exc}", file=sys.stderr)
            failed += 1
            continue
        documents.append(doc)
        if args.json:
            continue
        if not args.quiet and report:
            print(report)
            if not args.list:
                print(f"Output: {output}")
                print(
                    f"Files written: {len(doc.get('extracted', []))} "
                    f"({human_size(sum(item.get('bytes', 0) for item in doc.get('extracted', [])))})"
                )
            print()

    if args.json and documents:
        print(json.dumps(documents[0] if len(documents) == 1 else documents, indent=2))
    return EXIT_FAILED if failed else EXIT_OK


if __name__ == "__main__":
    started_with_no_arguments = len(sys.argv) == 1
    code = main()
    # A double click starts the script with no arguments. Wait before exit so
    # the console window does not vanish and hide the result.
    if started_with_no_arguments:
        try:
            input("\nPress Enter to close...")
        except (EOFError, KeyboardInterrupt):
            pass
    sys.exit(code)
