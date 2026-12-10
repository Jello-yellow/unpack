"""Human-readable and JSON reports."""

from __future__ import annotations

import datetime
import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from .pe import DIRECTORIES, PE
from .packers import Finding
from .resources import ResourceEntry
from .util import human_size

SCHEMA = "unpack/2"


def _timestamp(value: int) -> str:
    if not value:
        return "not set"
    try:
        return datetime.datetime.fromtimestamp(value, datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return f"raw {value}"


def _cell(text: object, width: int) -> str:
    value = str(text)
    if len(value) > width:
        value = value[: width - 1] + "~"
    return f"{value:<{width}}"


def _section_table(pe: PE) -> list[str]:
    lines = [
        f"  {'name':<10}{'VMA':>12}{'VSize':>10}{'Raw':>12}{'Entropy':>9}  flags",
        "  " + "-" * 70,
    ]
    for section in pe.sections:
        lines.append(
            f"  {section.name:<10}0x{section.virtual_address:08x}{section.virtual_size:>10}"
            f"{human_size(section.raw_size):>12}{section.entropy:>9.2f}  {section.flags}"
        )
    return lines


@dataclass
class ReportInput:
    """Everything the report needs, so the signature stays readable."""

    pe: PE | None = None
    error: str | None = None
    findings: list[Finding] = field(default_factory=list)
    resources: list[ResourceEntry] = field(default_factory=list)
    resource_summary: dict = field(default_factory=dict)
    dotnet: dict | None = None
    archive: dict | None = None
    extracted: list[dict] = field(default_factory=list)
    carved: dict | None = None
    rebuild: list[dict] = field(default_factory=list)
    symbols: dict | None = None
    disasm: dict | None = None
    go: dict | None = None
    rust: dict | None = None
    nsis: dict | None = None
    nested: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    depth: int = 0


def build_report(path: Path, data: bytes, state: ReportInput) -> tuple[str, dict]:
    """Build a text report and a JSON-serializable dict."""
    digest = hashlib.sha256(data).hexdigest()
    doc: dict = {
        "schema": SCHEMA,
        "file": str(path),
        "size": len(data),
        "hashes": {
            "md5": hashlib.md5(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": digest,
        },
        "depth": state.depth,
        "pe": None,
        "findings": [],
        "resources": [],
        "resource_summary": state.resource_summary or {},
        "dotnet": _dotnet_json(state.dotnet),
        "pyinstaller": state.archive,
        "carved": state.carved,
        "rebuild": state.rebuild,
        "symbols": state.symbols,
        "disassembly": state.disasm,
        "go": state.go,
        "rust": state.rust,
        "nsis": state.nsis,
        "nested": state.nested,
        "extracted": state.extracted,
        "warnings": state.warnings,
        "error": state.error,
    }

    lines: list[str] = [
        f"File:   {path}",
        f"Size:   {human_size(len(data))} ({len(data)} bytes)",
        f"SHA256: {digest}",
    ]
    pe = state.pe

    if pe is None:
        lines.append(f"Format: not a PE image ({state.error})")
    else:
        doc["pe"] = {
            "machine": pe.machine_name,
            "subsystem": pe.subsystem_name,
            "pe64": pe.pe64,
            "image_base": pe.image_base,
            "entry_point": pe.entry_point,
            "entry_point_offset": pe.rva_to_offset(pe.entry_point),
            "timestamp": _timestamp(pe.timestamp),
            "characteristics": pe.characteristics,
            "file_flags": pe.file_flags,
            "checksum": pe.checksum,
            "checksum_ok": pe.checksum_ok,
            "dll_characteristics": pe.dll_characteristics,
            "image_size": pe.size_of_image,
            "sections": [
                {
                    "name": s.name,
                    "virtual_address": s.virtual_address,
                    "virtual_size": s.virtual_size,
                    "raw_pointer": s.raw_pointer,
                    "raw_size": s.raw_size,
                    "entropy": round(s.entropy, 4),
                    "sha256": s.sha256,
                    "flags": s.flags,
                }
                for s in pe.sections
            ],
            "directories": [
                {"name": DIRECTORIES[i], "rva": rva, "size": size}
                for i, (rva, size) in enumerate(pe.data_dirs)
                if rva or size
            ],
            "imports": {m.name: m.functions for m in pe.imports},
            "delay_imports": {m.name: m.functions for m in pe.delay_imports},
            "exports": pe.exports,
            "overlay_offset": pe.overlay_offset(),
            "overlay_size": len(pe.overlay()),
            "rich": pe.rich,
            "debug": pe.debug_entries,
            "pdb": pe.pdb,
            "tls_callbacks": pe.tls_callbacks,
            "exception_count": pe.exception_count,
            "signature": _signature_json(pe.signature),
        }
        lines += [
            f"Format: {pe.summary_line()}",
            f"Linker timestamp: {_timestamp(pe.timestamp)}",
            f"Image base: 0x{pe.image_base:x}   Entry point: RVA 0x{pe.entry_point:x}"
            + (
                f" (file offset 0x{pe.rva_to_offset(pe.entry_point):x})"
                if pe.rva_to_offset(pe.entry_point) is not None
                else ""
            ),
            f"Sections: {len(pe.sections)}   Imports: {len(pe.imports)} modules / {pe.total_imports} functions"
            f"   Exports: {len(pe.exports)}",
            f"Overlay: {human_size(len(pe.overlay()))} at file offset 0x{pe.overlay_offset():x}",
            "",
            "Sections:",
            *_section_table(pe),
        ]
        if pe.checksum:
            lines.append(
                "Checksum: "
                + ("matches the PE header." if pe.checksum_ok else f"MISMATCH (header 0x{pe.checksum:x}, computed 0x{pe.checksum_computed:x}).")
            )
        if pe.rich:
            builds = ", ".join(str(build) for build in pe.rich["builds"]) or "unknown"
            lines.append(f"Rich header: {len(pe.rich['entries'])} entries, MSVC builds {builds}.")
        if pe.pdb:
            lines.append(f"PDB: {pe.pdb['name']} ({pe.pdb['guid']}, age {pe.pdb['age']})")
            lines.append(f"     {pe.pdb['path']}")
        if pe.tls_callbacks:
            lines.append(f"TLS callbacks: {len(pe.tls_callbacks)} (runs before the entry point)")
        if pe.signature:
            signature = pe.signature
            if signature.get("subject"):
                lines.append(f"Signed: {signature['subject']} (issuer {signature.get('issuer', '?')})")
                lines.append(
                    f"        valid {signature.get('not_before', '?')} to {signature.get('not_after', '?')}"
                )
            else:
                lines.append("Signature: certificate table found, names not readable")
        elif pe.data_dirs[4][0]:
            lines.append("Signature: certificate table present, not parsed")

    lines.append("")
    lines.append("Detected:")
    if not state.findings:
        lines.append("  Nothing unusual. No known packer or framework marker.")
    for finding in state.findings:
        doc["findings"].append(
            {
                "kind": finding.kind,
                "name": finding.name,
                "certainty": finding.certainty,
                "detail": finding.detail,
                "next_step": finding.next_step,
            }
        )
        lines.append(f"  [{finding.certainty}] {finding.name} ({finding.kind})")
        lines.append(f"      {finding.detail}")
        if finding.next_step:
            lines.append(f"      Next: {finding.next_step}")

    if state.go:
        lines.append("")
        lines.append(f"Go: {state.go['version'] or 'version unknown'}")
        if state.go["path"]:
            lines.append(f"    main package: {state.go['path']}")
        if state.go["module"]:
            lines.append(
                f"    module: {state.go['module']} {state.go.get('module_version', '')}".rstrip()
            )
        if state.go["deps"]:
            lines.append(f"    dependencies: {len(state.go['deps'])} (see report.json)")

    if state.rust:
        lines.append("")
        lines.append(f"Rust: rustc {state.rust['rustc'] or 'version unknown'}, {len(state.rust['crates'])} crates")
        for crate in state.rust["crates"][:8]:
            lines.append(f"  {crate['name']} {crate['version']}")

    if pe and pe.imports:
        lines.append("")
        lines.append("Imported modules:")
        for module in pe.imports:
            lines.append(f"  {module.name:<28}{len(module.functions):>5} functions")

    if pe and pe.exports:
        lines.append("")
        lines.append(f"Exports ({len(pe.exports)}):")
        for export in pe.exports[:40]:
            name = export["name"] or f"ordinal {export['ordinal']}"
            lines.append(f"  {name:<40} RVA 0x{export['rva']:08x}")
        if len(pe.exports) > 40:
            lines.append(f"  ... and {len(pe.exports) - 40} more")

    if state.dotnet:
        info = state.dotnet
        lines.append("")
        assembly = info.get("assembly") or {}
        lines.append(
            f".NET: {assembly.get('name', '?')} {assembly.get('version', '')} "
            f"(runtime {info.get('runtime', '?')})"
        )
        lines.append(
            f"      {info.get('type_count', 0)} types, {info.get('method_count', 0)} methods, "
            f"{info.get('field_count', 0)} fields, {len(info.get('assembly_refs', []))} assembly references"
        )
        for type_info in info.get("types", [])[:8]:
            full = ".".join(part for part in (type_info.get("namespace"), type_info.get("name")) if part)
            lines.append(f"  {full}")

    if state.resource_summary:
        summary = state.resource_summary
        manifest = summary.get("manifest") or {}
        identity = manifest.get("identity") or {}
        if identity or manifest.get("execution_level"):
            lines.append("")
            lines.append("Manifest:")
            if identity:
                lines.append(
                    f"  {identity.get('name', '?')} {identity.get('version', '')} "
                    f"({identity.get('processor', '?')})"
                )
            if manifest.get("execution_level"):
                lines.append(f"  requested execution level: {manifest['execution_level']}")
            if manifest.get("dpi_aware"):
                lines.append(f"  dpi aware: {manifest['dpi_aware']}")
            if manifest.get("dependencies"):
                lines.append(f"  dependencies: {', '.join(manifest['dependencies'][:5])}")
        if summary.get("strings"):
            lines.append("")
            lines.append(f"String table: {len(summary['strings'])} entries")
            for ident, text in list(sorted(summary["strings"].items()))[:5]:
                lines.append(f"  {ident}: {text[:70]}")
        if summary.get("dialogs"):
            captions = [item["caption"] for item in summary["dialogs"] if item["caption"]]
            if captions:
                lines.append("")
                lines.append(f"Dialog captions: {', '.join(captions[:5])}")

    if state.resources:
        lines.append("")
        lines.append(f"Resources ({len(state.resources)}):")
        for entry in state.resources:
            doc["resources"].append(
                {
                    "type": entry.type_name,
                    "name": entry.name,
                    "language": entry.language,
                    "size": entry.size,
                    "rva": entry.rva,
                }
            )
            lines.append(
                f"  {_cell(entry.type_name, 22)} {_cell(entry.name, 24)} "
                f"{_cell(entry.language, 9)} {human_size(entry.size):>10}"
            )

    if state.archive:
        archive = state.archive
        lines.append("")
        lines.append(
            f"PyInstaller archive: {archive['entries']} entries, Python {archive['python_version']}, "
            f"runtime {archive['python_library'] or 'unknown'}"
        )
        if archive.get("pyc_note"):
            lines.append(f"  {archive['pyc_note']}")

    if state.nsis:
        lines.append("")
        nsis = state.nsis
        lines.append(
            f"NSIS installer: {nsis.get('version') or 'version unknown'}, "
            f"{nsis.get('compressor') or 'unknown'} compression"
        )
        if nsis.get("files"):
            lines.append(f"  extracted {nsis['files']} payload files")
        if nsis.get("note"):
            lines.append(f"  {nsis['note']}")

    if state.carved:
        found = state.carved.get("found") or []
        if found:
            lines.append("")
            lines.append(f"Archives found in the overlay ({len(found)}):")
            for item in found:
                lines.append(
                    f"  {item['kind']:<6} at 0x{item['offset']:x}  {item['files']} file(s)  {item['note']}"
                )

    if state.rebuild:
        lines.append("")
        lines.append(f"Rebuild kit: {len(state.rebuild)} file(s) in rebuild/")

    if state.symbols:
        lines.append("")
        symbols = state.symbols
        lines.append(f"Symbols: {'saved' if symbols.get('ok') else 'not saved'} - {symbols.get('note', '')}")

    if state.disasm:
        lines.append("")
        lines.append(f"Disassembly: {'ok' if state.disasm.get('ok') else 'skipped'} - {state.disasm.get('note', '')}")

    if state.nested:
        lines.append("")
        lines.append(f"Nested files unpacked ({len(state.nested)}):")
        for item in state.nested[:10]:
            lines.append(f"  {item['path']} -> {item['output']}")

    if state.extracted:
        lines.append("")
        lines.append(f"Extracted {len(state.extracted)} files.")

    if state.warnings:
        lines.append("")
        lines.append("Warnings:")
        lines.extend(f"  - {warning}" for warning in state.warnings)

    lines.append("")
    lines.append("How to move on:")
    lines.extend(f"  - {step}" for step in _next_steps(state))

    return "\n".join(lines) + "\n", doc


def _dotnet_json(info: dict | None) -> dict | None:
    if not info:
        return None
    return {
        key: value
        for key, value in info.items()
        if key not in ("types", "type_refs", "member_refs")
    } | {
        "sample_types": info.get("types", [])[:50],
        "type_ref_sample": info.get("type_refs", [])[:50],
        "member_ref_sample": info.get("member_refs", [])[:50],
    }


def _signature_json(signature: dict | None) -> dict | None:
    if not signature:
        return None
    return {key: value for key, value in signature.items() if key != "blob"}


def _next_steps(state: ReportInput) -> list[str]:
    findings = state.findings
    names = {finding.name for finding in findings}
    steps: list[str] = []
    if ".NET assembly" in names or state.dotnet:
        steps.append("Decompile IL with ILSpy or dnSpy (Save code gives near-original C#).")
        if state.dotnet and state.dotnet.get("resources"):
            steps.append("Managed resources are in dotnet_resources/; they often hold strings and images.")
    if "PyInstaller bundle" in names or state.archive:
        version = (state.archive or {}).get("python_version", "")
        steps.append(
            f"Read the .pyc output with a decompiler for Python {version or 'the stored version'} "
            "(pycdc, or pycdas to read bytecode)."
        )
    if "Electron application" in names:
        steps.append("The asar output folder is the app: HTML, JS and JSON are readable as they are.")
    if state.nsis and state.nsis.get("files"):
        steps.append("The NSIS payload is in nsis/; treat those files as untrusted.")
    if "NSIS installer" in names and not (state.nsis and state.nsis.get("files")):
        steps.append("No payload was extracted. Run `7z x <file>` on the installer.")
    if "Inno Setup installer" in names:
        steps.append("Use `innoextract` for the Inno Setup payload.")
    if any(f.kind == "packer" and f.certainty in ("likely", "certain") for f in findings):
        steps.append("A protector is present. Dump the process after it starts (x64dbg + Scylla), then rebuild imports.")
    if state.carved and state.carved.get("found"):
        steps.append("Check carved/ for archives that were inside the overlay.")
    if state.rebuild:
        steps.append("The resource script and export list are in rebuild/. Use build.txt for the commands.")
    if state.go:
        steps.append("Use `go tool nm` / `go tool objdump`, or Ghidra with the Go plugin.")
    if state.rust:
        steps.append("Rust symbols are often present: use `nm` or Ghidra.")
    if state.pe:
        steps.append("Load the exe in Ghidra or IDA; the section list and imports above give you the map.")
        steps.append("The `.rsrc` and overlay bytes are in the output folder if you need to rebuild them.")
    else:
        steps.append("Run `binwalk` or `7z l` on the file to look for an embedded archive.")
    return steps
