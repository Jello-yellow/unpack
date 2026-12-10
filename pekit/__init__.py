"""pekit - small, dependency-free Windows PE inspection and unpacking helpers."""

from .carve import carve_blob, find_embedded_pe
from .diff import diff_files
from .disasm import disassemble
from .dotnet import extract_embedded_resources, read_metadata
from .nsis import extract_nsis, find_nsis
from .packers import (
    Finding,
    detect,
    dotnet_info,
    extract_asar,
    extract_pyinstaller,
    find_asar,
    go_info,
    pyc_magic,
    pyc_version,
    rust_info,
)
from .pe import PE, PEError, Section
from .rebuild import build_kit
from .report import ReportInput, build_report
from .resources import (
    ResourceEntry,
    extract_resources,
    parse_dialog,
    parse_manifest,
    parse_message_table,
    parse_string_table,
    resource_summary,
    walk_resources,
)
from .symbols import download as download_symbols
from .symbols import symbol_url

__all__ = [
    "PE",
    "PEError",
    "Section",
    "ResourceEntry",
    "ReportInput",
    "walk_resources",
    "extract_resources",
    "resource_summary",
    "parse_string_table",
    "parse_dialog",
    "parse_manifest",
    "parse_message_table",
    "Finding",
    "detect",
    "dotnet_info",
    "read_metadata",
    "extract_embedded_resources",
    "extract_pyinstaller",
    "extract_asar",
    "find_asar",
    "find_nsis",
    "extract_nsis",
    "go_info",
    "rust_info",
    "pyc_magic",
    "pyc_version",
    "carve_blob",
    "find_embedded_pe",
    "build_kit",
    "diff_files",
    "download_symbols",
    "symbol_url",
    "disassemble",
    "build_report",
]
