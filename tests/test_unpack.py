"""Unit tests for unpack. No network, no external samples required."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from tests.fixtures import minimal_pe, zip_bytes

from pekit.carve import carve_blob, find_embedded_pe
from pekit.diff import diff_files
from pekit.packers import _parse_modinfo, go_info, pyc_magic, pyc_version, rust_info
from pekit.pe import PE
from pekit.report import ReportInput, build_report
from pekit.resources import (
    parse_dialog,
    parse_manifest,
    parse_message_table,
    parse_string_table,
    resource_summary,
)
from pekit.util import Budget, safe_join

WINDIR = Path(os.environ.get("SystemRoot", r"C:\Windows"))
NOTEPAD = WINDIR / "System32" / "notepad.exe"
VERSION_DLL = WINDIR / "System32" / "version.dll"
VCRUNTIME = WINDIR / "System32" / "vcruntime140.dll"
MSCORLIB = WINDIR / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "mscorlib.dll"
NSIS = Path(r"C:\Program Files\Notepad++\uninstall.exe")


class ParserTests(unittest.TestCase):
    def test_minimal_pe_parses(self) -> None:
        data = minimal_pe()
        pe = PE(data)
        self.assertEqual(pe.machine_name, "x64 (AMD64)")
        self.assertTrue(pe.pe64)
        self.assertEqual(pe.entry_point, 0x1000)
        self.assertEqual(pe.rva_to_offset(0x1000), 0x200)
        self.assertEqual(pe.overlay_offset(), 0x400)
        self.assertEqual(pe.overlay(), b"")
        self.assertFalse(pe.is_dll)

    def test_overlay_and_checksum(self) -> None:
        pe = PE(minimal_pe(overlay=b"PAYLOAD"))
        self.assertEqual(pe.overlay(), b"PAYLOAD")
        self.assertGreater(pe.checksum_computed, 0)

    def test_rich_header_absent(self) -> None:
        self.assertIsNone(PE(minimal_pe()).rich)

    def test_not_a_pe(self) -> None:
        with self.assertRaises(Exception):
            PE(b"hello world")


class ResourceTests(unittest.TestCase):
    def test_string_table(self) -> None:
        blob = b""
        for text in ("first", ""):
            encoded = text.encode("utf-16-le")
            blob += len(text).to_bytes(2, "little") + encoded
        blob += b"\x00" * (14 * 2)
        table = parse_string_table(blob, block_id=3)
        self.assertEqual(table[33], "first")

    def test_manifest(self) -> None:
        blob = (
            b'<?xml version="1.0"?><assembly xmlns="urn:schemas-microsoft-com:asm.v1">'
            b'<assemblyIdentity name="Demo" version="1.2.3.4" processorArchitecture="*"/>'
            b'<trustInfo><requestedExecutionLevel level="asInvoker" uiAccess="false"/></trustInfo>'
            b"</assembly>"
        )
        info = parse_manifest(blob)
        self.assertEqual(info["identity"]["name"], "Demo")
        self.assertEqual(info["execution_level"], "asInvoker")

    def test_dialog_caption(self) -> None:
        import struct

        header = struct.pack("<HHIIIhhhh", 1, 0xFFFF, 0, 0, 0, 0, 0, 100, 50)
        empty = b"\x00\x00" * 3
        blob = header + empty
        info = parse_dialog(blob)
        self.assertEqual(info["caption"], "")
        self.assertEqual(info["controls"], 0)

    def test_summary_empty(self) -> None:
        self.assertEqual(resource_summary([])["strings"], {})

    def test_message_table(self) -> None:
        import struct

        def entry(text: str) -> bytes:
            payload = text.encode("utf-16-le")
            return struct.pack("<HH", len(payload) + 4, 1) + payload

        first = entry("hello")
        second = entry("world")
        header = struct.pack("<I", 1) + struct.pack("<III", 100, 101, 16)
        messages = parse_message_table(header + first + second)
        self.assertEqual([item["id"] for item in messages], [100, 101])
        self.assertEqual([item["text"] for item in messages], ["hello", "world"])


class CarveTests(unittest.TestCase):
    def test_zip_in_overlay(self) -> None:
        pe_bytes = minimal_pe(overlay=zip_bytes({"note.txt": b"hello", "sub/a.txt": b"a"}))
        with tempfile.TemporaryDirectory() as folder:
            result = carve_blob(pe_bytes, Path(folder) / "carved", start=0x400)
            names = sorted(Path(item["path"]).name for item in result["files"])
            self.assertIn("note.txt", names)
            self.assertIn("a.txt", names)
            self.assertTrue(result["found"])

    def test_traversal_name_stays_inside(self) -> None:
        payload = zip_bytes({"../../escape.txt": b"no"})
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            carve_blob(minimal_pe(overlay=payload), root / "carved", start=0x400)
            self.assertTrue((root / "carved").exists())
            self.assertFalse((root.parent / "escape.txt").exists())
            self.assertFalse((root / "escape.txt").exists())

    def test_embedded_pe_offset(self) -> None:
        inner = minimal_pe()
        data = minimal_pe(overlay=inner)
        self.assertEqual(find_embedded_pe(data), [0x400])

    def test_budget(self) -> None:
        budget = Budget(limit=10)
        self.assertTrue(budget.take(6))
        self.assertFalse(budget.take(5))
        self.assertFalse(Budget(limit=1000).take(300, 1))

    def test_safe_join(self) -> None:
        root = Path(tempfile.gettempdir()) / "unpack_join"
        target = safe_join(root, "..", "x")
        self.assertIsNotNone(target)
        self.assertTrue(str(target).startswith(str(root)))


class HelperTests(unittest.TestCase):
    def test_pyc_magic(self) -> None:
        self.assertEqual(pyc_magic((3 << 16) | (11 << 8)), b"\xa7\r\r\n")
        self.assertEqual(pyc_version(b"\xa7\r\r\n"), "3.11")
        self.assertEqual(pyc_magic((2 << 16) | (7 << 8)), b"")

    def test_go_modinfo(self) -> None:
        text = "\xff Go modinfo\npath\texample.com/app\nmod\texample.com/app\tv1.2.3\ndep\tgolang.org/x/text\tv0.3.0\n"
        info = _parse_modinfo(text)
        self.assertEqual(info["path"], "example.com/app")
        self.assertEqual(info["module_version"], "v1.2.3")
        self.assertEqual(info["deps"], ["golang.org/x/text v0.3.0"])

    def test_no_go_or_rust_false_positive(self) -> None:
        pe = PE(minimal_pe())
        self.assertIsNone(go_info(pe, pe.data))
        self.assertIsNone(rust_info(b"plain text only"))


class ReportAndDiffTests(unittest.TestCase):
    def test_report_schema(self) -> None:
        data = minimal_pe()
        text, doc = build_report(Path("demo.exe"), data, ReportInput(pe=PE(data)))
        self.assertEqual(doc["schema"], "unpack/2")
        self.assertIn("Sections:", text)
        json.dumps(doc)

    def test_diff_identical(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "a.exe"
            path.write_bytes(minimal_pe())
            _text, doc = diff_files(path, path)
            self.assertTrue(doc["identical"])

    def test_diff_changed(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            one = Path(folder) / "a.exe"
            two = Path(folder) / "b.exe"
            one.write_bytes(minimal_pe(section_data=b"\xcc" * 32))
            two.write_bytes(minimal_pe(section_data=b"\x90" * 32))
            _text, doc = diff_files(one, two)
            self.assertFalse(doc["identical"])
            changed = [item["name"] for item in doc["sections"]["sections_changed"]]
            self.assertEqual(changed, [".text"])


class CliTests(unittest.TestCase):
    def test_list_writes_nothing(self) -> None:
        import unpack as cli

        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "demo.exe"
            target.write_bytes(minimal_pe())
            out = Path(folder) / "out"
            code = cli.main([str(target), "--list", "-o", str(out), "-q"])
            self.assertEqual(code, 0)
            self.assertFalse(out.exists())

    def test_full_run_writes_report(self) -> None:
        import unpack as cli

        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "demo.exe"
            target.write_bytes(minimal_pe(overlay=zip_bytes({"readme.txt": b"hi"})))
            out = Path(folder) / "out"
            code = cli.main([str(target), "--no-carve", "-o", str(out), "-q"])
            self.assertEqual(code, 0)
            report = out / "demo_unpacked" / "report.json"
            self.assertTrue(report.is_file())
            doc = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(doc["schema"], "unpack/2")

    def test_missing_file(self) -> None:
        import unpack as cli

        self.assertEqual(cli.main(["does_not_exist.exe"]), 2)


@unittest.skipUnless(NOTEPAD.is_file(), "needs a Windows notepad.exe")
class WindowsFileTests(unittest.TestCase):
    def test_notepad(self) -> None:
        data = NOTEPAD.read_bytes()
        pe = PE(data)
        self.assertTrue(pe.pe64)
        self.assertIsNotNone(pe.pdb)
        self.assertTrue(pe.pdb["name"].lower().endswith(".pdb"))

    @unittest.skipUnless(VCRUNTIME.is_file(), "needs vcruntime140.dll")
    def test_rich_header_and_signature(self) -> None:
        pe = PE(VCRUNTIME.read_bytes())
        self.assertIsNotNone(pe.rich)
        self.assertTrue(pe.rich["builds"])
        self.assertIsNotNone(pe.signature)
        self.assertTrue(pe.signature["subject"])
        self.assertIn("-", pe.signature["not_before"])

    def test_version_dll_rebuild_kit(self) -> None:
        from pekit.rebuild import build_kit
        from pekit.resources import walk_resources

        data = VERSION_DLL.read_bytes()
        pe = PE(data)
        self.assertTrue(pe.exports)
        with tempfile.TemporaryDirectory() as folder:
            written = build_kit(pe, walk_resources(pe), Path(folder))
            paths = [Path(item["path"]) for item in written]
            self.assertTrue(any(path.name == "app.def" for path in paths))
            definitions = next(path for path in paths if path.name == "app.def")
            self.assertIn("EXPORTS", definitions.read_text(encoding="utf-8"))
            self.assertIn("GetFileVersionInfoW", definitions.read_text(encoding="utf-8"))


@unittest.skipUnless(MSCORLIB.is_file(), "needs .NET Framework mscorlib.dll")
class DotnetTests(unittest.TestCase):
    def test_metadata(self) -> None:
        from pekit.dotnet import read_metadata

        info = read_metadata(PE(MSCORLIB.read_bytes()))
        self.assertIsNotNone(info)
        self.assertEqual(info["assembly"]["name"], "mscorlib")
        self.assertGreater(info["type_count"], 1000)
        self.assertGreater(info["method_count"], 1000)


@unittest.skipUnless(NSIS.is_file(), "needs an NSIS installer")
class NsisTests(unittest.TestCase):
    def test_uninstaller(self) -> None:
        from pekit.nsis import find_nsis

        info = find_nsis(NSIS.read_bytes())
        self.assertIsNotNone(info)
        self.assertIn(info["compressor"], {"lzma", "zlib", "deflate", "bzip2", "none"})


if __name__ == "__main__":
    unittest.main()
