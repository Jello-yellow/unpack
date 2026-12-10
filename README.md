# unpack

A small, dependency-free Python tool for taking Windows executables apart.

It reads a PE file, says what it is (framework, packer, protector, installer),
and writes out everything that can be taken out without running the file:
resources, icons, version info, manifests, dialogs, string tables, embedded
archives, NSIS payloads, PyInstaller archives, .NET metadata and Electron
`asar` bundles. It also writes a report and a rebuild kit you can compile.

No packages are needed. Python 3.10 or newer. Capstone is optional.

## Download

`dist/unpack.exe` runs the window with no Python install. Each GitHub release
holds the same file. Windows shows a SmartScreen warning because the build is
not signed: choose **More info**, then **Run anyway**.

To rebuild the exe, run `build_exe.bat`. It needs PyInstaller and Pillow.

## Quick start

```bash
python unpack.py C:\path\app.exe
```

Or use the mouse. Double-click `unpack.bat` and drop an exe into the window,
or drag an exe onto `unpack.bat`. The window stays open when the work ends.
The same prompt appears when you run `python unpack.py` with no file name.

## Window (GUI)

Double-click `gui.bat`, or:

```bash
python gui.py                    # empty window, drop a file on it
python gui.py C:\path\app.exe     # open with the file ready
python gui.py app.exe --unpack   # open and start unpacking at once
```

The window has drag and drop, all the options as checkboxes, a running timer,
and tabs for the report, the written files, the resources, the findings, the
JSON and a compare view. Double-click a row in Files to open that file.
Tkinter comes with the normal Python installer, so nothing else is needed.

To unpack a whole folder, press **Choose a folder**, pick it, then press **Unpack**.
Every `.exe`, `.dll` and `.sys` in it gets its own output folder. The Batch tab
lists every file with its format, findings, written file count and output
folder. Click a row to see that file's report in the other tabs. Double-click a
row to open its output folder. **Stop** ends the run after the current file.
You can also start it from the command line: `python gui.py C:\samples`.


## Output

Output goes to a new folder next to the file:

```
app_unpacked/
  report.txt           what the file is: headers, sections, imports, findings
  report.json          the same data for scripts (schema "unpack/2")
  resources/           RT_* resources, sorted by type
  resources/parsed/    string tables, dialogs, messages, manifest fields
  icons/               full .ico files rebuilt from GROUP_ICON
  version_info.txt     VERSIONINFO strings
  overlay.bin          bytes after the last section
  carved/              archives found in the overlay (zip, gzip, xz, bzip2, 7z...)
  nsis/                payload files from an NSIS installer
  pyinstaller/         CArchive entries, every PYZ module, python_version.txt
  asar/                files from an Electron app.asar
  dotnet_resources/    embedded managed resources
  symbols/             public PDB, only with --symbols
  rebuild/             app.rc, resource.h, app.def, build.txt
  disasm.txt           entry point listing, only with --disasm
  nested/              files unpacked from inside this file, only with --deep
  strings.txt          only with --strings
```

## Options

```bash
python unpack.py app.exe --list            # report only, write nothing
python unpack.py app.exe --strings         # also dump printable strings
python unpack.py app.exe --deep            # also unpack PE files found inside
python unpack.py app.exe --deep 2          # two levels down
python unpack.py app.exe --no-carve        # skip the archive search
python unpack.py app.exe --symbols         # download public PDB (needs network)
python unpack.py app.exe --disasm          # 32 instructions (needs capstone)
python unpack.py app.exe --json            # JSON on stdout
python unpack.py old.exe --diff new.exe    # what changed between two builds
python unpack.py app.exe -o build/out      # choose the output folder
python unpack.py --dir .\samples           # every .exe/.dll/.sys in a folder
```

Exit codes: `0` success, `1` one or more files failed, `2` bad arguments or a
missing file.

## What it can unpack

| Input | Result |
| --- | --- |
| Native C/C++ | Sections, imports, exports, resources, Rich header (compiler), PDB path, TLS callbacks, checksum, signature names, rebuild kit |
| .NET assembly | Runtime, assembly name, types, methods, references, embedded resources |
| PyInstaller onefile | Every archive entry; modules as `.pyc` with the correct magic |
| Electron | `app.asar` extracted to plain files (JS, HTML, JSON) |
| NSIS installer | Payload files, decompressed with zlib, bzip2 or LZMA |
| Archive in the overlay | zip, gzip, bzip2 and xz opened; 7z, RAR and CAB found and sliced |
| Go binary | Go version, main package and dependency list |
| Rust binary | rustc version and crate list |
| UPX | Named; `upx -d` unpacks it if the header was not modified |

## What it cannot unpack

There is no tool that unpacks *any* exe.

- Themida, VMProtect and Enigma keep code encrypted and run it in a virtual
  machine. Nothing static can restore it. Dump the process at run time
  (x64dbg + Scylla) and repair the import table.
- A compiler throws away source text. `.NET` and Python keep a readable
  intermediate form, so those come back close to the original. C and C++ do
  not; you get assembly and have to read it.
- Inno Setup and InstallShield payloads use a custom format. The tool names
  them and tells you to use `innoextract` or 7-Zip.
- The rebuild kit rebuilds resources and the export table, not the code.

The tool always says which case you are in, instead of failing quietly.

## Safety

The output is untrusted data from an untrusted file. Do not run anything that
comes out of it unless you know what it does.

- The tool never executes the input.
- It never writes outside the output folder; archive names are checked.
- Every run has a 512 MB write budget and a 200:1 expansion limit, so a zip
  bomb stops instead of filling the disk.
- `--symbols` is the only network access, and only when you ask for it.

## Limits to know

- No disassembly without `python -m pip install capstone`.
- The `--deep` option follows at most 8 inner PE files per file and does not
  loop on a file it already unpacked.
- Resource dialogs and string tables are parsed; menus and accelerators are
  only listed and extracted as bytes.
- `build.txt` gives commands, but the `.rc` file is not compiled by this tool.

## Layout

```
unpack.py            command line entry point
pekit/pe.py          PE headers, sections, imports, exports, Rich, PDB, TLS, signature
pekit/resources.py   resource tree, icons, version info, strings, dialogs, manifest
pekit/carve.py       embedded archive search and safe extraction
pekit/packers.py     detection, PyInstaller, PYZ, asar, Go, Rust
pekit/nsis.py        NSIS header and payload reader
pekit/dotnet.py      .NET metadata tables and embedded resources
pekit/rebuild.py     resource script, header and export list
pekit/diff.py        compare two builds
pekit/symbols.py     Microsoft symbol server lookup
pekit/disasm.py      optional capstone listing
pekit/report.py      text and JSON report
pekit/util.py        names, sizes, entropy, strings, write budget
tests/               unit tests (no network, no fixtures needed)
```

## Tests

```bash
python -m unittest discover -s tests -t . -v
```

The tests build a small PE file themselves, so they need no samples. A few
tests use files from the Windows folder and skip when those are not present.
