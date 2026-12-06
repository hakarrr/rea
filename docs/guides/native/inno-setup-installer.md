# Inno Setup installer

Use `inspect_inno_setup_installer` to detect an Inno Setup installer in an
explicit local PE32 or PE32+ image and read what its loader and setup header
declare. No disassembler, Windows host, or installer execution is required.

```sh
rea inspect-inno-setup-installer /absolute/path/to/setup.exe --json
```

MCP accepts `{ "path": "/absolute/path/to/setup.exe" }` and an optional
`max_file_bytes`. CLI paths may be relative to the current directory; MCP paths
must be absolute.

The reader finds the loader offset table in one of two places. Inno Setup 5.1.5
and later store it in the numeric `RT_RCDATA` resource 11111. Older releases
store a pointer at file offset 0x30: the word `Inno`, the table offset, and its
bitwise complement. The resource wins when both exist. The table must start with
a known magic. A PE with neither location is refused as not an Inno Setup
installer.

The report carries:

- `loader`: where the table was found (`location`, `offset`), its `magic` and
  the earliest release that writes it (`since`), the exe, header and data
  offsets, the exe sizes and checksum algorithm, and `table_checksum`
  (`valid`, `mismatch`, or `absent` before 4.0.10). A mismatch is reported and
  does not stop the read.
- `setup`: the setup header version string, the parsed `version`, `unicode`
  (a `(u)` suffix) and `isx` (an Inno Setup Extensions build).
  `legacy_version_string` marks the 12-byte form of releases before 1.3.
- `header_block`: how the setup header block is framed. Releases from 4.0.9 use a
  CRC32, a stored size and a compressed flag (`sized`), and `checksum` says
  whether that CRC32 matches. Earlier releases use two sizes (`legacy_sizes`)
  and the checksum is `unchecked`. `compression` is `none`, `zlib` or `lzma1`,
  taken from the declared flag and the version.

A table, version string or block that leaves the file is `truncated`. An
unknown loader magic or a version string that does not name Inno Setup is
`unrecognized`. A pointer whose complement does not match, or a version string
with no version number, is `malformed`.

This reader does not decompress the header block. Files, registry entries, run
entries and Pascal Script are not inventoried, and the executable and file data
are located by offset, not read. The layouts follow the formats the innoextract
project documents and are checked against synthetic fixtures, not real
installers. Use `inspect_pe_overlay` for the layout of the bytes after the image.
