# InstallShield header

Use `inspect_installshield_header` to detect an InstallShield cabinet header in
an explicit local `data1.hdr` or `data1.cab` and read what its common header and
cabinet descriptor declare. No extraction, Windows host, or installer execution
is required.

```sh
rea inspect-installshield-header /absolute/path/to/data1.hdr --json
```

MCP accepts `{ "path": "/absolute/path/to/data1.hdr" }` and an optional
`max_file_bytes`. CLI paths may be relative to the current directory; MCP paths
must be absolute. The default read budget is 64 MiB, so a larger `data1.cab`
needs a larger `max_file_bytes`; `data1.hdr` is usually small.

The file must start with the `ISc(` signature. A file that starts with `MSCF` is
a Microsoft Cabinet and is refused as a different format.

The report carries:

- `version`, the raw version word, with `version_scheme` and `major_version`.
  A top byte of 1 keeps the major version in bits 12 to 15. A top byte of 2 or 4
  keeps the release times 100 in the low 16 bits. Any other top byte is
  `unmapped` and `major_version` is null.
- `volume_info`, `descriptor_offset` and `descriptor_size` from the common header.
- The cabinet descriptor's `file_table_offset`, `file_table_size`, its repeat
  and whether the two sizes agree, `directory_count` and `file_count`.
- `file_group_count` and `component_count`: how many of the 71 file group and 71
  component offsets are set.

A descriptor or file table that leaves the file is `truncated`. A common header
with no descriptor size is `malformed`. A mismatch between the two declared file
table sizes is reported, not refused.

This reader does not decode file names, file groups, components, volume
headers or compressed data, and it extracts nothing. It does not inspect a
`setup.exe` wrapper, `setup.inx` InstallScript bytecode or embedded MSI
packages. The layout follows the cabinet format the unshield project documents
and is checked against synthetic fixtures, not real installers.
