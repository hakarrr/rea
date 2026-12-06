# Python wheels

Use `inspect_python_wheel` to read a local Python wheel (`.whl`) without
importing, installing, or executing anything and without contacting a package
index.

```sh
rea inspect-python-wheel /absolute/path/to/demo_pkg-1.2.3-py3-none-any.whl --json
```

MCP accepts `{ "path": "/absolute/path/to/demo.whl" }` and optional budgets. CLI
paths may be relative to the current directory; MCP paths must be absolute.

The wheel must be a ZIP archive with exactly one root `*.dist-info` directory.
No such directory, or several, succeeds with the contents inventory, null
metadata and a limitation that says why.

The report carries:

- `metadata`: Name, Version, Summary, Requires-Python, Requires-Dist,
  Provides-Extra, License and License-Expression from `METADATA`, as spelled
  there. Absent fields are null.
- `wheel`: Wheel-Version, Generator, Root-Is-Purelib, Build and each `Tag`
  split into python, abi and platform parts. A tag that does not have three
  parts keeps its raw text with null parts.
- `entry_points`: every group, name and value from `entry_points.txt`,
  including `console_scripts` and `gui_scripts`.
- `contents`: every file in the archive with its sizes, an encrypted flag and
  a kind: `python_module`, `bytecode`, `native_extension`, `dist_info`, `data`
  or `other`. The kind comes from the path only.
- `record`: how `RECORD` agrees with the archive. Findings name rows missing
  from the archive, archive files `RECORD` does not list (`RECORD`,
  `RECORD.jws` and `RECORD.p7s` are exempt), duplicate and unsafe paths, size
  disagreements, rows with no hash or an unsupported algorithm, and digests
  that do not match. `verified`, `mismatched` and `unverified` count rows.
- `coverage`: ZIP listing coverage, entries listed, metadata bytes decoded and
  member bytes hashed. Coverage is `partial` when a digest was not checked
  because of a budget, an encrypted member or a duplicate name, or when
  `METADATA`, `WHEEL` or `RECORD` could not be read.

## Budgets

| Parameter            | Default | Range           | What it bounds                                                             |
| -------------------- | ------- | --------------- | -------------------------------------------------------------------------- |
| `max_file_bytes`     | 256 MiB | 16 B to 512 MiB | The wheel read.                                                            |
| `max_entries`        | 4096    | 1 to 65536      | ZIP entries listed, and `RECORD` findings kept. Past it the call fails.    |
| `max_metadata_bytes` | 1 MiB   | 1 B to 16 MiB   | Decoded size of each of `METADATA`, `WHEEL`, `entry_points.txt`, `RECORD`. |
| `max_hash_bytes`     | 64 MiB  | 1 B to 512 MiB  | Total decoded bytes hashed. Members past it stay unverified and are named. |

Exceeding `max_file_bytes`, `max_entries` or `max_metadata_bytes` fails without
partial success and names the budget to raise. Exceeding `max_hash_bytes` does
not fail: the report says which members were not checked.

## What this does not show

`METADATA`, `WHEEL` and `RECORD` are claims the archive makes about itself. A
matching digest shows a member agrees with `RECORD`, not that `RECORD` is
trustworthy, since whoever built the wheel also wrote it. Only `sha256`,
`sha384` and `sha512` digests are recomputed. Kinds and tags are read from names
and text; nothing says what the code does or that it is safe. Nothing is
extracted to disk.
