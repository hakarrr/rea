# LevelDB MANIFESTs

REA inventories one LevelDB MANIFEST (`MANIFEST-*`) locally, as used by
Chromium for IndexedDB, Local Storage and other profile stores. It does not
open a database directory, follow the CURRENT file or decide which key is
live across the table files the MANIFEST names.

## Inspect a MANIFEST

```bash
rea inspect-artifact /artifacts/MANIFEST-000009 --json
```

The format name is `leveldb-manifest`. A MANIFEST shares the write-ahead
log's framing; it is recognized when its first frame's payload decodes as a
VersionEdit naming a leveldb comparator. The root occurrence's
`format_metadata` carries edit counts, the comparator, log and file-number
counters, the last sequence and the live (added minus deleted) table files
with their internal-key ranges as hex.

Each VersionEdit is a child member named `edits/<index>`, opening to its raw
payload bytes. Edit metadata gives the record position, the wire names of the
tags the edit sets, and its new-file, deleted-file and compact-pointer
counts.

## What is verified

The MANIFEST is read as 32 KiB blocks of framed records. Every frame's masked
CRC32C is checked. A bad or short frame drops the rest of its block, and the
loss is reported in the root metadata and the coverage limitations instead of
failing the MANIFEST.

## Limits

| Parameter                                         | Default | Bounds                               |
| ------------------------------------------------- | ------- | ------------------------------------ |
| `artifact_limits.leveldb_manifest.manifest_bytes` | 64 MiB  | The whole MANIFEST file              |
| `artifact_limits.leveldb_manifest.edit_bytes`     | 16 MiB  | One reassembled VersionEdit record   |
| `artifact_limits.leveldb_manifest.edit_count`     | 100,000 | Retained edits (tracks member count) |

A refusal reports the exceeded field in `details.reader_limit`.
