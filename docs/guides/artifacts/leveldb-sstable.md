# LevelDB tables

REA inventories one LevelDB sorted table (`.ldb` or `.sst`) locally, as used by
Chromium for IndexedDB, Local Storage and other profile stores. It does not
open a database directory, replay a write-ahead log or reconcile sequence
numbers across files.

## Inspect a table

```bash
rea inspect-artifact /artifacts/000005.ldb --json
```

The format name is `leveldb-sstable`. A table is recognized by its 48-byte
footer, whose last eight bytes are the table magic, so recognition reads the
file's suffix. The root occurrence's `format_metadata` carries data block,
record, value and deletion counts, and the oldest and newest sequence numbers.

Each record is a child member named `records/<index>-<user key hex>#<sequence>`,
with `.deleted` appended for a tombstone. Record metadata gives the user key in
hex, sequence, value type, value length and the block it lives in. A tombstone
opens as zero bytes.

## What is verified

Every block is checked against its masked CRC32C trailer. Snappy blocks are
decoded under a bounded decoder. Opening a record re-reads and re-verifies its
block. A failed checksum or an unsupported compression type refuses the table
with the failing block offset.

## Limits

| Parameter                                      | Default | Bounds                                 |
| ---------------------------------------------- | ------- | -------------------------------------- |
| `artifact_limits.leveldb_sstable.table_bytes`  | 64 MiB  | The whole table file                   |
| `artifact_limits.leveldb_sstable.block_bytes`  | 16 MiB  | One stored or decoded block            |
| `artifact_limits.leveldb_sstable.record_count` | 100,000 | Retained records (tracks member count) |

A refusal reports the exceeded field in `details.reader_limit`.
