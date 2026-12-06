# LevelDB write-ahead logs

REA inventories one LevelDB write-ahead log (`.log`) locally, as used by
Chromium for IndexedDB, Local Storage and other profile stores. It does not
open a database directory, read the MANIFEST or decide which record is live
across files.

## Inspect a log

```bash
rea inspect-artifact /artifacts/000003.log --json
```

The format name is `leveldb-wal`. A log is recognized when its first frame
fits the route's bounded prefix and its masked CRC32C verifies. The root
occurrence's `format_metadata` carries batch and record counts, corrupt batch
and dropped block counts, and the oldest and newest sequence numbers.

Each record is a child member named
`batches/<batch>/records/<index>-<user key hex>#<sequence>`, with `.deleted`
appended for a deletion. Record metadata gives the user key in hex, sequence,
batch and value length. A deletion opens as zero bytes.

## What is verified

The log is read as 32 KiB blocks of framed records. Every frame's masked
CRC32C is checked and fragmented batches are reassembled. A bad or short frame
drops the rest of its block, and the loss is reported in the root metadata and
the coverage limitations instead of failing the log. Zeroed preallocation at
the end of a block is skipped.

## Limits

| Parameter                                  | Default | Bounds                                 |
| ------------------------------------------ | ------- | -------------------------------------- |
| `artifact_limits.leveldb_wal.log_bytes`    | 64 MiB  | The whole log file                     |
| `artifact_limits.leveldb_wal.batch_bytes`  | 16 MiB  | One reassembled WriteBatch             |
| `artifact_limits.leveldb_wal.record_count` | 100,000 | Retained records (tracks member count) |

A refusal reports the exceeded field in `details.reader_limit`.
