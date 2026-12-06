# Sysdiagnose archives

Use `inspect_sysdiagnose_bundle` to list the members of a local sysdiagnose
archive (`.zip`, `.tar` or `.tar.gz`) by name. It does not extract, parse or
execute any member and does not contact a device.

```sh
rea inspect-sysdiagnose-bundle /absolute/path/to/sysdiagnose_2026.01.02_iPhone-OS.tar.gz --json
```

MCP accepts `{ "path": "/absolute/path/to/sysdiagnose.tar.gz" }` and optional
budgets. CLI paths may be relative to the current directory; MCP paths must be
absolute.

The report carries:

- `packaging`: `zip`, `tar` or `tar.gz`, chosen from the file's leading bytes.
- `bundle_root`: the single top-level folder every member sits under, or null.
- `entry_count`, `files`, `directories` and `total_file_bytes`: totals over every
  inventoried member. Sizes are the sizes the archive declares.
- `families`: file and byte counts per family: `unified_log_archive`,
  `crash_report`, `spin_report`, `panic_log`, `system_profile`,
  `process_snapshot`, `network_diagnostics` and `other`.
- `entries`: up to `max_listed_entries` members with path, kind (`file`,
  `directory` or `symlink`), size and family. `entries_truncated` says more
  members exist. Per-member modification times are not reported.
- `coverage`: the archive listing status and the number of members inventoried.
  It is `partial` when the container ends unexpectedly or tar members of an
  unsupported kind (hard link, device, FIFO, sparse) were omitted.

## Budgets

| Parameter            | Default | Range         | What it bounds                                                  |
| -------------------- | ------- | ------------- | --------------------------------------------------------------- |
| `max_file_bytes`     | 1 GiB   | 16 B to 4 GiB | The archive read.                                               |
| `max_entries`        | 50000   | 1 to 1048576  | Members inventoried. Past it the call fails.                    |
| `max_listed_entries` | 2000    | 1 to 1048576  | Members returned in `entries`. Counts still cover every member. |

Exceeding `max_file_bytes` or `max_entries` fails without partial success and
names the budget to raise. Exceeding `max_listed_entries` does not fail:
`entries_truncated` is true.

## What this does not show

Families come from member names only. A name that matches does not show the
member holds that kind of data, and a member with an unfamiliar name lands in
`other`. Nested archives are listed as ordinary members and are never opened.
Recognized artifacts such as `.ips` crash reports, `.logarchive` folders or
`ps.txt` are not parsed here; use the matching inspection tool on an extracted
copy. Delegating from this inventory to those parsers is planned as a follow-up.
