import { expect, it } from "vitest";
import {
  DEFAULT_LEVELDB_LOG_LIMITS,
  parseLeveldbWriteBatch,
  readLeveldbLog,
} from "./leveldbLog.js";
import { buildLeveldbLog, writeBatchBytes } from "./leveldbLog.fixture.js";

it("reads full-frame batches with sequences, values and deletions", () => {
  const result = readLeveldbLog(
    buildLeveldbLog({
      batches: [
        {
          sequence: 100,
          records: [{ userKey: "alpha", value: "one" }, { userKey: "beta" }],
        },
        { sequence: 104, records: [{ userKey: "gamma", value: "three" }] },
      ],
    }),
  );
  expect(result.ok).toBe(true);
  if (!result.ok) return;
  expect(result.value.corruptBatches).toBe(0);
  expect(result.value.droppedBlocks).toBe(0);
  expect(result.value.batches.length).toBe(2);
  expect(result.value.batches[0]).toMatchObject({ sequence: 100 });
  expect(
    result.value.batches[0]?.records.map((record) => [
      record.userKey.toString("utf8"),
      record.value?.toString("utf8") ?? null,
    ]),
  ).toEqual([
    ["alpha", "one"],
    ["beta", null],
  ]);
});

it("reassembles a batch fragmented across a block boundary", () => {
  const result = readLeveldbLog(
    buildLeveldbLog({
      fragment: true,
      batches: [
        {
          sequence: 7,
          records: [{ userKey: "key", value: "v".repeat(100) }],
        },
      ],
      padToBlock: true,
    }),
  );
  expect(result.ok).toBe(true);
  if (!result.ok) return;
  expect(result.value.batches.length).toBe(1);
  expect(result.value.batches[0]?.records[0]?.value?.length).toBe(100);
});

it("reports a frame with a bad CRC as a dropped block, not a failure", () => {
  const result = readLeveldbLog(
    buildLeveldbLog({
      corruptLastCrc: true,
      batches: [
        { sequence: 1, records: [{ userKey: "a", value: "1" }] },
        { sequence: 2, records: [{ userKey: "b", value: "2" }] },
      ],
    }),
  );
  expect(result.ok).toBe(true);
  if (!result.ok) return;
  expect(result.value.batches.length).toBe(1);
  expect(result.value.batches[0]?.sequence).toBe(1);
  expect(result.value.droppedBlocks).toBe(1);
});

it("skips zeroed preallocation padding inside a block", () => {
  const result = readLeveldbLog(
    buildLeveldbLog({
      padToBlock: true,
      batches: [{ sequence: 3, records: [{ userKey: "x", value: "y" }] }],
    }),
  );
  expect(result.ok).toBe(true);
  if (!result.ok) return;
  expect(result.value.batches.length).toBe(1);
  expect(result.value.droppedBlocks).toBe(0);
});

it("refuses a log past the byte admission and batches past the record admission", () => {
  const log = buildLeveldbLog({
    batches: [{ sequence: 1, records: [{ userKey: "a", value: "1" }] }],
  });
  const tooBig = readLeveldbLog(log, {
    ...DEFAULT_LEVELDB_LOG_LIMITS,
    logBytes: log.length - 1,
  });
  expect(tooBig.ok).toBe(false);
  const tooMany = readLeveldbLog(log, {
    ...DEFAULT_LEVELDB_LOG_LIMITS,
    recordCount: 0,
  });
  expect(tooMany.ok).toBe(false);
});

it("rejects a WriteBatch whose framing does not parse", () => {
  expect(parseLeveldbWriteBatch(Buffer.alloc(4), 0)).toBeUndefined();
  const batch = writeBatchBytes(9, [{ userKey: "a", value: "1" }]);
  // Trailing bytes past the declared records are a bad batch.
  expect(
    parseLeveldbWriteBatch(Buffer.concat([batch, Buffer.from([0])]), 0),
  ).toBeUndefined();
});
