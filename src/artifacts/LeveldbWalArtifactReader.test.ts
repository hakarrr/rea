import { writeFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, it } from "vitest";

import { buildLeveldbLog } from "../domain/leveldb/leveldbLog.fixture.js";
import { createTestTempDirectory } from "../../tests/fixtures/temporaryDirectory.js";
import { scanCanonicalArtifactInventory } from "../../tests/fixtures/artifactInventory.js";

const scanLog = async (
  name: string,
  bytes: Buffer,
): ReturnType<typeof scanCanonicalArtifactInventory> => {
  const directory = await createTestTempDirectory("rea-leveldb-wal-");
  const path = join(directory, name);
  await writeFile(path, bytes);
  return scanCanonicalArtifactInventory(path);
};

it("recognizes a LevelDB log by its first frame and lists each record", async () => {
  const inventory = await scanLog(
    "000003.log",
    buildLeveldbLog({
      batches: [
        {
          sequence: 11,
          records: [{ userKey: "alpha", value: "one" }, { userKey: "beta" }],
        },
        { sequence: 20, records: [{ userKey: "gamma", value: "three" }] },
      ],
    }),
  );
  expect(inventory.manifest.root_format).toBe("leveldb-wal");
  expect(inventory.occurrences[0]).toMatchObject({
    artifact_format: "leveldb-wal",
  });
  expect(inventory.occurrences[0]?.format_metadata).toMatchObject({
    kind: "leveldb-wal",
    batches: 2,
    records: 3,
    corrupt_batches: 0,
    dropped_blocks: 0,
    oldest_sequence: 11,
    newest_sequence: 20,
  });
  const records = inventory.occurrences.flatMap((occurrence) =>
    occurrence.format_metadata?.kind === "leveldb-wal-record"
      ? [occurrence.format_metadata]
      : [],
  );
  expect(records.map((record) => [record.sequence, record.batch])).toEqual([
    [11, 0],
    [12, 0],
    [20, 1],
  ]);
  const paths = inventory.occurrences
    .map((occurrence) => occurrence.logical_path)
    .filter((path) => path.includes("/records/"));
  expect(paths).toEqual([
    "batches/000000/records/000000-616c706861#11",
    "batches/000000/records/000001-62657461#12.deleted",
    "batches/000001/records/000000-67616d6d61#20",
  ]);
});

it("opens a deletion record as zero bytes instead of refusing it", async () => {
  const inventory = await scanLog(
    "000004.log",
    buildLeveldbLog({
      batches: [{ sequence: 3, records: [{ userKey: "gone" }] }],
    }),
  );
  expect(inventory.manifest.root_format).toBe("leveldb-wal");
  const deletion = inventory.occurrences.find(
    (occurrence) => occurrence.format_metadata?.kind === "leveldb-wal-record",
  );
  expect(deletion?.logical_path.endsWith(".deleted")).toBe(true);
});

it("reads a batch fragmented across a block boundary", async () => {
  const inventory = await scanLog(
    "000005.log",
    buildLeveldbLog({
      fragment: true,
      fragmentBatch: 1,
      batches: [
        { sequence: 1, records: [{ userKey: "head", value: "x" }] },
        {
          sequence: 2,
          records: [{ userKey: "wide", value: "value ".repeat(5000) }],
        },
      ],
    }),
  );
  expect(inventory.manifest.root_format).toBe("leveldb-wal");
  expect(inventory.occurrences[0]?.format_metadata).toMatchObject({
    kind: "leveldb-wal",
    batches: 2,
    records: 2,
    dropped_blocks: 0,
  });
});
