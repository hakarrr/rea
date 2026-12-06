import { writeFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, it } from "vitest";

import { buildLeveldbSstable } from "../domain/leveldb/leveldbTable.fixture.js";
import { createTestTempDirectory } from "../../tests/fixtures/temporaryDirectory.js";
import { scanCanonicalArtifactInventory } from "../../tests/fixtures/artifactInventory.js";

const scanTable = async (
  name: string,
  bytes: Buffer,
): ReturnType<typeof scanCanonicalArtifactInventory> => {
  const directory = await createTestTempDirectory("rea-leveldb-sstable-");
  const path = join(directory, name);
  await writeFile(path, bytes);
  return scanCanonicalArtifactInventory(path);
};

it("recognizes a LevelDB table by its footer and lists each record", async () => {
  const inventory = await scanTable(
    "000005.ldb",
    buildLeveldbSstable({
      records: [
        { userKey: "alpha", sequence: 7, type: "value", value: "one" },
        { userKey: "beta", sequence: 9, type: "deletion" },
      ],
    }),
  );
  expect(inventory.manifest.root_format).toBe("leveldb-sstable");
  expect(inventory.occurrences[0]).toMatchObject({
    artifact_format: "leveldb-sstable",
  });
  expect(inventory.occurrences[0]?.format_metadata).toMatchObject({
    kind: "leveldb-sstable",
    records: 2,
    value_records: 1,
    deletion_records: 1,
    oldest_sequence: 7,
    newest_sequence: 9,
  });
  const records = inventory.occurrences.flatMap((occurrence) =>
    occurrence.format_metadata?.kind === "leveldb-sstable-record"
      ? [occurrence.format_metadata]
      : [],
  );
  expect(records.map((record) => [record.sequence, record.value_type])).toEqual(
    [
      [7, "value"],
      [9, "deletion"],
    ],
  );
});

it("reads Snappy-compressed blocks", async () => {
  const inventory = await scanTable(
    "000006.ldb",
    buildLeveldbSstable({
      snappy: true,
      records: [
        {
          userKey: "key",
          sequence: 1,
          type: "value",
          value: "value ".repeat(50),
        },
      ],
    }),
  );
  expect(inventory.manifest.root_format).toBe("leveldb-sstable");
});
