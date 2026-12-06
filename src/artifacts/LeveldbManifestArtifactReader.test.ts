import { writeFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, it } from "vitest";

import { buildLeveldbManifest } from "../domain/leveldb/leveldbManifest.fixture.js";
import { buildLeveldbLog } from "../domain/leveldb/leveldbLog.fixture.js";
import { createTestTempDirectory } from "../../tests/fixtures/temporaryDirectory.js";
import { scanCanonicalArtifactInventory } from "../../tests/fixtures/artifactInventory.js";

const scanManifest = async (
  name: string,
  bytes: Buffer,
): ReturnType<typeof scanCanonicalArtifactInventory> => {
  const directory = await createTestTempDirectory("rea-leveldb-manifest-");
  const path = join(directory, name);
  await writeFile(path, bytes);
  return scanCanonicalArtifactInventory(path);
};

const EDITS = [
  {
    comparator: "leveldb.BytewiseComparator" as const,
    logNumber: 9,
    nextFileNumber: 11,
    lastSequence: 104,
  },
  {
    newFiles: [
      {
        level: 0,
        fileNumber: 5,
        fileSize: 42_100,
        smallestKey: "alpha",
        largestKey: "omega",
      },
    ],
    deletedFiles: [{ level: 1, fileNumber: 3 }],
  },
];

it("recognizes a MANIFEST by its first edit and lists each edit", async () => {
  const inventory = await scanManifest(
    "MANIFEST-000009",
    buildLeveldbManifest({ edits: EDITS }),
  );
  expect(inventory.manifest.root_format).toBe("leveldb-manifest");
  expect(inventory.occurrences[0]?.format_metadata).toMatchObject({
    kind: "leveldb-manifest",
    edits: 2,
    corrupt_edits: 0,
    dropped_blocks: 0,
    comparator: "leveldb.BytewiseComparator",
    log_number: 9,
    next_file_number: 11,
    last_sequence: 104,
  });
  expect(
    inventory.occurrences[0]?.format_metadata?.kind === "leveldb-manifest"
      ? inventory.occurrences[0].format_metadata.live_files
      : [],
  ).toEqual([
    {
      level: 0,
      file_number: 5,
      file_size: 42_100,
      smallest_key_hex: "616c706861",
      largest_key_hex: "6f6d656761",
    },
  ]);
  const edits = inventory.occurrences.flatMap((occurrence) =>
    occurrence.format_metadata?.kind === "leveldb-manifest-edit"
      ? [occurrence.format_metadata]
      : [],
  );
  expect(edits.map((edit) => edit.edit)).toEqual([0, 1]);
  expect(edits[0]?.tags).toEqual([
    "comparator",
    "log_number",
    "next_file_number",
    "last_sequence",
  ]);
  expect(edits[1]?.tags).toEqual(["deleted_file", "new_file"]);
  const paths = inventory.occurrences
    .map((occurrence) => occurrence.logical_path)
    .filter((path) => path.startsWith("edits/"));
  expect(paths).toEqual(["edits/000000", "edits/000001"]);
});

it("keeps a WAL claimed as leveldb-wal, not a manifest", async () => {
  const inventory = await scanManifest(
    "000003.log",
    buildLeveldbLog({
      batches: [{ sequence: 1, records: [{ userKey: "a", value: "b" }] }],
    }),
  );
  expect(inventory.manifest.root_format).toBe("leveldb-wal");
});

it("drops a corrupt trailing frame and reports the loss", async () => {
  const inventory = await scanManifest(
    "MANIFEST-000010",
    buildLeveldbManifest({ edits: EDITS, corruptLastCrc: true }),
  );
  expect(inventory.manifest.root_format).toBe("leveldb-manifest");
  expect(inventory.occurrences[0]?.format_metadata).toMatchObject({
    kind: "leveldb-manifest",
    edits: 1,
    dropped_blocks: 1,
  });
});
