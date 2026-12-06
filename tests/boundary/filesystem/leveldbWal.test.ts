import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, it } from "vitest";
import { parseBinaryTarget } from "../../../src/application/BinaryTargetResolver.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { inventoryArtifact } from "../../fixtures/artifactInventory.js";
import { extractArtifact } from "../../../src/artifacts/extraction/ArtifactExtraction.js";
import { ArtifactResourceScope } from "../../../src/resources/ArtifactResourceScope.js";
import { buildLeveldbLog } from "../../../src/domain/leveldb/leveldbLog.fixture.js";

it("routes, inventories and extracts a Chromium LevelDB write-ahead log", async () => {
  const root = await createTestTempDirectory("rea-leveldb-fs-");
  const path = join(root, "000003.log");
  await writeFile(
    path,
    buildLeveldbLog({
      batches: [
        {
          sequence: 7,
          records: [{ userKey: "alpha", value: "one" }, { userKey: "beta" }],
        },
      ],
    }),
  );

  expect(await parseBinaryTarget(path)).toMatchObject({
    ok: true,
    value: { kind: "archive", format: "leveldb-wal" },
  });

  const inventory = await inventoryArtifact(path);
  expect(inventory.manifest.root_format).toBe("leveldb-wal");
  const records = inventory.occurrences.flatMap((occurrence) =>
    occurrence.format_metadata?.kind === "leveldb-wal-record"
      ? [occurrence]
      : [],
  );
  expect(records.map((record) => record.logical_path)).toEqual([
    "batches/000000/records/000000-616c706861#7",
    "batches/000000/records/000001-62657461#8.deleted",
  ]);

  const scope = new ArtifactResourceScope();
  const outputRoot = join(root, "extracted");
  try {
    const extraction = await extractArtifact({
      inputPath: path,
      inputFormat: "leveldb-wal",
      outputRoot,
      environment: process.env,
      integrityPolicy: "fail",
      resourceScope: scope,
    });
    expect(extraction.artifacts).toHaveLength(2);
    expect(
      await readFile(
        join(outputRoot, "batches/000000/records/000000-616c706861#7"),
        "utf8",
      ),
    ).toBe("one");
    // A tombstone extracts as zero bytes; its name carries the deletion.
    expect(
      await readFile(
        join(outputRoot, "batches/000000/records/000001-62657461#8.deleted"),
      ),
    ).toHaveLength(0);
  } finally {
    await scope.close();
  }
});
