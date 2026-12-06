import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, it } from "vitest";
import { parseBinaryTarget } from "../../../src/application/BinaryTargetResolver.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { inventoryArtifact } from "../../fixtures/artifactInventory.js";
import { extractArtifact } from "../../../src/artifacts/extraction/ArtifactExtraction.js";
import { ArtifactResourceScope } from "../../../src/resources/ArtifactResourceScope.js";
import { buildLeveldbSstable } from "../../../src/domain/leveldb/leveldbTable.fixture.js";

it("routes, inventories and extracts a Chromium LevelDB table", async () => {
  const root = await createTestTempDirectory("rea-leveldb-fs-");
  const path = join(root, "000005.ldb");
  await writeFile(
    path,
    buildLeveldbSstable({
      records: [
        { userKey: "alpha", sequence: 7, type: "value", value: "one" },
        { userKey: "beta", sequence: 9, type: "deletion" },
      ],
    }),
  );

  expect(await parseBinaryTarget(path)).toMatchObject({
    ok: true,
    value: { kind: "archive", format: "leveldb-sstable" },
  });

  const inventory = await inventoryArtifact(path);
  expect(inventory.manifest.root_format).toBe("leveldb-sstable");
  const records = inventory.occurrences.flatMap((occurrence) =>
    occurrence.format_metadata?.kind === "leveldb-sstable-record"
      ? [occurrence]
      : [],
  );
  expect(records.map((record) => record.logical_path)).toEqual([
    "records/000000-616c706861#7",
    "records/000001-62657461#9.deleted",
  ]);

  const scope = new ArtifactResourceScope();
  const outputRoot = join(root, "extracted");
  try {
    const extraction = await extractArtifact({
      inputPath: path,
      inputFormat: "leveldb-sstable",
      outputRoot,
      environment: process.env,
      integrityPolicy: "fail",
      resourceScope: scope,
    });
    expect(extraction.artifacts).toHaveLength(2);
    expect(
      await readFile(join(outputRoot, "records/000000-616c706861#7"), "utf8"),
    ).toBe("one");
    // A tombstone extracts as zero bytes; its name carries the deletion.
    expect(
      await readFile(join(outputRoot, "records/000001-62657461#9.deleted")),
    ).toHaveLength(0);
  } finally {
    await scope.close();
  }
});
