import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, it } from "vitest";
import { parseBinaryTarget } from "../../../src/application/BinaryTargetResolver.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { inventoryArtifact } from "../../fixtures/artifactInventory.js";
import { extractArtifact } from "../../../src/artifacts/extraction/ArtifactExtraction.js";
import { ArtifactResourceScope } from "../../../src/resources/ArtifactResourceScope.js";
import { buildLeveldbManifest } from "../../../src/domain/leveldb/leveldbManifest.fixture.js";

it("routes, inventories and extracts a Chromium LevelDB MANIFEST", async () => {
  const root = await createTestTempDirectory("rea-leveldb-fs-");
  const path = join(root, "MANIFEST-000009");
  await writeFile(
    path,
    buildLeveldbManifest({
      edits: [
        {
          comparator: "leveldb.BytewiseComparator",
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
      ],
    }),
  );

  expect(await parseBinaryTarget(path)).toMatchObject({
    ok: true,
    value: { kind: "archive", format: "leveldb-manifest" },
  });

  const inventory = await inventoryArtifact(path);
  expect(inventory.manifest.root_format).toBe("leveldb-manifest");
  const records = inventory.occurrences.flatMap((occurrence) =>
    occurrence.format_metadata?.kind === "leveldb-manifest-edit"
      ? [occurrence]
      : [],
  );
  expect(records.map((record) => record.logical_path)).toEqual([
    "edits/000000",
    "edits/000001",
  ]);

  const scope = new ArtifactResourceScope();
  const outputRoot = join(root, "extracted");
  try {
    const extraction = await extractArtifact({
      inputPath: path,
      inputFormat: "leveldb-manifest",
      outputRoot,
      environment: process.env,
      integrityPolicy: "fail",
      resourceScope: scope,
    });
    expect(extraction.artifacts).toHaveLength(2);
    // An edit extracts as its raw VersionEdit payload bytes.
    const first = await readFile(join(outputRoot, "edits/000000"));
    expect(first[0]).toBe(1); // the comparator tag
    expect(first.toString("utf8")).toContain("leveldb.BytewiseComparator");
  } finally {
    await scope.close();
  }
});
