import { writeFile } from "node:fs/promises";
import { expect } from "vitest";
import { artifactInventoryResultSchema } from "../../src/domain/artifactGraph.js";
import { artifactInspectionResultSchema } from "../../src/domain/artifactInspection.js";
import { parseEvidence } from "../../src/domain/evidence.js";
import { buildLeveldbManifest } from "../../src/domain/leveldb/leveldbManifest.fixture.js";
import { workspaceCliTest as test } from "../support/cli/workspaceCliFixture.js";

const table = () =>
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
  });

const readInventory = (reply: unknown) => {
  const inspection = artifactInspectionResultSchema.parse(
    parseEvidence(reply).normalized_result,
  );
  return artifactInventoryResultSchema.parse(
    inspection.substeps.find((step) => step.operation === "inventory_artifact")
      ?.evidence.normalized_result,
  );
};

test("inventories a Chromium LevelDB MANIFEST and honors a raised record allowance", async ({
  cli,
  workspace,
}) => {
  const path = workspace.path("MANIFEST-000009");
  await writeFile(path, table());

  const inspect = async (recordCount?: number) => {
    const result = await cli.run({
      arguments: [
        "inspect-artifact",
        path,
        "--json",
        ...(recordCount === undefined
          ? []
          : [
              "--artifact-limits",
              JSON.stringify({
                leveldb_manifest: { edit_count: recordCount },
              }),
            ]),
      ],
    });
    return result;
  };

  const ok = await inspect();
  expect(ok.exitCode, ok.stderr + JSON.stringify(ok.json)).toBe(0);
  const inventory = readInventory(ok.json);
  expect(inventory.manifest.root_format).toBe("leveldb-manifest");
  expect(
    inventory.occurrences.find((row) => row.logical_path === ".")
      ?.format_metadata,
  ).toMatchObject({
    kind: "leveldb-manifest",
    edits: 2,
    comparator: "leveldb.BytewiseComparator",
    log_number: 9,
    last_sequence: 104,
  });

  const refused = await inspect(1);
  expect(refused.exitCode).not.toBe(0);
  expect(`${refused.stderr}${JSON.stringify(refused.json ?? "")}`).toContain(
    "artifact_limits.leveldb_manifest.edit_count",
  );
});
