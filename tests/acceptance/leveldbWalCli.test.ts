import { writeFile } from "node:fs/promises";
import { expect } from "vitest";
import { artifactInventoryResultSchema } from "../../src/domain/artifactGraph.js";
import { artifactInspectionResultSchema } from "../../src/domain/artifactInspection.js";
import { parseEvidence } from "../../src/domain/evidence.js";
import { buildLeveldbLog } from "../../src/domain/leveldb/leveldbLog.fixture.js";
import { workspaceCliTest as test } from "../support/cli/workspaceCliFixture.js";

const table = () =>
  buildLeveldbLog({
    batches: [
      {
        sequence: 7,
        records: [{ userKey: "alpha", value: "one" }, { userKey: "beta" }],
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

test("inventories a Chromium LevelDB log and honors a raised record allowance", async ({
  cli,
  workspace,
}) => {
  const path = workspace.path("000003.log");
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
                leveldb_wal: { record_count: recordCount },
              }),
            ]),
      ],
    });
    return result;
  };

  const ok = await inspect();
  expect(ok.exitCode, ok.stderr + JSON.stringify(ok.json)).toBe(0);
  const inventory = readInventory(ok.json);
  expect(inventory.manifest.root_format).toBe("leveldb-wal");
  expect(
    inventory.occurrences.find((row) => row.logical_path === ".")
      ?.format_metadata,
  ).toMatchObject({
    kind: "leveldb-wal",
    records: 2,
    oldest_sequence: 7,
    newest_sequence: 8,
  });

  const refused = await inspect(1);
  expect(refused.exitCode).not.toBe(0);
  expect(`${refused.stderr}${JSON.stringify(refused.json ?? "")}`).toContain(
    "artifact_limits.leveldb_wal.record_count",
  );
});
