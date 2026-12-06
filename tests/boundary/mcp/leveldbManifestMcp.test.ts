import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, onTestFinished } from "vitest";
import { mcpTest as it } from "../../support/mcp/mcpFixture.js";
import { ownArtifactSession } from "../../support/mcp/artifactSession.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { createTestBinarySession } from "../../fixtures/binarySession.js";
import { ArtifactProvider } from "../../../src/artifacts/ArtifactProvider.js";
import { createServer } from "../../../src/server/createServer.js";
import { parseEvidence } from "../../../src/domain/evidence.js";
import { artifactInspectionResultSchema } from "../../../src/domain/artifactInspection.js";
import { artifactInventoryResultSchema } from "../../../src/domain/artifactGraph.js";
import { buildLeveldbManifest } from "../../../src/domain/leveldb/leveldbManifest.fixture.js";

it("reads a Chromium LevelDB MANIFEST over MCP without changing it", async ({
  mcp,
}) => {
  const root = await createTestTempDirectory("rea-leveldb-mcp-");
  const path = join(root, "MANIFEST-000009");
  const bytes = buildLeveldbManifest({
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
  await writeFile(path, bytes);
  const session = createTestBinarySession(new ArtifactProvider({}));
  ownArtifactSession(session, onTestFinished);
  const client = await mcp.connect(createServer({ kind: "session", session }));
  const opened = await client.callTool({
    name: "open_binary",
    arguments: { path },
  });
  expect(opened.isError, JSON.stringify(opened.content)).not.toBe(true);
  const reply = await client.callTool({
    name: "inspect_artifact",
    arguments: {},
  });
  expect(reply.isError, JSON.stringify(reply.structuredContent)).not.toBe(true);
  const inspection = artifactInspectionResultSchema.parse(
    parseEvidence(reply.structuredContent).normalized_result,
  );
  expect(inspection.subject.root_format).toBe("leveldb-manifest");
  const inventory = artifactInventoryResultSchema.parse(
    inspection.substeps.find((step) => step.operation === "inventory_artifact")
      ?.evidence.normalized_result,
  );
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
  expect(
    inventory.occurrences.flatMap((row) =>
      row.format_metadata?.kind === "leveldb-manifest-edit"
        ? [row.logical_path]
        : [],
    ),
  ).toEqual(["edits/000000", "edits/000001"]);
  expect(Buffer.compare(await readFile(path), bytes)).toBe(0);
});
