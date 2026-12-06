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
import { buildLeveldbSstable } from "../../../src/domain/leveldb/leveldbTable.fixture.js";

it("reads a Chromium LevelDB table over MCP without changing it", async ({
  mcp,
}) => {
  const root = await createTestTempDirectory("rea-leveldb-mcp-");
  const path = join(root, "000005.ldb");
  const bytes = buildLeveldbSstable({
    records: [
      { userKey: "alpha", sequence: 7, type: "value", value: "one" },
      { userKey: "beta", sequence: 9, type: "deletion" },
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
  expect(inspection.subject.root_format).toBe("leveldb-sstable");
  const inventory = artifactInventoryResultSchema.parse(
    inspection.substeps.find((step) => step.operation === "inventory_artifact")
      ?.evidence.normalized_result,
  );
  expect(
    inventory.occurrences.find((row) => row.logical_path === ".")
      ?.format_metadata,
  ).toMatchObject({
    kind: "leveldb-sstable",
    records: 2,
    oldest_sequence: 7,
    newest_sequence: 9,
  });
  expect(
    inventory.occurrences.flatMap((row) =>
      row.format_metadata?.kind === "leveldb-sstable-record"
        ? [row.logical_path]
        : [],
    ),
  ).toEqual([
    "records/000000-616c706861#7",
    "records/000001-62657461#9.deleted",
  ]);
  expect(Buffer.compare(await readFile(path), bytes)).toBe(0);
});
