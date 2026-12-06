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
import { buildProfile } from "../../fixtures/provisioningProfile.js";

it("reads an Apple provisioning profile over MCP without changing it", async ({
  mcp,
}) => {
  const root = await createTestTempDirectory("rea-provisionprofile-mcp-");
  const path = join(root, "embedded.mobileprovision");
  const bytes = buildProfile();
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
  expect(inspection.subject.root_format).toBe("apple-provisioning-profile");
  const inventory = artifactInventoryResultSchema.parse(
    inspection.substeps.find((step) => step.operation === "inventory_artifact")
      ?.evidence.normalized_result,
  );
  expect(
    inventory.occurrences.find((row) => row.logical_path === ".")
      ?.format_metadata,
  ).toMatchObject({
    kind: "apple-provisioning-profile",
    wrapper: "cms-signed-data",
    expiration_date: "2030-01-01T00:00:00.000Z",
    classification: { candidates: ["development", "ad-hoc"] },
  });
  expect(
    inventory.occurrences.flatMap((row) =>
      row.format_metadata?.kind === "apple-provisioning-profile-member"
        ? [row.logical_path]
        : [],
    ),
  ).toEqual(["certificates/000000.der", "payload.plist"]);
  expect(Buffer.compare(await readFile(path), bytes)).toBe(0);
});
