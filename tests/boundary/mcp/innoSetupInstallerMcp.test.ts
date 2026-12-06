import { withCanonicalOutputSchema } from "../../fixtures/canonicalOutputSchema.js";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect } from "vitest";
import { contractNamed } from "../../../src/cli/contractCliDescription.js";
import { BINARY_DIAGNOSTICS_TOOL_CONTRACTS } from "../../../src/contracts/native/binaryDiagnosticsToolContracts.js";
import { innoInstallerImage } from "../../../src/native/pe/InnoSetupInstaller.fixture.js";
import { createServer } from "../../../src/server/createServer.js";
import { createTestBinarySession } from "../../fixtures/binarySession.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { mcpTest } from "../../support/mcp/mcpFixture.js";

const innoContract = contractNamed(
  BINARY_DIAGNOSTICS_TOOL_CONTRACTS,
  "inspect_inno_setup_installer",
);

mcpTest(
  "advertises and reads an Inno Setup installer without executing or changing the image",
  async ({ mcp }) => {
    const session = createTestBinarySession(() => {
      throw new Error("Must not start a deep provider");
    });
    const client = await mcp.connect(
      createServer({ kind: "session", session }),
    );
    try {
      const definition = (await client.listTools()).tools.find(
        (tool) => tool.name === "inspect_inno_setup_installer",
      );
      if (definition === undefined)
        throw new Error("Missing advertised contract");
      expect(definition.annotations).toMatchObject({
        readOnlyHint: false,
        idempotentHint: true,
      });
      const root = await createTestTempDirectory("rea-inno-installer-mcp-");
      const path = join(root, "app.exe");
      const bytes = innoInstallerImage();
      await writeFile(path, bytes);
      const response = await client.callTool(
        { name: "inspect_inno_setup_installer", arguments: { path } },
        { toolDefinition: withCanonicalOutputSchema(definition) },
      );
      expect(response.isError, JSON.stringify(response.content)).not.toBe(true);
      const evidence = innoContract.outputSchema.parse(
        response.structuredContent,
      );
      expect(evidence.parameters).toEqual({ path });
      expect(evidence.normalized_result).toMatchObject({
        loader: { location: "pe_resource", magic: "nS5W7dT-5.1.5" },
        setup: { version: "5.5.6", unicode: true },
        header_block: { framing: "sized", compression: "none" },
      });
      expect(Buffer.compare(await readFile(path), bytes)).toBe(0);
      const tooSmall = await client.callTool(
        {
          name: "inspect_inno_setup_installer",
          arguments: { path, max_file_bytes: 64 },
        },
        { toolDefinition: withCanonicalOutputSchema(definition) },
      );
      expect(tooSmall.isError).toBe(true);
      const tooSmallText = tooSmall.content[0];
      expect(tooSmallText?.type).toBe("text");
      expect(
        JSON.parse(tooSmallText?.type === "text" ? tooSmallText.text : ""),
      ).toMatchObject({
        error: {
          code: "resource_constraint",
          details: {
            refusal: {
              kind: "adjustable_budget",
              operation: "inspect_inno_setup_installer",
              control: "max_file_bytes",
              effective_value: 64,
            },
          },
        },
      });
      const bad = await client.callTool(
        {
          name: "inspect_inno_setup_installer",
          arguments: { path: "relative.exe" },
        },
        { toolDefinition: withCanonicalOutputSchema(definition) },
      );
      expect(bad.isError).toBe(true);
    } finally {
      await session.close();
    }
  },
);
