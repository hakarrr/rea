import { withCanonicalOutputSchema } from "../../fixtures/canonicalOutputSchema.js";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect } from "vitest";
import { contractNamed } from "../../../src/cli/contractCliDescription.js";
import { PYTHON_WHEEL_TOOL_CONTRACTS } from "../../../src/contracts/python/pythonWheelToolContracts.js";
import { pythonWheelFixture } from "../../../src/python/PythonWheel.fixture.js";
import { createServer } from "../../../src/server/createServer.js";
import { createTestBinarySession } from "../../fixtures/binarySession.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { mcpTest } from "../../support/mcp/mcpFixture.js";

const isContract = contractNamed(
  PYTHON_WHEEL_TOOL_CONTRACTS,
  "inspect_python_wheel",
);

mcpTest(
  "advertises and reads a Python wheel without importing it or changing the file",
  async ({ mcp }) => {
    const session = createTestBinarySession(() => {
      throw new Error("Must not start a deep provider");
    });
    const client = await mcp.connect(
      createServer({ kind: "session", session }),
    );
    try {
      const definition = (await client.listTools()).tools.find(
        (tool) => tool.name === "inspect_python_wheel",
      );
      if (definition === undefined)
        throw new Error("Missing advertised contract");
      expect(definition.annotations).toMatchObject({
        readOnlyHint: false,
        idempotentHint: true,
      });
      const root = await createTestTempDirectory("rea-python-wheel-mcp-");
      const path = join(root, "demo.whl");
      const bytes = await pythonWheelFixture();
      await writeFile(path, bytes);
      const response = await client.callTool(
        { name: "inspect_python_wheel", arguments: { path } },
        { toolDefinition: withCanonicalOutputSchema(definition) },
      );
      expect(response.isError, JSON.stringify(response.content)).not.toBe(true);
      const evidence = isContract.outputSchema.parse(
        response.structuredContent,
      );
      expect(evidence.parameters).toEqual({ path });
      expect(evidence.normalized_result).toMatchObject({
        dist_info: "demo_pkg-1.2.3.dist-info",
        metadata: { name: "demo-pkg" },
      });
      expect(Buffer.compare(await readFile(path), bytes)).toBe(0);
      const tooSmall = await client.callTool(
        {
          name: "inspect_python_wheel",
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
              operation: "inspect_python_wheel",
              control: "max_file_bytes",
              effective_value: 64,
            },
          },
        },
      });
      const bad = await client.callTool(
        {
          name: "inspect_python_wheel",
          arguments: { path: "relative.whl" },
        },
        { toolDefinition: withCanonicalOutputSchema(definition) },
      );
      expect(bad.isError).toBe(true);
    } finally {
      await session.close();
    }
  },
);
