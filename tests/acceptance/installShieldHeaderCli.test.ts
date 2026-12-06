import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect } from "vitest";
import { contractNamed } from "../../src/cli/contractCliDescription.js";
import { BINARY_DIAGNOSTICS_TOOL_CONTRACTS } from "../../src/contracts/native/binaryDiagnosticsToolContracts.js";
import { installShieldHeaderFile } from "../../src/domain/native/installShieldHeader.fixture.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";
import { cliTest } from "../support/cli/cliFixture.js";

const isContract = contractNamed(
  BINARY_DIAGNOSTICS_TOOL_CONTRACTS,
  "inspect_installshield_header",
);

cliTest("reports an InstallShield header through the CLI", async ({ cli }) => {
  const root = await createTestTempDirectory("rea-installshield-cli-");
  const path = join(root, "data1.hdr");
  const bytes = installShieldHeaderFile({ version: 0x04000000 | 2400 });
  await writeFile(path, bytes);
  const result = await cli.run({
    arguments: ["inspect-installshield-header", "data1.hdr", "--json"],
    cwd: root,
  });
  expect(result.exitCode, result.stderr).toBe(0);
  const report = isContract.outputSchema.parse(result.json).normalized_result;
  expect(report).toMatchObject({
    version_scheme: "v4",
    major_version: 24,
    directory_count: 2,
    file_count: 5,
    file_group_count: 3,
    component_count: 4,
    file_table_sizes_agree: true,
  });
});

cliTest(
  "refuses a file that is not an InstallShield header",
  async ({ cli }) => {
    const root = await createTestTempDirectory("rea-installshield-cli-plain-");
    const path = join(root, "plain.hdr");
    await writeFile(path, Buffer.alloc(64));
    const result = await cli.run({
      arguments: ["inspect-installshield-header", path, "--json"],
    });
    expect(result.exitCode).toBe(1);
    expect(result.json).toMatchObject({
      details: { operation: "inspect_installshield_header" },
    });
  },
);
