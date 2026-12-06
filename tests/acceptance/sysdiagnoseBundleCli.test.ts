import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect } from "vitest";
import { contractNamed } from "../../src/cli/contractCliDescription.js";
import { SYSDIAGNOSE_TOOL_CONTRACTS } from "../../src/contracts/sysdiagnose/sysdiagnoseToolContracts.js";
import { sysdiagnoseZipFixture } from "../../src/sysdiagnose/SysdiagnoseBundle.fixture.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";
import { cliTest } from "../support/cli/cliFixture.js";

const sysdiagnoseContract = contractNamed(
  SYSDIAGNOSE_TOOL_CONTRACTS,
  "inspect_sysdiagnose_bundle",
);

cliTest(
  "inventories a sysdiagnose archive through the CLI",
  async ({ cli }) => {
    const root = await createTestTempDirectory("rea-sysdiagnose-bundle-cli-");
    await writeFile(join(root, "demo.zip"), await sysdiagnoseZipFixture());
    const result = await cli.run({
      arguments: ["inspect-sysdiagnose-bundle", "demo.zip", "--json"],
      cwd: root,
    });
    expect(result.exitCode, result.stderr).toBe(0);
    const report = sysdiagnoseContract.outputSchema.parse(
      result.json,
    ).normalized_result;
    expect(report).toMatchObject({
      packaging: "zip",
      files: 8,
      coverage: { status: "complete", entries: 8 },
    });
  },
);

cliTest("caps the member listing through the CLI", async ({ cli }) => {
  const root = await createTestTempDirectory("rea-sysdiagnose-bundle-cli-cap-");
  await writeFile(join(root, "demo.zip"), await sysdiagnoseZipFixture());
  const result = await cli.run({
    arguments: ["inspect-sysdiagnose-bundle", "demo.zip", "--json"],
    cwd: root,
  });
  expect(result.exitCode, result.stderr).toBe(0);
  const report = sysdiagnoseContract.outputSchema.parse(
    result.json,
  ).normalized_result;
  expect(report.families.map((row) => row.family)).toContain(
    "unified_log_archive",
  );
});

cliTest("refuses a file that is not a ZIP archive", async ({ cli }) => {
  const root = await createTestTempDirectory(
    "rea-sysdiagnose-bundle-cli-plain-",
  );
  const path = join(root, "plain.zip");
  await writeFile(path, Buffer.alloc(64));
  const result = await cli.run({
    arguments: ["inspect-sysdiagnose-bundle", path, "--json"],
  });
  expect(result.exitCode).toBe(1);
  expect(result.json).toMatchObject({
    details: { operation: "inspect_sysdiagnose_bundle" },
  });
});
