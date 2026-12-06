import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect } from "vitest";
import { contractNamed } from "../../src/cli/contractCliDescription.js";
import { BINARY_DIAGNOSTICS_TOOL_CONTRACTS } from "../../src/contracts/native/binaryDiagnosticsToolContracts.js";
import {
  innoInstallerImage,
  innoSizedBlock,
  innoVersionString,
} from "../../src/native/pe/InnoSetupInstaller.fixture.js";
import { peOverlayImage } from "../../src/native/pe/PeOverlay.fixture.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";
import { cliTest } from "../support/cli/cliFixture.js";

const innoContract = contractNamed(
  BINARY_DIAGNOSTICS_TOOL_CONTRACTS,
  "inspect_inno_setup_installer",
);

cliTest("reports an Inno Setup installer through the CLI", async ({ cli }) => {
  const root = await createTestTempDirectory("rea-inno-cli-");
  const path = join(root, "setup.exe");
  const bytes = innoInstallerImage({
    via: "pointer",
    version: innoVersionString("Inno Setup Setup Data (6.2.1)"),
    block: innoSizedBlock(Buffer.alloc(16), { compressed: true }),
  });
  await writeFile(path, bytes);
  const result = await cli.run({
    arguments: ["inspect-inno-setup-installer", "setup.exe", "--json"],
    cwd: root,
  });
  expect(result.exitCode, result.stderr).toBe(0);
  const report = innoContract.outputSchema.parse(result.json).normalized_result;
  expect(report).toMatchObject({
    loader: { location: "header_pointer", table_checksum: "valid" },
    setup: { version: "6.2.1", unicode: false },
    header_block: { compression: "lzma1", checksum: "valid" },
  });
});

cliTest(
  "refuses a PE image that is not an Inno Setup installer",
  async ({ cli }) => {
    const root = await createTestTempDirectory("rea-inno-cli-plain-");
    const path = join(root, "plain.exe");
    await writeFile(path, peOverlayImage());
    const result = await cli.run({
      arguments: ["inspect-inno-setup-installer", path, "--json"],
    });
    expect(result.exitCode).toBe(1);
    expect(result.json).toMatchObject({
      details: { operation: "inspect_inno_setup_installer" },
    });
  },
);
