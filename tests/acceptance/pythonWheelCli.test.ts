import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect } from "vitest";
import { contractNamed } from "../../src/cli/contractCliDescription.js";
import { PYTHON_WHEEL_TOOL_CONTRACTS } from "../../src/contracts/python/pythonWheelToolContracts.js";
import { pythonWheelFixture } from "../../src/python/PythonWheel.fixture.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";
import { cliTest } from "../support/cli/cliFixture.js";

const wheelContract = contractNamed(
  PYTHON_WHEEL_TOOL_CONTRACTS,
  "inspect_python_wheel",
);

cliTest(
  "reports a wheel's identity and RECORD through the CLI",
  async ({ cli }) => {
    const root = await createTestTempDirectory("rea-python-wheel-cli-");
    await writeFile(join(root, "demo.whl"), await pythonWheelFixture());
    const result = await cli.run({
      arguments: ["inspect-python-wheel", "demo.whl", "--json"],
      cwd: root,
    });
    expect(result.exitCode, result.stderr).toBe(0);
    const report = wheelContract.outputSchema.parse(
      result.json,
    ).normalized_result;
    expect(report).toMatchObject({
      dist_info: "demo_pkg-1.2.3.dist-info",
      metadata: { name: "demo-pkg", version: "1.2.3" },
      record: { mismatched: 0, findings: [] },
      coverage: { status: "complete" },
    });
  },
);

cliTest(
  "reports a tampered member from RECORD through the CLI",
  async ({ cli }) => {
    const root = await createTestTempDirectory("rea-python-wheel-cli-bad-");
    await writeFile(
      join(root, "bad.whl"),
      await pythonWheelFixture({ badHash: "sha256=AAAA" }),
    );
    const result = await cli.run({
      arguments: ["inspect-python-wheel", "bad.whl", "--json"],
      cwd: root,
    });
    expect(result.exitCode, result.stderr).toBe(0);
    const report = wheelContract.outputSchema.parse(
      result.json,
    ).normalized_result;
    expect(report.record?.mismatched).toBe(1);
  },
);

cliTest("refuses a file that is not a ZIP archive", async ({ cli }) => {
  const root = await createTestTempDirectory("rea-python-wheel-cli-plain-");
  const path = join(root, "plain.whl");
  await writeFile(path, Buffer.alloc(64));
  const result = await cli.run({
    arguments: ["inspect-python-wheel", path, "--json"],
  });
  expect(result.exitCode).toBe(1);
  expect(result.json).toMatchObject({
    details: { operation: "inspect_python_wheel" },
  });
});
