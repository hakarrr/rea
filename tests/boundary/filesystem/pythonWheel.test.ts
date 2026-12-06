import { expectFileSelectionErrors } from "../../support/expectFileSelectionErrors.js";
import { symlink, truncate, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createPythonWheelService } from "../../../src/composition/pythonWheel.js";
import { projectAnalysisError } from "../../../src/domain/analysisErrorProjection.js";
import {
  MAX_INSPECT_PYTHON_WHEEL_FILE_BYTES,
  PYTHON_WHEEL_BUDGETS,
} from "../../../src/domain/python/pythonWheel.js";
import { pythonWheelFixture } from "../../../src/python/PythonWheel.fixture.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import {
  expectFileSnapshotFinalization,
  fileSnapshotFinalizationModes,
} from "../../support/expectFileSnapshotFinalization.js";

describe("Python wheel stable filesystem boundary", () => {
  it("reports non-file and malformed selections as caller input errors", async () => {
    const root = await createTestTempDirectory("rea-python-wheel-files-");
    const path = join(root, "demo.whl");
    const alias = join(root, "alias.whl");
    const malformed = join(root, "malformed.whl");
    await writeFile(path, await pythonWheelFixture());
    await writeFile(malformed, Buffer.from("not a zip archive"));
    await symlink(path, alias);
    const service = createPythonWheelService();
    const malformedResult = await service.inspect({ path: malformed });
    if (malformedResult.ok)
      throw new Error("Expected unrecognized target refusal");
    expect(malformedResult.error).toMatchObject({
      _tag: "AnalysisTargetFailureError",
      operation: "inspect_python_wheel",
      path: malformed,
      failure: expect.objectContaining({ kind: "unrecognized" }),
    });
    await expectFileSelectionErrors(
      service,
      "inspect_python_wheel",
      { root, alias, path },
      ".whl",
    );
  });

  it("returns typed resource and cancellation failures", async () => {
    const root = await createTestTempDirectory("rea-python-wheel-budget-");
    const path = join(root, "demo.whl");
    const bytes = await pythonWheelFixture();
    await writeFile(path, bytes);
    const service = createPythonWheelService();
    const tooSmall = await service.inspect({ path, max_file_bytes: 64 });
    if (tooSmall.ok) throw new Error("Expected resource budget failure");
    expect(tooSmall.error).toMatchObject({
      _tag: "AnalysisResourceConstraintError",
      operation: "inspect_python_wheel",
      resource: "file-size",
      limit: {
        control_kind: "parameter",
        parameter: "max_file_bytes",
        effective_value: 64,
        required_value: bytes.length,
        unit: "bytes",
        minimum: PYTHON_WHEEL_BUDGETS.max_file_bytes.minimum,
        maximum: MAX_INSPECT_PYTHON_WHEEL_FILE_BYTES,
        default_value: PYTHON_WHEEL_BUDGETS.max_file_bytes.default_value,
        applies_at: "next_call",
      },
    });
    expect(projectAnalysisError(tooSmall.error)).toMatchObject({
      code: "resource_constraint",
      remediation: {
        action: expect.stringContaining(
          `at least ${String(bytes.length)} bytes`,
        ),
      },
      details: {
        limit: {
          control_kind: "parameter",
          parameter: "max_file_bytes",
          effective_value: 64,
          required_value: bytes.length,
        },
        refusal: {
          kind: "adjustable_budget",
          operation: "inspect_python_wheel",
          control: "max_file_bytes",
          effective_value: 64,
          required_value: bytes.length,
          unit: "bytes",
          range: {
            minimum: PYTHON_WHEEL_BUDGETS.max_file_bytes.minimum,
            maximum: MAX_INSPECT_PYTHON_WHEEL_FILE_BYTES,
          },
          default_value: PYTHON_WHEEL_BUDGETS.max_file_bytes.default_value,
        },
      },
    });
    const cancelled = await service.inspect(
      { path },
      { signal: AbortSignal.abort() },
    );
    if (cancelled.ok) throw new Error("Expected cancellation");
    expect(cancelled.error._tag).toBe("AnalysisCancelledError");
  });

  // Avoid reserving the file on filesystems without sparse truncation.
  it.skipIf(process.platform === "win32")(
    "reports when a file exceeds the max_file_bytes ceiling",
    async () => {
      const root = await createTestTempDirectory("rea-python-wheel-ceiling-");
      const oversized = join(root, "oversized.whl");
      const oneGiB = 1024 * 1024 * 1024; // above the 512 MiB maximum
      await writeFile(oversized, Buffer.alloc(0));
      await truncate(oversized, oneGiB);
      const service = createPythonWheelService();
      const result = await service.inspect({ path: oversized });
      if (result.ok) throw new Error("Expected ceiling refusal");
      const projected = projectAnalysisError(result.error);
      expect(projected).toMatchObject({
        code: "resource_constraint",
        remediation: {
          action: expect.stringContaining(
            `requires ${String(oneGiB)} bytes, above the max_file_bytes maximum`,
          ),
        },
        details: {
          limit: {
            control_kind: "parameter",
            parameter: "max_file_bytes",
            effective_value: PYTHON_WHEEL_BUDGETS.max_file_bytes.default_value,
            required_value: oneGiB,
            maximum: MAX_INSPECT_PYTHON_WHEEL_FILE_BYTES,
          },
          refusal: {
            kind: "adjustable_budget",
            operation: "inspect_python_wheel",
            control: "max_file_bytes",
            required_value: oneGiB,
          },
        },
      });
      expect(projected.remediation.action).not.toContain(
        "Pass a larger max_file_bytes",
      );
    },
  );

  it.each(fileSnapshotFinalizationModes)(
    "retains completed Python wheel acquisition through %s",
    async (mode) => {
      const root = await createTestTempDirectory("rea-python-wheel-finalize-");
      const path = join(root, "demo.whl");
      const bytes = await pythonWheelFixture();
      await writeFile(path, bytes);
      await expectFileSnapshotFinalization(
        mode,
        createPythonWheelService,
        { path, bytes },
        { dist_info: "demo_pkg-1.2.3.dist-info" },
      );
    },
  );
});
