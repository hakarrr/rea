import { expectInvalidInspectionInputs } from "../../../tests/support/expectInvalidInspectionInputs.js";
import { lateCancellationEvidence } from "../../../tests/support/lateCancellationEvidence.js";
import { expect, it } from "vitest";
import { PythonWheelService } from "./PythonWheelService.js";
import type { PythonWheel } from "../../domain/python/pythonWheel.js";

const identity = {
  id: "fixture-python-wheel",
  name: "Source-owned wheel reader seam",
  version: "1",
};
const report: PythonWheel = {
  artifact: { path: "/artifacts/demo.whl", sha256: "a".repeat(64), bytes: 64 },
  dist_info: null,
  metadata: null,
  wheel: null,
  entry_points: [],
  contents: [
    {
      path: "demo/__init__.py",
      uncompressed_size: 12,
      compressed_size: 12,
      kind: "python_module",
      encrypted: false,
    },
  ],
  record: null,
  coverage: {
    status: "partial",
    entries: 1,
    examined_metadata_bytes: 0,
    hashed_bytes: 0,
  },
  limitations: ["No root .dist-info directory was found."],
};

it("rejects relative paths, extra arguments, and NUL paths before reading", async () => {
  await expectInvalidInspectionInputs(
    report,
    "demo.whl",
    (inspect) =>
      new PythonWheelService({ close: async () => {}, identity, inspect }),
    "/artifacts/demo\0.whl",
  );
});

it("retains completed Evidence and caller selections on late cancellation", async () => {
  const evidence = await lateCancellationEvidence(
    report,
    { source: "caller-request", operation: "cancel" },
    (inspect) =>
      new PythonWheelService({ close: async () => {}, identity, inspect }),
  );
  expect(evidence).toMatchObject({
    operation: "inspect_python_wheel",
    parameters: { path: report.artifact.path },
    normalized_result: report,
  });
});
