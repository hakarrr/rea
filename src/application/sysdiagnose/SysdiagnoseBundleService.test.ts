import { expectInvalidInspectionInputs } from "../../../tests/support/expectInvalidInspectionInputs.js";
import { lateCancellationEvidence } from "../../../tests/support/lateCancellationEvidence.js";
import { expect, it } from "vitest";
import { SysdiagnoseBundleService } from "./SysdiagnoseBundleService.js";
import type { SysdiagnoseBundle } from "../../domain/sysdiagnose/sysdiagnoseBundle.js";

const identity = {
  id: "fixture-sysdiagnose-bundle",
  name: "Source-owned sysdiagnose reader seam",
  version: "1",
};
const report: SysdiagnoseBundle = {
  artifact: { path: "/artifacts/demo.zip", sha256: "a".repeat(64), bytes: 64 },
  packaging: "zip",
  bundle_root: "sysdiagnose_demo",
  entry_count: 1,
  files: 1,
  directories: 0,
  total_file_bytes: 12,
  families: [{ family: "process_snapshot", files: 1, bytes: 12 }],
  entries: [
    {
      path: "sysdiagnose_demo/ps.txt",
      kind: "file",
      size: 12,
      family: "process_snapshot",
    },
  ],
  entries_truncated: false,
  coverage: { status: "complete", entries: 1 },
  limitations: ["Families come from member names only."],
};

it("rejects relative paths, extra arguments, and NUL paths before reading", async () => {
  await expectInvalidInspectionInputs(
    report,
    "demo.zip",
    (inspect) =>
      new SysdiagnoseBundleService({
        close: async () => {},
        identity,
        inspect,
      }),
    "/artifacts/demo\0.zip",
  );
});

it("retains completed Evidence and caller selections on late cancellation", async () => {
  const evidence = await lateCancellationEvidence(
    report,
    { source: "caller-request", operation: "cancel" },
    (inspect) =>
      new SysdiagnoseBundleService({
        close: async () => {},
        identity,
        inspect,
      }),
  );
  expect(evidence).toMatchObject({
    operation: "inspect_sysdiagnose_bundle",
    parameters: { path: report.artifact.path },
    normalized_result: report,
  });
});
