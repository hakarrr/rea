import { expect, it } from "vitest";

import {
  inspectSysdiagnoseBundleInputSchema,
  sysdiagnoseBundleRoot,
  sysdiagnoseFamily,
} from "./sysdiagnoseBundle.js";

it.each([
  ["sysdiagnose_2026/system_logs.logarchive/Info.plist", "unified_log_archive"],
  ["sysdiagnose_2026/crashes_and_spins/app.ips", "crash_report"],
  ["sysdiagnose_2026/crashes_and_spins/notes.txt", "crash_report"],
  ["sysdiagnose_2026/Foo.crash", "crash_report"],
  ["sysdiagnose_2026/Foo.spin", "spin_report"],
  ["sysdiagnose_2026/spindump.txt", "spin_report"],
  ["sysdiagnose_2026/system_profiler.spx", "system_profile"],
  ["sysdiagnose_2026/ps.txt", "process_snapshot"],
  ["sysdiagnose_2026/netstat.txt", "network_diagnostics"],
  ["sysdiagnose_2026/README.txt", "other"],
])("names %s as %s from the path alone", (path, family) => {
  expect(sysdiagnoseFamily(path)).toBe(family);
});

it("finds a shared top-level folder only when every member has it", () => {
  expect(sysdiagnoseBundleRoot(["a/x", "a/y/z"])).toBe("a");
  expect(sysdiagnoseBundleRoot(["a/x", "b/y"])).toBeNull();
  expect(sysdiagnoseBundleRoot(["a/x", "loose.txt"])).toBeNull();
  expect(sysdiagnoseBundleRoot([])).toBeNull();
});

it("applies the documented budget defaults and bounds", () => {
  const input = inspectSysdiagnoseBundleInputSchema.parse({ path: "/a/b.zip" });
  expect(input).toMatchObject({ max_entries: 50000, max_listed_entries: 2000 });
  expect(() =>
    inspectSysdiagnoseBundleInputSchema.parse({
      path: "/a/b.zip",
      max_entries: 0,
    }),
  ).toThrow();
});
