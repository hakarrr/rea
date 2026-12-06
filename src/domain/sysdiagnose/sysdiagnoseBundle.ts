import { z } from "zod";

import { coverageStatusSchema } from "../coverage.js";
import { digestSchema } from "../digests.js";
import { absoluteLocalPathStringSchema } from "../localPath.js";
import {
  parameterBudgetLimitFor,
  parameterBudgetSchema,
} from "../parameterBudget.js";

/** Format identity for typed sysdiagnose bundle failures. */
export const SYSDIAGNOSE_BUNDLE_FORMAT = "sysdiagnose-bundle";

const uint = z.number().int().min(0).max(0xffffffff);

export const MAX_INSPECT_SYSDIAGNOSE_FILE_BYTES = 4 * 1024 * 1024 * 1024;
export const MAX_INSPECT_SYSDIAGNOSE_ENTRIES = 1048576;

/** Each per-call budget's schema bounds and omitted value. */
export const SYSDIAGNOSE_BUDGETS = {
  max_file_bytes: {
    unit: "bytes",
    minimum: 16,
    maximum: MAX_INSPECT_SYSDIAGNOSE_FILE_BYTES,
    default_value: 1024 * 1024 * 1024,
  },
  max_entries: {
    unit: "count",
    minimum: 1,
    maximum: MAX_INSPECT_SYSDIAGNOSE_ENTRIES,
    default_value: 50000,
  },
  max_listed_entries: {
    unit: "count",
    minimum: 1,
    maximum: MAX_INSPECT_SYSDIAGNOSE_ENTRIES,
    default_value: 2000,
  },
} as const;
export type SysdiagnoseBudget = keyof typeof SYSDIAGNOSE_BUDGETS;

/** The per-call control that stopped a bundle read, from the schema's bounds. */
export const sysdiagnoseBudgetLimit =
  parameterBudgetLimitFor<SysdiagnoseBudget>(SYSDIAGNOSE_BUDGETS);

export const SYSDIAGNOSE_FAMILIES = [
  "unified_log_archive",
  "crash_report",
  "spin_report",
  "panic_log",
  "system_profile",
  "process_snapshot",
  "network_diagnostics",
  "other",
] as const;
export type SysdiagnoseFamily = (typeof SYSDIAGNOSE_FAMILIES)[number];

/**
 * Family from the member path alone. These are name heuristics: nothing opens
 * the member, so a name that matches proves nothing about its contents.
 * Rules are ordered; the first match wins.
 */
const FAMILY_RULES: readonly (readonly [RegExp, SysdiagnoseFamily])[] = [
  [/(?:^|\/)[^/]*\.logarchive(?:\/|$)/iu, "unified_log_archive"],
  [/\.spin$|(?:^|\/)spindump[^/]*\.txt$/iu, "spin_report"],
  [/(?:^|\/)panic[^/]*(?:\.ips|\.panic|\.txt)?$/iu, "panic_log"],
  [/\.(?:ips|crash|diag)$|(?:^|\/)crashes_and_spins\//iu, "crash_report"],
  [
    /(?:^|\/)system_profiler[^/]*$|(?:^|\/)systemprofiler[^/]*$/iu,
    "system_profile",
  ],
  [
    /(?:^|\/)(?:ps|top|vm_stat|lsof)[^/]*\.txt$|(?:^|\/)ps[^/]*$/iu,
    "process_snapshot",
  ],
  [
    /(?:^|\/)(?:netstat|ifconfig|network|networkextension|wifi)[^/]*$/iu,
    "network_diagnostics",
  ],
];

/** Classify one bundle member path by name heuristics. */
export const sysdiagnoseFamily = (path: string): SysdiagnoseFamily => {
  for (const [pattern, family] of FAMILY_RULES)
    if (pattern.test(path)) return family;
  return "other";
};

/** Supported packaging, decided from the bytes, not the file name. */
export const SYSDIAGNOSE_PACKAGINGS = ["zip", "tar", "tar.gz"] as const;

/** Bounded inventory of one sysdiagnose archive. */
export const inspectSysdiagnoseBundleInputSchema = z.strictObject({
  path: absoluteLocalPathStringSchema.describe(
    "Absolute filesystem path to a sysdiagnose archive (.zip, .tar or .tar.gz)",
  ),
  max_file_bytes: parameterBudgetSchema(
    SYSDIAGNOSE_BUDGETS.max_file_bytes,
  ).describe(
    `Maximum stable archive bytes to read (default ${String(SYSDIAGNOSE_BUDGETS.max_file_bytes.default_value)})`,
  ),
  max_entries: parameterBudgetSchema(SYSDIAGNOSE_BUDGETS.max_entries).describe(
    "Maximum archive members to inventory; exceeding the budget fails without partial success",
  ),
  max_listed_entries: parameterBudgetSchema(
    SYSDIAGNOSE_BUDGETS.max_listed_entries,
  ).describe(
    "Maximum members returned in entries; family counts still cover every inventoried member",
  ),
});
export type InspectSysdiagnoseBundleInput = z.infer<
  typeof inspectSysdiagnoseBundleInputSchema
>;

/** Observed archive members grouped by name heuristic; no member is opened or parsed. */
export const sysdiagnoseBundleSchema = z.strictObject({
  artifact: z.strictObject({
    path: z.string().min(1),
    sha256: digestSchema,
    bytes: uint,
  }),
  packaging: z.enum(SYSDIAGNOSE_PACKAGINGS),
  bundle_root: z.string().min(1).nullable(),
  entry_count: uint,
  files: uint,
  directories: uint,
  total_file_bytes: z.number().int().nonnegative(),
  families: z.array(
    z.strictObject({
      family: z.enum(SYSDIAGNOSE_FAMILIES),
      files: uint,
      bytes: z.number().int().nonnegative(),
    }),
  ),
  entries: z.array(
    z.strictObject({
      path: z.string().min(1),
      kind: z.enum(["file", "directory", "symlink"]),
      size: z.number().int().nonnegative().nullable(),
      family: z.enum(SYSDIAGNOSE_FAMILIES),
    }),
  ),
  entries_truncated: z.boolean(),
  coverage: z.strictObject({
    status: coverageStatusSchema,
    entries: uint,
  }),
  limitations: z.array(z.string().min(1)).min(1),
});
export type SysdiagnoseBundle = z.infer<typeof sysdiagnoseBundleSchema>;

/**
 * The single top-level directory every member sits under, as sysdiagnose
 * archives are normally packed; null when members do not share one.
 */
export const sysdiagnoseBundleRoot = (
  paths: readonly string[],
): string | null => {
  let root: string | undefined;
  for (const path of paths) {
    const slash = path.indexOf("/");
    if (slash <= 0) return null;
    const head = path.slice(0, slash);
    if (root === undefined) root = head;
    else if (root !== head) return null;
  }
  return root ?? null;
};
