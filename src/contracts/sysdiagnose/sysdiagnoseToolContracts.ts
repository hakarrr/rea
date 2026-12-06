import {
  inspectSysdiagnoseBundleInputSchema,
  sysdiagnoseBundleSchema,
} from "../../domain/sysdiagnose/sysdiagnoseBundle.js";
import type { ToolContract } from "../toolContractTypes.js";
import { evidenceResultOf } from "../toolOutputSchemaPrimitives.js";
import { evidenceEffects, toolContractMetadata } from "../toolEffects.js";

/** Static sysdiagnose inventory is independent of devices and active native providers. */
export const SYSDIAGNOSE_TOOL_CONTRACTS = [
  {
    name: "inspect_sysdiagnose_bundle",
    availability: "standalone",
    cli: true,
    ...toolContractMetadata("inspect_sysdiagnose_bundle", evidenceEffects),
    kind: "artifact-provider",
    description:
      "Inventory a local sysdiagnose archive (.zip, .tar or .tar.gz) by member name without extracting, parsing, executing or contacting a device. Returns packaging, the shared top-level folder when there is one, entry, file and directory counts, declared file bytes, per-family file and byte counts, and a capped member listing with path, kind, size and family. Families (unified log archive, crash report, spin report, panic log, system profile, process snapshot, network diagnostics, other) are name heuristics only: a matching name does not show the member holds that data. Nested archives are listed and never opened, and recognized artifacts are not parsed by this tool. Tar members of unsupported kinds are omitted and named in limitations with coverage partial. Exceeding max_entries and non-archive input fail without partial success. Reads one stable local regular file.",
    inputSchema: inspectSysdiagnoseBundleInputSchema,
    outputSchema: evidenceResultOf(sysdiagnoseBundleSchema),
    examples: [
      {
        title: "List a sysdiagnose archive",
        input: { path: "/artifacts/sysdiagnose_2026.01.02_iPhone-OS.tar.gz" },
      },
    ],
  },
] as const satisfies readonly ToolContract[];
