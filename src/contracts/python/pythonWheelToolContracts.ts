import {
  inspectPythonWheelInputSchema,
  pythonWheelSchema,
} from "../../domain/python/pythonWheel.js";
import type { ToolContract } from "../toolContractTypes.js";
import { evidenceResultOf } from "../toolOutputSchemaPrimitives.js";
import { evidenceEffects, toolContractMetadata } from "../toolEffects.js";

/** Static wheel inspection is independent of pip, indexes, and active native providers. */
export const PYTHON_WHEEL_TOOL_CONTRACTS = [
  {
    name: "inspect_python_wheel",
    availability: "standalone",
    cli: true,
    ...toolContractMetadata("inspect_python_wheel", evidenceEffects),
    kind: "artifact-provider",
    description:
      "Inspect a local Python wheel (.whl) ZIP without importing, installing, executing, or contacting a package index. Reads the single root .dist-info directory and returns METADATA identity (name, version, summary, Requires-Python, Requires-Dist, extras, license), WHEEL fields (version, generator, purelib flag, compatibility tags split into python, abi and platform), entry points (console_scripts, gui_scripts and other groups), and a contents inventory with a kind per file (python module, bytecode, native extension, dist-info, data, other). Reconciles RECORD against the archive: rows missing from the archive, archive files RECORD does not list, duplicate and unsafe paths, size disagreements, and sha256, sha384 and sha512 digests recomputed within max_hash_bytes. Members past the hash budget, encrypted members and other algorithms stay unverified and are named, with coverage partial. No, zero, or several root .dist-info directories succeed with the inventory and a limitation. A matching digest shows agreement with RECORD only; metadata and RECORD are claims the archive makes about itself. Invalid ZIP input and exhausted budgets fail without partial success. Reads one stable local regular file.",
    inputSchema: inspectPythonWheelInputSchema,
    outputSchema: evidenceResultOf(pythonWheelSchema),
    examples: [
      {
        title: "Inspect a wheel and check its RECORD digests",
        input: { path: "/artifacts/demo_pkg-1.2.3-py3-none-any.whl" },
      },
    ],
  },
] as const satisfies readonly ToolContract[];
