import type { Logger } from "pino";

import { createSysdiagnoseBundleService } from "../composition/sysdiagnoseBundle.js";
import { SYSDIAGNOSE_TOOL_CONTRACTS } from "../contracts/sysdiagnose/sysdiagnoseToolContracts.js";
import { contractNamed } from "./contractCliDescription.js";
import { registerContractCommand } from "./contractCommand.js";
import { inspectWithService } from "./contractCommandRunners.js";
import type { CliInstance } from "./types.js";

/** Inspect operator-selected sysdiagnose archives through the same shared workflow as MCP. */
export const registerSysdiagnoseBundleCommands = (
  cli: CliInstance,
  logger: Logger,
): void => {
  registerContractCommand(
    cli,
    logger,
    contractNamed(SYSDIAGNOSE_TOOL_CONTRACTS, "inspect_sysdiagnose_bundle"),
    {
      description:
        "Inspect a sysdiagnose archive's metadata, tags, entry points and RECORD digests without importing or installing it",
      positionals: ["path"],
      callerPaths: ["path"],
      fields: { path: { description: "Local sysdiagnose archive (.whl)" } },
    },
    inspectWithService(
      createSysdiagnoseBundleService,
      "rea-sysdiagnose-bundle",
    ),
  );
};
