import type { Logger } from "pino";

import { createPythonWheelService } from "../composition/pythonWheel.js";
import { PYTHON_WHEEL_TOOL_CONTRACTS } from "../contracts/python/pythonWheelToolContracts.js";
import { contractNamed } from "./contractCliDescription.js";
import { registerContractCommand } from "./contractCommand.js";
import { inspectWithService } from "./contractCommandRunners.js";
import type { CliInstance } from "./types.js";

/** Inspect operator-selected Python wheels through the same shared workflow as MCP. */
export const registerPythonWheelCommands = (
  cli: CliInstance,
  logger: Logger,
): void => {
  registerContractCommand(
    cli,
    logger,
    contractNamed(PYTHON_WHEEL_TOOL_CONTRACTS, "inspect_python_wheel"),
    {
      description:
        "Inspect a Python wheel's metadata, tags, entry points and RECORD digests without importing or installing it",
      positionals: ["path"],
      callerPaths: ["path"],
      fields: { path: { description: "Local Python wheel (.whl)" } },
    },
    inspectWithService(createPythonWheelService, "rea-python-wheel"),
  );
};
