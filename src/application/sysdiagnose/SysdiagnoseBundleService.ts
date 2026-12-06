import type { ExecutionOptions } from "../../ports/AnalysisProvider.js";
import type { SysdiagnoseBundlePort } from "../../ports/sysdiagnose/SysdiagnoseBundlePort.js";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type { Evidence } from "../../domain/evidence.js";
import {
  inspectSysdiagnoseBundleInputSchema,
  sysdiagnoseBundleSchema,
  type SysdiagnoseBundle,
} from "../../domain/sysdiagnose/sysdiagnoseBundle.js";
import type { Result } from "../../domain/result.js";
import { callerAnalysisParameters } from "../AnalysisInput.js";
import { observedFileEvidence } from "../observedFileEvidence.js";
import { executeArtifactInspection } from "../ArtifactInspectionExecution.js";

const OPERATION = "inspect_sysdiagnose_bundle";

/** Shared caller validation, output parsing and Evidence provenance for CLI/MCP. */
export class SysdiagnoseBundleService {
  constructor(readonly provider: SysdiagnoseBundlePort) {}

  close(): Promise<void> {
    return this.provider.close();
  }

  inspect(
    rawInput: unknown,
    options?: ExecutionOptions,
  ): Promise<Result<Evidence, AnalysisError>> {
    const selectedParameters = callerAnalysisParameters(rawInput);
    return executeArtifactInspection(
      {
        operation: OPERATION,
        inputSchema: inspectSysdiagnoseBundleInputSchema,
        outputSchema: sysdiagnoseBundleSchema,
        provider: this.provider,
        invalidOutputMessage:
          "sysdiagnose archive provider returned malformed output or changed artifact identity.",
        toParameters: (input) => input,
        validateReport: (report, parameters) =>
          report.artifact.path === parameters.path &&
          validReport(report, parameters),
        buildEvidence: (value, identity, parameters) =>
          observedFileEvidence(
            value,
            identity,
            OPERATION,
            selectedParameters(parameters),
          ),
      },
      rawInput,
      options,
    );
  }
}

const validReport = (
  report: SysdiagnoseBundle,
  input: {
    readonly max_file_bytes: number;
    readonly max_entries: number;
    readonly max_listed_entries: number;
  },
): boolean =>
  report.artifact.bytes <= input.max_file_bytes &&
  report.entry_count <= input.max_entries &&
  report.coverage.entries === report.entry_count &&
  report.entries.length <= input.max_listed_entries &&
  report.entries.length <= report.entry_count &&
  report.files + report.directories === report.entry_count &&
  report.entries_truncated === report.entries.length < report.entry_count;
