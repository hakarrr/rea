import type { ExecutionOptions } from "../../ports/AnalysisProvider.js";
import type { InstallShieldHeaderPort } from "../../ports/binaryDiagnostics/InstallShieldHeaderPort.js";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import { createEvidence, type Evidence } from "../../domain/evidence.js";
import {
  inspectInstallShieldHeaderInputSchema,
  INSTALLSHIELD_DESCRIPTOR_BYTES,
  installShieldHeaderSchema,
} from "../../domain/native/installShieldHeader.js";
import type { Result } from "../../domain/result.js";
import { callerAnalysisParameters } from "../AnalysisInput.js";
import { executeArtifactInspection } from "../ArtifactInspectionExecution.js";

const OPERATION = "inspect_installshield_header";

/** Shared caller validation, output parsing and Evidence provenance for CLI/MCP. */
export class InstallShieldHeaderService {
  constructor(readonly provider: InstallShieldHeaderPort) {}

  close(): Promise<void> {
    return this.provider.close?.() ?? Promise.resolve();
  }

  inspect(
    rawInput: unknown,
    options?: ExecutionOptions,
  ): Promise<Result<Evidence, AnalysisError>> {
    const selectedParameters = callerAnalysisParameters(rawInput);
    return executeArtifactInspection(
      {
        operation: OPERATION,
        inputSchema: inspectInstallShieldHeaderInputSchema,
        outputSchema: installShieldHeaderSchema,
        provider: this.provider,
        invalidOutputMessage:
          "InstallShield header provider returned malformed output or changed artifact identity.",
        toParameters: (input) => input,
        validateReport: (report, parameters) =>
          report.artifact.path === parameters.path &&
          report.artifact.bytes <= parameters.max_file_bytes,
        buildEvidence: (value, identity, parameters) => {
          const locations = [
            { kind: "artifact-path" as const, path: value.artifact.path },
            {
              kind: "file-offset-range" as const,
              start: 0,
              end: value.descriptor_offset + INSTALLSHIELD_DESCRIPTOR_BYTES,
            },
          ];
          return createEvidence(
            {
              path: value.artifact.path,
              format: "file",
              sha256: value.artifact.sha256,
            },
            identity,
            {
              operation: OPERATION,
              parameters: selectedParameters(parameters),
              result: value,
              confidence: "derived",
              limitations: value.limitations,
              locations,
            },
          );
        },
      },
      rawInput,
      options,
    );
  }
}
