import type {
  ExecutionOptions,
  ProviderIdentity,
} from "../AnalysisProvider.js";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type {
  InspectInstallShieldHeaderInput,
  InstallShieldHeaderReport,
} from "../../domain/native/installShieldHeader.js";
import type { Result } from "../../domain/result.js";

/** Stable read and InstallShield header decoding, independent of a disassembler session. */
export interface InstallShieldHeaderPort {
  readonly identity: ProviderIdentity;
  close?(): Promise<void>;
  inspect(
    input: InspectInstallShieldHeaderInput,
    options?: ExecutionOptions,
  ): Promise<Result<InstallShieldHeaderReport, AnalysisError>>;
}
