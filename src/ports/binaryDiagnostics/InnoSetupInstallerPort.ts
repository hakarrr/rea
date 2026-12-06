import type {
  ExecutionOptions,
  ProviderIdentity,
} from "../AnalysisProvider.js";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type {
  InspectInnoSetupInstallerInput,
  InnoSetupInstaller,
} from "../../domain/native/innoSetupInstaller.js";
import type { Result } from "../../domain/result.js";

/** Stable read and Inno Setup loader decoding, independent of a disassembler session. */
export interface InnoSetupInstallerPort {
  readonly identity: ProviderIdentity;
  close?(): Promise<void>;
  inspect(
    input: InspectInnoSetupInstallerInput,
    options?: ExecutionOptions,
  ): Promise<Result<InnoSetupInstaller, AnalysisError>>;
}
