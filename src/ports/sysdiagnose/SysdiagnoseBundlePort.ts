import type {
  ExecutionOptions,
  ProviderIdentity,
} from "../AnalysisProvider.js";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type {
  InspectSysdiagnoseBundleInput,
  SysdiagnoseBundle,
} from "../../domain/sysdiagnose/sysdiagnoseBundle.js";
import type { Result } from "../../domain/result.js";

/** Stable read and wheel ZIP and .dist-info decoding, independent of install or an index. */
export interface SysdiagnoseBundlePort {
  readonly identity: ProviderIdentity;
  close(): Promise<void>;
  inspect(
    input: InspectSysdiagnoseBundleInput,
    options?: ExecutionOptions,
  ): Promise<Result<SysdiagnoseBundle, AnalysisError>>;
}
