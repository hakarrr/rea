import { projectPeBinaryFailure } from "./PeBinaryFailure.js";
import {
  projectArtifactCloseFailure,
  type StableArtifactSnapshot,
  readStableArtifact,
  assertArtifactReadActive,
  ArtifactResourceScope,
} from "../../resources/index.js";
import type { InnoSetupInstallerPort } from "../../ports/binaryDiagnostics/InnoSetupInstallerPort.js";
import type { ExecutionOptions } from "../../ports/AnalysisProvider.js";
import type { InspectInnoSetupInstallerInput } from "../../domain/native/innoSetupInstaller.js";
import { peOverlayFileLimit } from "../../domain/native/peOverlay.js";
import { err, ok } from "../../domain/result.js";
import { INNO_SETUP_INSTALLER_PROVIDER } from "../../domain/investigationProviders.js";
import { parseInnoSetupInstaller } from "./InnoSetupInstallerParser.js";

const OPERATION = "inspect_inno_setup_installer";

/** Portable Inno Setup loader reader over one bounded, identity-checked regular file. */
export class InnoSetupInstallerProvider implements InnoSetupInstallerPort {
  readonly identity = INNO_SETUP_INSTALLER_PROVIDER;
  readonly #resources = new ArtifactResourceScope();

  async close(): Promise<void> {
    try {
      await this.#resources.close();
    } catch (cause: unknown) {
      throw projectArtifactCloseFailure(
        cause,
        INNO_SETUP_INSTALLER_PROVIDER.id,
        OPERATION,
      );
    }
  }

  async inspect(
    input: InspectInnoSetupInstallerInput,
    options?: ExecutionOptions,
  ) {
    let snapshot: StableArtifactSnapshot | undefined;
    try {
      return await this.#resources.run(async () => {
        snapshot = await readStableArtifact(
          input.path,
          input.max_file_bytes,
          options?.signal,
          undefined,
          this.#resources,
        );
        assertArtifactReadActive(options?.signal);
        const report = await parseInnoSetupInstaller(snapshot.bytes, {
          path: input.path,
          sha256: snapshot.sha256,
          bytes: snapshot.bytes.length,
        });
        assertArtifactReadActive(options?.signal);
        return ok(report);
      });
    } catch (cause) {
      return err(
        projectPeBinaryFailure(
          cause,
          input,
          {
            operation: OPERATION,
            providerId: INNO_SETUP_INSTALLER_PROVIDER.id,
            fileCeiling: {
              parameterLimit: peOverlayFileLimit(input.max_file_bytes),
            },
          },
          snapshot,
        ),
      );
    }
  }
}
