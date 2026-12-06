import {
  ArtifactResourceScope,
  artifactFilePrimaryFacts,
  assertArtifactReadActive,
  projectArtifactCloseFailure,
  projectStableArtifactFailure,
  readStableArtifact,
  type StableArtifactSnapshot,
  selectedFileRequirement,
  artifactReadBudgetConstraint,
} from "../../resources/index.js";
import type { ExecutionOptions } from "../../ports/AnalysisProvider.js";
import type { InstallShieldHeaderPort } from "../../ports/binaryDiagnostics/InstallShieldHeaderPort.js";
import {
  INSTALLSHIELD_HEADER_LIMITATIONS,
  readInstallShieldHeader,
  type InspectInstallShieldHeaderInput,
} from "../../domain/native/installShieldHeader.js";
import { peOverlayFileLimit } from "../../domain/native/peOverlay.js";
import { INSTALLSHIELD_HEADER_PROVIDER } from "../../domain/investigationProviders.js";
import { err, ok } from "../../domain/result.js";
import { decodeLimit } from "../../domain/parseFailure.js";
import { parseLimitConstraint } from "../../domain/parseFailureAnalysisError.js";
import { classifyProviderFailure } from "../../providers/classifyProviderFailure.js";
import { offlineArtifactFailureDialect } from "../../providers/offlineArtifactFailure.js";

const OPERATION = "inspect_installshield_header";

/** Portable InstallShield header and cabinet descriptor reader over one bounded, identity-checked regular file. */
export class InstallShieldHeaderProvider implements InstallShieldHeaderPort {
  readonly identity = INSTALLSHIELD_HEADER_PROVIDER;
  readonly #resources = new ArtifactResourceScope();

  async close(): Promise<void> {
    try {
      await this.#resources.close();
    } catch (cause: unknown) {
      throw projectArtifactCloseFailure(
        cause,
        INSTALLSHIELD_HEADER_PROVIDER.id,
        OPERATION,
      );
    }
  }

  async inspect(
    input: InspectInstallShieldHeaderInput,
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
        const header = readInstallShieldHeader(snapshot.bytes);
        assertArtifactReadActive(options?.signal);
        return ok({
          artifact: {
            path: input.path,
            sha256: snapshot.sha256,
            bytes: snapshot.bytes.length,
          },
          ...header,
          limitations: [...INSTALLSHIELD_HEADER_LIMITATIONS],
        });
      });
    } catch (cause) {
      return err(installShieldFailure(cause, input, snapshot));
    }
  }
}

const installShieldFailure = (
  cause: unknown,
  input: InspectInstallShieldHeaderInput,
  snapshot: StableArtifactSnapshot | undefined,
) => {
  const facts = artifactFilePrimaryFacts(cause);
  const parameterLimit = peOverlayFileLimit(input.max_file_bytes);
  const primary = classifyProviderFailure(
    facts.cause,
    offlineArtifactFailureDialect(facts, {
      providerId: INSTALLSHIELD_HEADER_PROVIDER.id,
      operation: OPERATION,
      path: input.path,
      description: "InstallShield header",
      fallbackMessage: "InstallShield header inspection failed.",
      recognise: (failure) =>
        artifactReadBudgetConstraint(OPERATION, failure, {
          max_file_bytes: input.max_file_bytes,
        }),
      fileSize: (failure) => {
        const requiredBytes = failure.observedBytes;
        return parseLimitConstraint(
          OPERATION,
          "file-size",
          decodeLimit(
            "installshield-header",
            failure.message,
            {
              name: parameterLimit.parameter,
              maximum: parameterLimit.effective_value,
              ...(requiredBytes === undefined
                ? {}
                : { required: requiredBytes }),
            },
            { cause: failure },
          ),
          {
            retryable: false,
            limit: {
              ...parameterLimit,
              ...selectedFileRequirement(failure),
            },
          },
        );
      },
    }),
  );
  return projectStableArtifactFailure(
    cause,
    primary,
    input.path,
    INSTALLSHIELD_HEADER_PROVIDER.id,
    OPERATION,
    snapshot,
  );
};
