import { createHash } from "node:crypto";
import { Readable } from "node:stream";

import {
  parseCertificate,
  parsePkcs7SignedData,
  readAsn1,
  type ParsedCertificate,
} from "../native/pe/PeCertificateAsn1.js";
import {
  decodeProvisioningProfilePayload,
  DEFAULT_PROVISIONING_PROFILE_PAYLOAD_LIMITS,
} from "../domain/apple/provisioningProfile.js";
import type { AppleProvisioningProfileMetadata } from "../domain/formatMetadata/appleProvisioningProfileMetadata.js";
import { malformedInput, unsupportedInput } from "../domain/parseFailure.js";
import type { ArtifactFormatMetadata } from "../domain/artifactFormatMetadata.js";
import type { StableRegularFileDescriptor } from "../filesystem/RegularFile.js";
import { readFileHandleChunks } from "../filesystem/readFileHandleChunks.js";
import {
  ArtifactFileSource,
  ArtifactReaderFailure,
  artifactReaderLimitFailure,
  ArtifactResourceScope,
  artifactParseFailure,
  assertArtifactReadActive,
  assertProducedEntry,
  copyArtifactEntry,
  type ArtifactEntry,
  type ArtifactReader,
  type ArtifactReaderTraversal,
  type ArtifactTraversalOptions,
} from "../resources/index.js";
import { ArtifactPreparation } from "./ArtifactPreparation.js";

const FORMAT = "apple-provisioning-profile";

type ProfileEntry = ArtifactEntry & {
  readonly formatMetadata: Extract<
    ArtifactFormatMetadata,
    { kind: "apple-provisioning-profile-member" }
  >;
};

interface PreparedProfile {
  readonly entries: ReadonlyMap<string, { entry: ProfileEntry; bytes: Buffer }>;
  readonly coverage: ArtifactReaderTraversal;
  readonly metadata: AppleProvisioningProfileMetadata;
}

export interface AppleProvisioningProfileLimits {
  readonly profile_bytes: number;
  readonly payload_bytes: number;
  readonly certificate_count: number;
  readonly device_count: number;
}

export const DEFAULT_APPLE_PROVISIONING_PROFILE_LIMITS: AppleProvisioningProfileLimits =
  {
    profile_bytes: 16 * 1024 * 1024,
    payload_bytes: 16 * 1024 * 1024,
    certificate_count: 256,
    device_count: 65_536,
  };

const sha256 = (bytes: Buffer): string =>
  createHash("sha256").update(bytes).digest("hex");

const nameAttribute = (
  name: ParsedCertificate["subject"],
  oid: string,
): string | null =>
  name.attributes.find((attribute) => attribute.oid === oid)?.value ?? null;

const certificateIdentity = (
  certificate: ParsedCertificate,
  der: Buffer,
): {
  subject_common_name: string | null;
  subject_organizational_unit: string | null;
  issuer_common_name: string | null;
  serial_hex: string;
  not_before: string;
  not_after: string;
  sha256_fingerprint: string;
} => ({
  subject_common_name: nameAttribute(certificate.subject, "2.5.4.3"),
  subject_organizational_unit: nameAttribute(certificate.subject, "2.5.4.11"),
  issuer_common_name: nameAttribute(certificate.issuer, "2.5.4.3"),
  serial_hex: certificate.serial_hex,
  not_before: certificate.not_before,
  not_after: certificate.not_after,
  sha256_fingerprint: sha256(der),
});

const profileFailure = (cause: unknown): ArtifactReaderFailure => {
  const mapped = artifactParseFailure(
    malformedInput(
      FORMAT,
      cause instanceof Error ? cause.message : String(cause),
    ),
    undefined,
  );
  if (mapped instanceof ArtifactReaderFailure) return mapped;
  throw mapped;
};

/**
 * An Apple embedded provisioning profile (`embedded.provisionprofile` on
 * macOS, `embedded.mobileprovision` elsewhere): a CMS signed-data message
 * whose attached payload is a property list. Members are the payload plist,
 * each DeveloperCertificates entry and the nested DER form when present.
 * The signer is reported, never trusted: no chain or trust evaluation runs.
 */
export class AppleProvisioningProfileArtifactReader implements ArtifactReader {
  readonly format = FORMAT;
  readonly #scope = new ArtifactResourceScope();
  readonly #source: ArtifactFileSource;
  readonly #preparation = new ArtifactPreparation();
  readonly #limits: AppleProvisioningProfileLimits;
  #prepared: PreparedProfile | undefined;
  #closing = false;

  constructor(
    path: string,
    admitted?: StableRegularFileDescriptor,
    limits?: AppleProvisioningProfileLimits,
  ) {
    this.#source = new ArtifactFileSource(
      path,
      "provisioning profile",
      admitted,
    );
    this.#limits = limits ?? DEFAULT_APPLE_PROVISIONING_PROFILE_LIMITS;
  }

  formatMetadata(): AppleProvisioningProfileMetadata | undefined {
    return this.#prepared === undefined
      ? undefined
      : { ...this.#prepared.metadata };
  }

  async prepareContainer(
    expectedSha256: string,
    signal?: AbortSignal,
  ): Promise<void> {
    await this.#scope.run(async () => {
      this.#assertOpen(signal);
      await this.#source.bindSha256(expectedSha256, signal);
    });
  }

  async *entries(
    signal?: AbortSignal,
    options?: ArtifactTraversalOptions,
  ): AsyncIterable<ArtifactEntry> {
    await this.#scope.run(async () => {
      this.#assertOpen(signal);
      if (this.#prepared !== undefined) await this.#source.read(signal);
      await this.#preparation.run(
        signal,
        () => this.#prepare(signal),
        () => this.#assertOpen(signal),
      );
    });
    this.#assertOpen(signal);
    const prepared = this.#prepared;
    if (prepared === undefined)
      throw new ArtifactReaderFailure(
        "unavailable",
        "Provisioning profile preparation did not complete",
      );
    options?.onCoverage?.({
      ...prepared.coverage,
      limitations: [...prepared.coverage.limitations],
    });
    for (const { entry } of prepared.entries.values()) {
      this.#assertOpen(signal);
      yield copyArtifactEntry(entry);
    }
  }

  async open(entry: ArtifactEntry, signal?: AbortSignal): Promise<Readable> {
    return this.#scope.run(async () => {
      this.#assertOpen(signal);
      const stored = this.#prepared?.entries.get(entry.adapterKey);
      assertProducedEntry(
        entry,
        stored?.entry,
        "Provisioning profile entry does not match its owning inventory",
      );
      if (stored === undefined)
        throw new ArtifactReaderFailure(
          "unavailable",
          `Provisioning profile entry is not inventoried: ${entry.path}`,
        );
      return Readable.from([stored.bytes]);
    });
  }

  async close(): Promise<void> {
    this.#closing = true;
    await this.#scope.close();
    await this.#source.close();
    this.#prepared = undefined;
  }

  provenance(): readonly [] {
    return [];
  }

  #assertOpen(signal?: AbortSignal): void {
    assertArtifactReadActive(signal);
    if (this.#closing)
      throw new ArtifactReaderFailure(
        "unavailable",
        "Provisioning profile reader is closed",
      );
  }

  /** Read the whole admitted profile, bounded by the byte admission. */
  async #readCarrier(signal?: AbortSignal): Promise<Buffer> {
    const { handle, initial } = await this.#source.read(signal);
    if (initial.size > this.#limits.profile_bytes)
      throw artifactReaderLimitFailure(
        "artifact_limits.apple_provisioning_profile.profile_bytes",
        this.#limits.profile_bytes,
        "bytes",
        initial.size,
      );
    const parts: Buffer[] = [];
    for await (const chunk of readFileHandleChunks(handle, {
      end: initial.size - 1,
      signal,
      cancellationFailure: (reason) =>
        new ArtifactReaderFailure(
          "cancelled",
          "Provisioning profile read cancelled",
          { cause: reason },
        ),
    }) as AsyncIterable<Buffer>) {
      this.#assertOpen(signal);
      parts.push(chunk);
    }
    return Buffer.concat(parts);
  }

  async #prepare(signal?: AbortSignal): Promise<void> {
    const bytes = await this.#readCarrier(signal);
    let signedData;
    try {
      signedData = parsePkcs7SignedData(readAsn1(bytes));
    } catch (cause: unknown) {
      // A changing file must surface as an identity failure, not parse damage.
      await this.#source.read(signal);
      throw profileFailure(cause);
    }
    await this.#source.read(signal);
    const payload = signedData.encapsulated_content;
    if (payload === null)
      throw profileFailure(
        new Error(
          "The CMS message is detached: no profile payload is attached.",
        ),
      );
    if (payload.length > this.#limits.payload_bytes)
      throw artifactReaderLimitFailure(
        "artifact_limits.apple_provisioning_profile.payload_bytes",
        this.#limits.payload_bytes,
        "bytes",
        payload.length,
      );
    const decoded = decodeProvisioningProfilePayload(payload, new Date(), {
      payloadDecodeBytes:
        DEFAULT_PROVISIONING_PROFILE_PAYLOAD_LIMITS.payloadDecodeBytes,
    });
    if (!decoded.ok) {
      await this.#source.read(signal);
      const cause = unsupportedInput(FORMAT, decoded.error.message, {
        undecodedContent: true,
      });
      const mapped = artifactParseFailure(cause, undefined);
      if (mapped instanceof ArtifactReaderFailure) throw mapped;
      throw profileFailure(mapped);
    }
    const profile = decoded.value;
    if (profile.developerCertificates.length > this.#limits.certificate_count)
      throw artifactReaderLimitFailure(
        "artifact_limits.apple_provisioning_profile.certificate_count",
        this.#limits.certificate_count,
        "count",
        profile.developerCertificates.length,
      );
    if (
      profile.provisionedDevices !== null &&
      profile.provisionedDevices.length > this.#limits.device_count
    )
      throw artifactReaderLimitFailure(
        "artifact_limits.apple_provisioning_profile.device_count",
        this.#limits.device_count,
        "count",
        profile.provisionedDevices.length,
      );

    // The signer's certificate identity is reported, not trusted.
    const signerCertificates = signedData.signers.map((signer) => {
      const certificate = signedData.certificates.find(
        (candidate) =>
          candidate.serial_hex === signer.serial_hex &&
          candidate.issuer.text === signer.issuer?.text,
      );
      return certificate === undefined ? null : certificate;
    });
    const signers = signedData.signers.map((signer, index) => {
      const certificate = signerCertificates[index];
      if (certificate === null || certificate === undefined)
        return {
          subject_common_name: null,
          subject_organizational_unit: null,
          issuer_common_name: signer.issuer
            ? (nameAttribute(signer.issuer, "2.5.4.3") ?? signer.issuer.text)
            : null,
          serial_hex: signer.serial_hex ?? "",
          not_before: "",
          not_after: "",
          sha256_fingerprint: "",
        };
      return certificateIdentity(
        certificate,
        bytes.subarray(certificate.start, certificate.end),
      );
    });

    const developerCertificates = profile.developerCertificates.map(
      (der, index) => {
        try {
          const certificate = parseCertificate(readAsn1(der));
          return {
            index,
            decodable: true,
            identity: certificateIdentity(certificate, der),
            error: null,
            sha256_fingerprint: sha256(der),
          };
        } catch (cause: unknown) {
          return {
            index,
            decodable: false,
            identity: null,
            error: cause instanceof Error ? cause.message : String(cause),
            sha256_fingerprint: sha256(der),
          };
        }
      },
    );

    const entries = new Map<string, { entry: ProfileEntry; bytes: Buffer }>();
    const addMember = (
      path: string,
      member: "payload" | "developer-certificate" | "der-profile",
      index: number | null,
      memberBytes: Buffer,
    ): void => {
      const entry: ProfileEntry = {
        path,
        kind: "file",
        declaredSize: memberBytes.length,
        compressedSize: null,
        executable: false,
        encrypted: false,
        byteOffset: null,
        declaredIntegrity: null,
        unpacked: false,
        limitations: [],
        adapterKey: `apple-provisioning-profile:${path}`,
        formatMetadata: {
          kind: "apple-provisioning-profile-member",
          member,
          index,
        },
      };
      entries.set(entry.adapterKey, { entry, bytes: memberBytes });
    };
    addMember("payload.plist", "payload", null, payload);
    profile.developerCertificates.forEach((der, index) =>
      addMember(
        `certificates/${String(index).padStart(6, "0")}.der`,
        "developer-certificate",
        index,
        der,
      ),
    );
    if (profile.derEncodedProfile !== null)
      addMember(
        "der-encoded-profile",
        "der-profile",
        null,
        profile.derEncodedProfile,
      );

    this.#prepared = {
      entries,
      coverage: {
        status: "complete",
        limitations: [...profile.limitations],
        examinedEntries: entries.size,
      },
      metadata: {
        kind: "apple-provisioning-profile",
        wrapper: "cms-signed-data",
        payload_sha256: sha256(payload),
        payload_format: profile.format,
        signers,
        developer_certificates: developerCertificates,
        expiration_date: profile.expirationDate,
        expiration_passed: profile.expirationPassed,
        observed_at: new Date().toISOString(),
        provisioned_devices:
          profile.provisionedDevices === null
            ? null
            : [...profile.provisionedDevices],
        provisions_all_devices: profile.provisionsAllDevices,
        der_encoded_profile: profile.derEncodedProfile !== null,
        entitlements: profile.entitlements,
        undocumented_keys: profile.undocumented.map((entry) => ({
          key: entry.key,
          value: entry.value,
        })),
        classification: {
          candidates: [...profile.classification.candidates],
          basis: [...profile.classification.basis],
          statement: profile.classification.statement,
        },
      },
    };
  }
}
