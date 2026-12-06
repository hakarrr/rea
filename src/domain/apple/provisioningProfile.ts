import { err, ok, type Result } from "../result.js";
import type { RegionDecodeFailure } from "../firmware/regionDecoder.js";
import type { JsonValue } from "../jsonValue.js";
import { parseXmlPropertyList } from "../propertyListKeys.js";
import { decodeXmlPlistText } from "../propertyListXmlText.js";
import { hasBinaryPlistSignature } from "./appleArchiveFormat.js";
import { decodeBinaryPropertyList } from "./binaryPlistMaterializer.js";
import { MAX_PLIST_DEPTH, projectPlistValue } from "./plistValue.js";
import { estimateBinaryPlistExpansion } from "./propertyListDecodeBudget.js";

/**
 * Decode the property-list payload of one embedded provisioning profile
 * (TN3125) into its documented keys, its other keys and a distribution
 * classification. The CMS wrapper is the caller's work; this module never
 * evaluates trust and never contacts a network.
 */

export interface ProvisioningProfilePayloadLimits {
  /** Decoded plist expansion budget, in bytes. */
  readonly payloadDecodeBytes: number;
}

export const DEFAULT_PROVISIONING_PROFILE_PAYLOAD_LIMITS: ProvisioningProfilePayloadLimits =
  {
    payloadDecodeBytes: 16 * 1024 * 1024,
  };

/** The documented payload keys TN3125 names. */
export const PROVISIONING_PROFILE_DOCUMENTED_KEYS = [
  "DeveloperCertificates",
  "Entitlements",
  "ProvisionedDevices",
  "ProvisionsAllDevices",
  "ExpirationDate",
  "DER-Encoded-Profile",
] as const;

export interface ProvisioningProfileClassification {
  /** Candidate distributions, never a single guess. */
  readonly candidates: readonly string[];
  /** The payload keys the candidates rest on. */
  readonly basis: readonly string[];
  readonly statement: string;
}

export interface ProvisioningProfilePayload {
  readonly format: "xml" | "binary";
  /** Raw DER bytes of each DeveloperCertificates entry, decodable or not. */
  readonly developerCertificates: readonly Buffer[];
  /** The Entitlements allowlist, projected to JSON; null when absent. */
  readonly entitlements: JsonValue | null;
  readonly provisionedDevices: readonly string[] | null;
  readonly provisionsAllDevices: boolean | null;
  /** The expiration as ISO 8601, and whether it is past at `now`. */
  readonly expirationDate: string | null;
  readonly expirationPassed: boolean | null;
  /** The nested DER form's raw bytes; TN3125 makes it the source of truth. */
  readonly derEncodedProfile: Buffer | null;
  /** Keys TN3125 does not document, with their values and no meaning. */
  readonly undocumented: readonly { key: string; value: JsonValue }[];
  readonly classification: ProvisioningProfileClassification;
  /** Decode limitations the plist projection reported. */
  readonly limitations: readonly string[];
}

const malformed = (message: string): RegionDecodeFailure => ({
  kind: "malformed",
  message,
});

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** Classify from documented signals only; a candidate set, not a guess. */
export const classifyProvisioningProfile = (
  provisionsAllDevices: boolean | null,
  provisionedDevices: readonly string[] | null,
): ProvisioningProfileClassification => {
  if (provisionsAllDevices === true)
    return {
      candidates: ["developer-id", "in-house-enterprise"],
      basis: ["ProvisionsAllDevices"],
      statement:
        "ProvisionsAllDevices is true: Developer ID or In-House (Enterprise) distribution.",
    };
  if (provisionedDevices !== null)
    return {
      candidates: ["development", "ad-hoc"],
      basis: ["ProvisionedDevices"],
      statement:
        "A ProvisionedDevices list is present: device-limited (development or ad hoc) distribution.",
    };
  if (provisionsAllDevices === null)
    return {
      candidates: ["app-store"],
      basis: [],
      statement:
        "Neither ProvisionsAllDevices nor ProvisionedDevices is present: consistent with App Store distribution, not proven.",
    };
  return {
    candidates: ["unknown"],
    basis: [],
    statement:
      "ProvisionsAllDevices is present but not true and no ProvisionedDevices list is present: the distribution class is unknown.",
  };
};

/**
 * Decode the payload plist. Documented keys are typed; any other key keeps
 * its projected value and is marked undocumented. A documented key with the
 * wrong shape fails closed.
 */
export const decodeProvisioningProfilePayload = (
  payload: Buffer,
  now: Date,
  limits: ProvisioningProfilePayloadLimits = DEFAULT_PROVISIONING_PROFILE_PAYLOAD_LIMITS,
): Result<ProvisioningProfilePayload, RegionDecodeFailure> => {
  let value: unknown;
  let format: "xml" | "binary";
  const limitations: string[] = [];
  try {
    if (hasBinaryPlistSignature(payload)) {
      format = "binary";
      value = decodeBinaryPropertyList(
        payload,
        estimateBinaryPlistExpansion(payload, limits.payloadDecodeBytes),
      ).value;
    } else {
      format = "xml";
      value = parseXmlPropertyList(
        decodeXmlPlistText(payload),
        MAX_PLIST_DEPTH,
        limits.payloadDecodeBytes,
      ).value;
    }
  } catch (cause: unknown) {
    return err(
      malformed(
        `Provisioning profile payload does not decode as a property list: ${cause instanceof Error ? cause.message : String(cause)}`,
      ),
    );
  }
  if (!isRecord(value))
    return err(
      malformed(
        "Provisioning profile payload is not a property-list dictionary.",
      ),
    );

  const documented = new Set<string>(PROVISIONING_PROFILE_DOCUMENTED_KEYS);
  const undocumented: { key: string; value: JsonValue }[] = [];
  for (const [key, entryValue] of Object.entries(value)) {
    if (documented.has(key)) continue;
    undocumented.push({
      key,
      value: projectPlistValue(entryValue).value,
    });
  }

  const rawCertificates = value["DeveloperCertificates"];
  let developerCertificates: Buffer[] = [];
  if (rawCertificates !== undefined) {
    if (
      !Array.isArray(rawCertificates) ||
      rawCertificates.some(
        (entry) => !Buffer.isBuffer(entry) && !(entry instanceof Uint8Array),
      )
    )
      return err(
        malformed(
          "Provisioning profile DeveloperCertificates is not an array of data entries.",
        ),
      );
    developerCertificates = rawCertificates.map((entry) =>
      Buffer.isBuffer(entry) ? entry : Buffer.from(entry as Uint8Array),
    );
  }

  const rawEntitlements = value["Entitlements"];
  let entitlements: JsonValue | null = null;
  if (rawEntitlements !== undefined) {
    if (!isRecord(rawEntitlements))
      return err(
        malformed("Provisioning profile Entitlements is not a dictionary."),
      );
    entitlements = projectPlistValue(rawEntitlements).value;
  }

  const rawDevices = value["ProvisionedDevices"];
  let provisionedDevices: string[] | null = null;
  if (rawDevices !== undefined) {
    if (
      !Array.isArray(rawDevices) ||
      rawDevices.some((entry) => typeof entry !== "string")
    )
      return err(
        malformed(
          "Provisioning profile ProvisionedDevices is not an array of strings.",
        ),
      );
    provisionedDevices = rawDevices as string[];
  }

  const rawAllDevices = value["ProvisionsAllDevices"];
  let provisionsAllDevices: boolean | null = null;
  if (rawAllDevices !== undefined) {
    if (typeof rawAllDevices !== "boolean")
      return err(
        malformed(
          "Provisioning profile ProvisionsAllDevices is not a boolean.",
        ),
      );
    provisionsAllDevices = rawAllDevices;
  }

  const rawExpiration = value["ExpirationDate"];
  let expirationDate: string | null = null;
  let expirationPassed: boolean | null = null;
  if (rawExpiration !== undefined) {
    if (!(rawExpiration instanceof Date))
      return err(
        malformed("Provisioning profile ExpirationDate is not a date."),
      );
    expirationDate = rawExpiration.toISOString();
    expirationPassed = rawExpiration.getTime() < now.getTime();
  }

  const rawDer = value["DER-Encoded-Profile"];
  let derEncodedProfile: Buffer | null = null;
  if (rawDer !== undefined) {
    if (!Buffer.isBuffer(rawDer) && !(rawDer instanceof Uint8Array))
      return err(
        malformed("Provisioning profile DER-Encoded-Profile is not data."),
      );
    derEncodedProfile = Buffer.isBuffer(rawDer)
      ? rawDer
      : Buffer.from(rawDer as Uint8Array);
  }

  return ok({
    format,
    developerCertificates,
    entitlements,
    provisionedDevices,
    provisionsAllDevices,
    expirationDate,
    expirationPassed,
    derEncodedProfile,
    undocumented,
    classification: classifyProvisioningProfile(
      provisionsAllDevices,
      provisionedDevices,
    ),
    limitations,
  });
};

const CMS_SIGNED_DATA_OID_BYTES = [
  0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
] as const;

/**
 * Whether a prefix opens with a DER ContentInfo of contentType signedData.
 * Apple writes profiles as DER; indefinite BER is not claimed here.
 */
export const hasCmsSignedDataPrefix = (prefix: Uint8Array): boolean => {
  if (prefix.length < 4 || prefix[0] !== 0x30) return false;
  let cursor = 1;
  const first = prefix[cursor]!;
  if (first < 0x80) cursor += 1;
  else {
    const lengthBytes = first & 0x7f;
    if (lengthBytes === 0 || lengthBytes > 4) return false;
    if (prefix.length < 2 + lengthBytes) return false;
    cursor += 1 + lengthBytes;
  }
  if (prefix.length < cursor + CMS_SIGNED_DATA_OID_BYTES.length) return false;
  return CMS_SIGNED_DATA_OID_BYTES.every(
    (byte, index) => prefix[cursor + index] === byte,
  );
};

/** The basenames Apple platforms give an embedded provisioning profile. */
export const isProvisioningProfilePath = (path: string): boolean => {
  const lower = path.toLowerCase();
  return (
    lower.endsWith("embedded.provisionprofile") ||
    lower.endsWith("embedded.mobileprovision")
  );
};
