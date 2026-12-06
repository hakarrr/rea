import { z } from "zod";
import { uint32 } from "./primitives.js";
import { jsonValueSchema } from "../jsonValue.js";

/** One decoded X.509 identity, as the CMS wrapper or payload records it. */
export const profileCertificateIdentitySchema = z.strictObject({
  subject_common_name: z.string().nullable(),
  subject_organizational_unit: z.string().nullable(),
  issuer_common_name: z.string().nullable(),
  serial_hex: z.string(),
  not_before: z.string(),
  not_after: z.string(),
  /** SHA-256 of the certificate's DER encoding, lowercase hex. */
  sha256_fingerprint: z.string(),
});

/** File-level facts one embedded provisioning profile inventory established. */
export const appleProvisioningProfileMetadataSchema = z.strictObject({
  kind: z.literal("apple-provisioning-profile"),
  /** The wrapper is a CMS signed-data message; the signer is reported, not trusted. */
  wrapper: z.literal("cms-signed-data"),
  payload_sha256: z.string(),
  payload_format: z.enum(["xml", "binary"]),
  signers: z.array(profileCertificateIdentitySchema),
  /** Each DeveloperCertificates entry, decodable or reported undecodable. */
  developer_certificates: z.array(
    z.strictObject({
      index: uint32,
      decodable: z.boolean(),
      identity: profileCertificateIdentitySchema.nullable(),
      error: z.string().nullable(),
      sha256_fingerprint: z.string(),
    }),
  ),
  expiration_date: z.string().nullable(),
  /** Whether the expiration is past at the recorded observation time. */
  expiration_passed: z.boolean().nullable(),
  observed_at: z.string(),
  provisioned_devices: z.array(z.string()).nullable(),
  provisions_all_devices: z.boolean().nullable(),
  der_encoded_profile: z.boolean(),
  /** The profile's entitlement allowlist, as decoded plist JSON. */
  entitlements: jsonValueSchema.nullable(),
  /** Payload keys TN3125 does not document; raw values, no meaning attached. */
  undocumented_keys: z.array(
    z.strictObject({ key: z.string(), value: jsonValueSchema }),
  ),
  classification: z.strictObject({
    candidates: z.array(z.string()),
    basis: z.array(z.string()),
    statement: z.string(),
  }),
});

/** One inventoried member's identity inside the profile. */
export const appleProvisioningProfileMemberMetadataSchema = z.strictObject({
  kind: z.literal("apple-provisioning-profile-member"),
  member: z.enum(["payload", "developer-certificate", "der-profile"]),
  index: uint32.nullable(),
});

export type AppleProvisioningProfileMetadata = z.infer<
  typeof appleProvisioningProfileMetadataSchema
>;
export type AppleProvisioningProfileMemberMetadata = z.infer<
  typeof appleProvisioningProfileMemberMetadataSchema
>;
