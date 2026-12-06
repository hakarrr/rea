import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { join } from "node:path";

import { expect, it } from "vitest";

import { buildProvisioningProfileCms } from "../domain/apple/provisioningProfileCms.fixture.js";
import { createTestTempDirectory } from "../../tests/fixtures/temporaryDirectory.js";
import { scanCanonicalArtifactInventory } from "../../tests/fixtures/artifactInventory.js";

const PAYLOAD = Buffer.from(
  '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>' +
    "<key>Name</key><string>REA Fixture Profile</string>" +
    "<key>TeamIdentifier</key><array><string>ABCDE12345</string></array>" +
    "<key>ExpirationDate</key><date>2030-01-01T00:00:00Z</date>" +
    "<key>ProvisionedDevices</key><array><string>00000000-0000000000000000</string></array>" +
    "<key>Entitlements</key><dict>" +
    "<key>com.apple.application-identifier</key><string>ABCDE12345.com.example.fixture</string>" +
    "<key>keychain-access-groups</key><array><string>ABCDE12345.*</string></array>" +
    "<key>com.apple.security.get-task-allow</key><true/>" +
    "</dict>" +
    "<key>DeveloperCertificates</key><array><data>AAAA</data></array>" +
    "</dict></plist>",
  "utf8",
);

const scanProfile = async (
  name: string,
  bytes: Buffer,
): ReturnType<typeof scanCanonicalArtifactInventory> => {
  const directory = await createTestTempDirectory("rea-provisionprofile-");
  const path = join(directory, name);
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, bytes);
  return scanCanonicalArtifactInventory(path);
};

it("decodes the issue fixture: wrapper, documented keys, undocumented keys, classification", async () => {
  const bytes = buildProvisioningProfileCms({ payload: PAYLOAD });
  const inventory = await scanProfile("embedded.provisionprofile", bytes);
  expect(inventory.manifest.root_format).toBe("apple-provisioning-profile");
  const root = inventory.occurrences[0];
  expect(root?.artifact_format).toBe("apple-provisioning-profile");
  const metadata = root?.format_metadata;
  expect(metadata?.kind).toBe("apple-provisioning-profile");
  if (metadata?.kind !== "apple-provisioning-profile") return;
  expect(metadata.wrapper).toBe("cms-signed-data");
  expect(metadata.payload_sha256).toBe(
    createHash("sha256").update(PAYLOAD).digest("hex"),
  );
  // The fixture signer is reported, not trusted.
  expect(metadata.signers).toHaveLength(1);
  expect(metadata.signers[0]).toMatchObject({
    subject_common_name: "REA Fixture Signer",
    subject_organizational_unit: "REA Fixture Unit",
    issuer_common_name: "REA Fixture Signer",
  });
  expect(metadata.signers[0]?.sha256_fingerprint).toMatch(/^[0-9a-f]{64}$/);
  expect(metadata.expiration_date).toBe("2030-01-01T00:00:00.000Z");
  expect(metadata.expiration_passed).toBe(false);
  expect(metadata.provisioned_devices).toEqual(["00000000-0000000000000000"]);
  expect(metadata.der_encoded_profile).toBe(false);
  // The undecodable DeveloperCertificates entry is reported, not dropped.
  expect(metadata.developer_certificates).toHaveLength(1);
  expect(metadata.developer_certificates[0]).toMatchObject({
    index: 0,
    decodable: false,
    identity: null,
  });
  expect(metadata.developer_certificates[0]?.error).toBeTruthy();
  // Name and TeamIdentifier keep raw values, marked undocumented.
  expect(metadata.undocumented_keys).toEqual([
    { key: "Name", value: "REA Fixture Profile" },
    { key: "TeamIdentifier", value: ["ABCDE12345"] },
  ]);
  expect(metadata.entitlements).toMatchObject({
    "com.apple.application-identifier": "ABCDE12345.com.example.fixture",
    "keychain-access-groups": ["ABCDE12345.*"],
  });
  expect(metadata.classification).toMatchObject({
    candidates: ["development", "ad-hoc"],
    basis: ["ProvisionedDevices"],
  });
  // Members: the payload plist and the certificate entry.
  const members = inventory.occurrences
    .map((occurrence) => occurrence.logical_path)
    .filter((path) => path !== ".");
  expect(members).toEqual(["certificates/000000.der", "payload.plist"]);
});

it("recognizes the mobileprovision name inside an app path", async () => {
  const bytes = buildProvisioningProfileCms({ payload: PAYLOAD });
  const inventory = await scanProfile(
    "Payload/Fixture.app/embedded.mobileprovision",
    bytes,
  );
  expect(inventory.manifest.root_format).toBe("apple-provisioning-profile");
});

it("does not claim a CMS file without the Apple profile name", async () => {
  const bytes = buildProvisioningProfileCms({ payload: PAYLOAD });
  const inventory = await scanProfile("signature.p7b", bytes);
  expect(inventory.manifest.root_format).not.toBe("apple-provisioning-profile");
});

it("fails closed on a detached CMS message", async () => {
  const bytes = buildProvisioningProfileCms({
    payload: PAYLOAD,
    detached: true,
  });
  await expect(scanProfile("embedded.provisionprofile", bytes)).rejects.toThrow(
    /detached/,
  );
});

it("fails closed on a plain text file named like a profile", async () => {
  const inventory = await scanProfile(
    "embedded.provisionprofile",
    Buffer.from("not a cms message", "utf8"),
  );
  expect(inventory.manifest.root_format).not.toBe("apple-provisioning-profile");
});
