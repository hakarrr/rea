import { expect, it } from "vitest";

import {
  classifyProvisioningProfile,
  decodeProvisioningProfilePayload,
} from "./provisioningProfile.js";

const NOW = new Date("2026-06-01T00:00:00Z");

const xmlPayload = (inner: string): Buffer =>
  Buffer.from(
    `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>${inner}</dict></plist>`,
    "utf8",
  );

const FIXTURE_INNER =
  "<key>Name</key><string>REA Fixture Profile</string>" +
  "<key>TeamIdentifier</key><array><string>ABCDE12345</string></array>" +
  "<key>ExpirationDate</key><date>2030-01-01T00:00:00Z</date>" +
  "<key>ProvisionedDevices</key><array><string>00000000-0000000000000000</string></array>" +
  "<key>Entitlements</key><dict>" +
  "<key>com.apple.application-identifier</key><string>ABCDE12345.com.example.fixture</string>" +
  "<key>keychain-access-groups</key><array><string>ABCDE12345.*</string></array>" +
  "<key>com.apple.security.get-task-allow</key><true/>" +
  "</dict>" +
  "<key>DeveloperCertificates</key><array><data>AAAA</data></array>";

it("decodes the issue fixture payload into documented and undocumented keys", () => {
  const read = decodeProvisioningProfilePayload(xmlPayload(FIXTURE_INNER), NOW);
  expect(read.ok).toBe(true);
  if (!read.ok) return;
  const profile = read.value;
  expect(profile.format).toBe("xml");
  expect(profile.expirationDate).toBe("2030-01-01T00:00:00.000Z");
  expect(profile.expirationPassed).toBe(false);
  expect(profile.provisionedDevices).toEqual(["00000000-0000000000000000"]);
  expect(profile.provisionsAllDevices).toBeNull();
  expect(profile.derEncodedProfile).toBeNull();
  // The undecodable certificate entry is kept as raw bytes, not dropped.
  expect(profile.developerCertificates).toHaveLength(1);
  expect(profile.developerCertificates[0]).toEqual(Buffer.from([0x00, 0x00, 0x00]));
  expect(profile.entitlements).toMatchObject({
    "com.apple.application-identifier": "ABCDE12345.com.example.fixture",
    "keychain-access-groups": ["ABCDE12345.*"],
  });
  // Name and TeamIdentifier keep raw values and are marked undocumented.
  expect(profile.undocumented).toEqual([
    { key: "Name", value: "REA Fixture Profile" },
    { key: "TeamIdentifier", value: ["ABCDE12345"] },
  ]);
  expect(profile.classification).toMatchObject({
    candidates: ["development", "ad-hoc"],
    basis: ["ProvisionedDevices"],
  });
});

it("classifies ProvisionsAllDevices as Developer ID or In-House", () => {
  expect(classifyProvisioningProfile(true, null)).toMatchObject({
    candidates: ["developer-id", "in-house-enterprise"],
    basis: ["ProvisionsAllDevices"],
  });
});

it("classifies neither key as consistent with App Store, not proven", () => {
  const classification = classifyProvisioningProfile(null, null);
  expect(classification.candidates).toEqual(["app-store"]);
  expect(classification.statement).toContain("consistent with App Store");
  expect(classification.statement).toContain("not proven");
});

it("classifies a present-but-false ProvisionsAllDevices as unknown", () => {
  expect(classifyProvisioningProfile(false, null).candidates).toEqual([
    "unknown",
  ]);
});

it("reports a past expiration at the observation time", () => {
  const read = decodeProvisioningProfilePayload(
    xmlPayload("<key>ExpirationDate</key><date>2020-01-01T00:00:00Z</date>"),
    NOW,
  );
  expect(read.ok && read.value.expirationPassed).toBe(true);
});

it("keeps a nested DER-Encoded-Profile as raw bytes", () => {
  const read = decodeProvisioningProfilePayload(
    xmlPayload("<key>DER-Encoded-Profile</key><data>AQID</data>"),
    NOW,
  );
  expect(
    read.ok && read.value.derEncodedProfile?.equals(Buffer.from([1, 2, 3])),
  ).toBe(true);
});

it("fails closed when a documented key has the wrong shape", () => {
  const read = decodeProvisioningProfilePayload(
    xmlPayload("<key>ProvisionedDevices</key><string>not-an-array</string>"),
    NOW,
  );
  expect(read.ok).toBe(false);
  if (read.ok) return;
  expect(read.error).toMatchObject({
    kind: "malformed",
    message: expect.stringContaining("ProvisionedDevices"),
  });
});

it("fails closed when the payload is not a plist dictionary", () => {
  const read = decodeProvisioningProfilePayload(
    Buffer.from("this is not a plist", "utf8"),
    NOW,
  );
  expect(read.ok).toBe(false);
});
