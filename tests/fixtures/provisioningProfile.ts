import { buildProvisioningProfileCms } from "../../src/domain/apple/provisioningProfileCms.fixture.js";

/** The issue #4300 fixture payload: one undecodable certificate entry. */
export const PROFILE_PAYLOAD = Buffer.from(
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

export const buildProfile = (): Buffer =>
  buildProvisioningProfileCms({ payload: PROFILE_PAYLOAD });
