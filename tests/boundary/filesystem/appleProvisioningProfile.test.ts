import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, it } from "vitest";
import { parseBinaryTarget } from "../../../src/application/BinaryTargetResolver.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { inventoryArtifact } from "../../fixtures/artifactInventory.js";
import { extractArtifact } from "../../../src/artifacts/extraction/ArtifactExtraction.js";
import { ArtifactResourceScope } from "../../../src/resources/ArtifactResourceScope.js";
import { buildProfile } from "../../fixtures/provisioningProfile.js";

it("routes, inventories and extracts an Apple provisioning profile", async () => {
  const root = await createTestTempDirectory("rea-provisionprofile-fs-");
  const path = join(root, "embedded.provisionprofile");
  await writeFile(path, buildProfile());

  expect(await parseBinaryTarget(path)).toMatchObject({
    ok: true,
    value: { kind: "archive", format: "apple-provisioning-profile" },
  });

  const inventory = await inventoryArtifact(path);
  expect(inventory.manifest.root_format).toBe("apple-provisioning-profile");
  const members = inventory.occurrences.flatMap((occurrence) =>
    occurrence.format_metadata?.kind === "apple-provisioning-profile-member"
      ? [occurrence]
      : [],
  );
  expect(members.map((member) => member.logical_path)).toEqual([
    "certificates/000000.der",
    "payload.plist",
  ]);

  const scope = new ArtifactResourceScope();
  const outputRoot = join(root, "extracted");
  try {
    const extraction = await extractArtifact({
      inputPath: path,
      inputFormat: "apple-provisioning-profile",
      outputRoot,
      environment: process.env,
      integrityPolicy: "fail",
      resourceScope: scope,
    });
    expect(extraction.artifacts).toHaveLength(2);
    // The payload extracts as the profile's attached property list.
    const payload = await readFile(join(outputRoot, "payload.plist"), "utf8");
    expect(payload).toContain("ProvisionedDevices");
    // An undecodable DeveloperCertificates entry extracts as its raw bytes.
    expect(await readFile(join(outputRoot, "certificates/000000.der"))).toEqual(
      Buffer.from([0, 0, 0]),
    );
  } finally {
    await scope.close();
  }
});
