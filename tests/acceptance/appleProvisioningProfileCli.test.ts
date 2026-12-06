import { writeFile } from "node:fs/promises";
import { expect } from "vitest";
import { artifactInventoryResultSchema } from "../../src/domain/artifactGraph.js";
import { artifactInspectionResultSchema } from "../../src/domain/artifactInspection.js";
import { parseEvidence } from "../../src/domain/evidence.js";
import { buildProvisioningProfileCms } from "../../src/domain/apple/provisioningProfileCms.fixture.js";
import {
  buildProfile,
  PROFILE_PAYLOAD,
} from "../fixtures/provisioningProfile.js";
import { workspaceCliTest as test } from "../support/cli/workspaceCliFixture.js";

const readInventory = (reply: unknown) => {
  const inspection = artifactInspectionResultSchema.parse(
    parseEvidence(reply).normalized_result,
  );
  return artifactInventoryResultSchema.parse(
    inspection.substeps.find((step) => step.operation === "inventory_artifact")
      ?.evidence.normalized_result,
  );
};

test("inventories an Apple provisioning profile and honors a certificate allowance", async ({
  cli,
  workspace,
}) => {
  const path = workspace.path("embedded.provisionprofile");
  await writeFile(path, buildProfile());

  const inspect = async () =>
    cli.run({
      arguments: ["inspect-artifact", path, "--json"],
    });

  const ok = await inspect();
  expect(ok.exitCode, ok.stderr + JSON.stringify(ok.json)).toBe(0);
  const inventory = readInventory(ok.json);
  expect(inventory.manifest.root_format).toBe("apple-provisioning-profile");
  expect(
    inventory.occurrences.find((row) => row.logical_path === ".")
      ?.format_metadata,
  ).toMatchObject({
    kind: "apple-provisioning-profile",
    wrapper: "cms-signed-data",
    expiration_date: "2030-01-01T00:00:00.000Z",
    provisioned_devices: ["00000000-0000000000000000"],
    der_encoded_profile: false,
  });
});

test("refuses a profile over the certificate-count admission", async ({
  cli,
  workspace,
}) => {
  const path = workspace.path("embedded.provisionprofile");
  // Two DeveloperCertificates entries; one admitted refuses the inventory.
  const two = Buffer.from(
    PROFILE_PAYLOAD.toString("utf8").replace(
      "<data>AAAA</data>",
      "<data>AAAA</data><data>AAAA</data>",
    ),
    "utf8",
  );
  await writeFile(path, buildProvisioningProfileCms({ payload: two }));
  const refused = await cli.run({
    arguments: [
      "inspect-artifact",
      path,
      "--json",
      "--artifact-limits",
      JSON.stringify({
        apple_provisioning_profile: { certificate_count: 1 },
      }),
    ],
  });
  expect(refused.exitCode).not.toBe(0);
  expect(`${refused.stderr}${JSON.stringify(refused.json ?? "")}`).toContain(
    "artifact_limits.apple_provisioning_profile.certificate_count",
  );
});
