import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, beforeAll, expect, it } from "vitest";

import { bufferByteSource } from "../domain/byteSource.js";
import { ParseFailureError } from "../domain/parseFailure.js";
import {
  inspectSysdiagnoseBundleInputSchema,
  sysdiagnoseBundleSchema,
} from "../domain/sysdiagnose/sysdiagnoseBundle.js";
import {
  gzipTarFixture,
  tarFixture,
  type TarFixtureMember,
} from "../artifacts/tar/tar.fixture.js";
import { parseSysdiagnoseBundle } from "./SysdiagnoseBundleParser.js";
import {
  SYSDIAGNOSE_MEMBERS,
  SYSDIAGNOSE_ROOT,
  sysdiagnoseZipFixture,
} from "./SysdiagnoseBundle.fixture.js";

const defaults = inspectSysdiagnoseBundleInputSchema.parse({
  path: "/artifacts/sysdiagnose.zip",
});
const sha = (bytes: Uint8Array) =>
  createHash("sha256").update(bytes).digest("hex");

const parseBytes = (
  bytes: Uint8Array,
  path: string,
  input: Partial<typeof defaults> = {},
) =>
  parseSysdiagnoseBundle(
    bufferByteSource(Buffer.from(bytes)),
    { path, sha256: sha(bytes), bytes: bytes.length },
    { ...defaults, path, ...input },
  );

const tarMembers: TarFixtureMember[] = Object.entries(SYSDIAGNOSE_MEMBERS).map(
  ([name, data]) => ({ name, data }),
);

let dir = "";
beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "rea-sysdiag-"));
});
afterAll(async () => {
  await rm(dir, { recursive: true, force: true });
});

const writeArchive = async (name: string, bytes: Uint8Array) => {
  const path = join(dir, name);
  await writeFile(path, bytes);
  return path;
};

const familyFiles = (report: Awaited<ReturnType<typeof parseBytes>>) =>
  Object.fromEntries(report.families.map((row) => [row.family, row.files]));

it("inventories a ZIP by name and sorts members into families", async () => {
  const bytes = await sysdiagnoseZipFixture();
  const report = await parseBytes(bytes, "/artifacts/sysdiagnose.zip");
  expect(() => sysdiagnoseBundleSchema.parse(report)).not.toThrow();
  expect(report.packaging).toBe("zip");
  expect(report.bundle_root).toBe(SYSDIAGNOSE_ROOT);
  expect(report.files).toBe(Object.keys(SYSDIAGNOSE_MEMBERS).length);
  expect(familyFiles(report)).toEqual({
    unified_log_archive: 2,
    crash_report: 1,
    spin_report: 1,
    process_snapshot: 1,
    network_diagnostics: 1,
    other: 2,
  });
  expect(report.coverage.status).toBe("complete");
});

it("lists a nested archive as an ordinary member without opening it", async () => {
  const bytes = await sysdiagnoseZipFixture();
  const report = await parseBytes(bytes, "/artifacts/sysdiagnose.zip");
  const nested = report.entries.find((entry) =>
    entry.path.endsWith("nested.zip"),
  );
  expect(nested).toMatchObject({ kind: "file", family: "other" });
  expect(report.limitations.join(" ")).toContain("not opened");
});

it("inventories a tar and a tar.gz the same way", async () => {
  for (const [name, bytes, packaging] of [
    ["a.tar", tarFixture(tarMembers), "tar"],
    ["a.tar.gz", gzipTarFixture(tarMembers), "tar.gz"],
  ] as const) {
    const path = await writeArchive(name, bytes);
    const report = await parseBytes(bytes, path);
    expect(report.packaging).toBe(packaging);
    expect(report.files).toBe(Object.keys(SYSDIAGNOSE_MEMBERS).length);
    expect(familyFiles(report).unified_log_archive).toBe(2);
    expect(report.bundle_root).toBe(SYSDIAGNOSE_ROOT);
  }
});

it("caps the listing but counts every member", async () => {
  const bytes = await sysdiagnoseZipFixture();
  const report = await parseBytes(bytes, "/artifacts/sysdiagnose.zip", {
    max_listed_entries: 3,
  });
  expect(report.entries).toHaveLength(3);
  expect(report.entries_truncated).toBe(true);
  expect(report.entry_count).toBe(Object.keys(SYSDIAGNOSE_MEMBERS).length);
});

it("fails above max_entries instead of returning a partial inventory", async () => {
  const bytes = await sysdiagnoseZipFixture();
  await expect(
    parseBytes(bytes, "/artifacts/sysdiagnose.zip", { max_entries: 2 }),
  ).rejects.toBeInstanceOf(ParseFailureError);
});

it("refuses a file that is not an archive", async () => {
  await expect(
    parseBytes(Buffer.from("not an archive at all"), "/artifacts/x.bin"),
  ).rejects.toBeInstanceOf(ParseFailureError);
});
