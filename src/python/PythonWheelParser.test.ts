import { createHash } from "node:crypto";

import { expect, it } from "vitest";

import { bufferByteSource } from "../domain/byteSource.js";
import { ParseFailureError } from "../domain/parseFailure.js";
import {
  inspectPythonWheelInputSchema,
  pythonWheelSchema,
} from "../domain/python/pythonWheel.js";
import { parsePythonWheel } from "./PythonWheelParser.js";
import {
  pythonWheelFixture,
  type WheelFixtureOptions,
} from "./PythonWheel.fixture.js";

const defaults = inspectPythonWheelInputSchema.parse({
  path: "/artifacts/demo_pkg-1.2.3-cp311-cp311-linux_x86_64.whl",
});

const parse = async (
  options: WheelFixtureOptions = {},
  input: Partial<typeof defaults> = {},
) => {
  const bytes = await pythonWheelFixture(options);
  return parsePythonWheel(
    bufferByteSource(bytes),
    {
      path: defaults.path,
      sha256: createHash("sha256").update(bytes).digest("hex"),
      bytes: bytes.length,
    },
    { ...defaults, ...input },
  );
};

const kinds = (report: Awaited<ReturnType<typeof parse>>) =>
  report.record?.findings.map((finding) => finding.kind) ?? [];

it("reads identity, tags, entry points and a clean RECORD from a valid wheel", async () => {
  const report = pythonWheelSchema.parse(await parse());
  expect(report.dist_info).toBe("demo_pkg-1.2.3.dist-info");
  expect(report.metadata).toMatchObject({
    name: "demo-pkg",
    version: "1.2.3",
    requires_python: ">=3.9",
    requires_dist: ["requests (>=2)", "pytest ; extra == 'test'"],
    provides_extra: ["test"],
  });
  expect(report.wheel).toMatchObject({
    wheel_version: "1.0",
    root_is_purelib: false,
  });
  expect(report.wheel?.tags[0]).toEqual({
    raw: "cp311-cp311-manylinux_2_17_x86_64",
    python: "cp311",
    abi: "cp311",
    platform: "manylinux_2_17_x86_64",
  });
  expect(report.entry_points).toContainEqual({
    group: "console_scripts",
    name: "demo",
    value: "demo.cli:main",
  });
  expect(report.contents.map((member) => member.kind)).toEqual(
    expect.arrayContaining([
      "python_module",
      "native_extension",
      "dist_info",
      "data",
    ]),
  );
  expect(report.record?.findings).toEqual([]);
  expect(report.record?.mismatched).toBe(0);
  expect(report.record?.verified).toBeGreaterThan(0);
  expect(report.coverage.status).toBe("complete");
});

it("reports a changed member as a hash mismatch", async () => {
  const report = await parse({ badHash: "sha256=AAAA" });
  expect(report.record?.mismatched).toBe(1);
  expect(report.record?.findings).toContainEqual({
    kind: "hash_mismatch",
    path: "demo/cli.py",
    detail: "sha256",
  });
});

it("reports archive members RECORD does not list and RECORD rows the archive lacks", async () => {
  const report = await parse({
    unlisted: { "demo/extra.py": "x = 1\n" },
    extraRecord: ["demo/ghost.py,sha256=AAAA,3"],
  });
  expect(report.record?.findings).toContainEqual({
    kind: "unlisted_in_archive",
    path: "demo/extra.py",
    detail: null,
  });
  expect(report.record?.findings).toContainEqual({
    kind: "missing_from_archive",
    path: "demo/ghost.py",
    detail: null,
  });
});

it("reports a size disagreement and a duplicate RECORD row", async () => {
  const report = await parse({
    sizes: { "demo/cli.py": 1 },
    extraRecord: ["demo/__init__.py,,"],
  });
  expect(kinds(report)).toEqual(
    expect.arrayContaining(["size_mismatch", "duplicate_record_path"]),
  );
});

it("flags unsafe RECORD paths, unsupported algorithms and missing hashes without trusting them", async () => {
  const report = await parse({
    extraRecord: [
      "../escape.py,sha256=AAAA,1",
      "demo/md5.py,md5=AAAA,1",
      "demo/nohash.py,,1",
    ],
  });
  expect(kinds(report)).toEqual(
    expect.arrayContaining(["unsafe_path", "missing_from_archive"]),
  );
  const archive = await parse({
    extraMembers: { "demo/md5.py": "a", "demo/nohash.py": "b" },
    extraRecord: [],
    dropRows: ["demo/md5.py", "demo/nohash.py"],
  });
  expect(kinds(archive)).toEqual(
    expect.arrayContaining(["unlisted_in_archive"]),
  );
});

it("leaves members past the hash budget unverified and the coverage partial", async () => {
  const report = await parse({}, { max_hash_bytes: 10 });
  expect(report.record?.unverified).toBeGreaterThan(0);
  expect(kinds(report)).toContain("hash_not_checked");
  expect(report.coverage.hashed_bytes).toBeLessThanOrEqual(10);
  expect(report.coverage.status).toBe("partial");
});

it("keeps metadata null and says why when METADATA or RECORD is missing", async () => {
  const noMetadata = await parse({ omitMetadata: true });
  expect(noMetadata.metadata).toBeNull();
  expect(noMetadata.limitations.join(" ")).toContain(
    "METADATA is not in the archive",
  );
  const noRecord = await parse({ omitRecord: true });
  expect(noRecord.record).toBeNull();
  expect(noRecord.coverage.status).toBe("partial");
});

it("does not choose between two root dist-info directories", async () => {
  const report = await parse({ secondDistInfo: true });
  expect(report.dist_info).toBeNull();
  expect(report.metadata).toBeNull();
  expect(report.limitations.join(" ")).toContain(
    "More than one root .dist-info",
  );
});

it("refuses past max_entries and max_metadata_bytes with the named budget", async () => {
  await expect(parse({}, { max_entries: 2 })).rejects.toMatchObject({
    constructor: ParseFailureError,
    failure: { kind: "limit", limit: { name: "max_entries", maximum: 2 } },
  });
  await expect(parse({}, { max_metadata_bytes: 20 })).rejects.toMatchObject({
    constructor: ParseFailureError,
    failure: {
      kind: "limit",
      limit: { name: "max_metadata_bytes", maximum: 20 },
    },
  });
});

it("treats non-ZIP bytes as another format", async () => {
  const bytes = new TextEncoder().encode("not a zip at all");
  await expect(
    parsePythonWheel(
      bufferByteSource(bytes),
      { path: defaults.path, sha256: "0".repeat(64), bytes: bytes.length },
      defaults,
    ),
  ).rejects.toMatchObject({ failure: { kind: "unrecognized" } });
});
