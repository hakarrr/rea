import { expect, it } from "vitest";

import {
  inspectPythonWheelInputSchema,
  isUnsafeWheelPath,
  parseWheelHeaders,
  pythonWheelContentKind,
  wheelEntryPoints,
  wheelFile,
  wheelMetadata,
  wheelRecordRows,
} from "./pythonWheel.js";

it("joins continuation lines and stops at the body", () => {
  const headers = parseWheelHeaders(
    "Name: a\nSummary: one\n  two\nRequires-Dist: x\nRequires-Dist: y\n\nName: body\n",
  );
  expect(headers.get("summary")).toEqual(["one\ntwo"]);
  expect(headers.get("requires-dist")).toEqual(["x", "y"]);
  expect(headers.get("name")).toEqual(["a"]);
});

it("keeps unknown values null instead of guessing", () => {
  expect(wheelMetadata("Metadata-Version: 2.1\n").name).toBeNull();
  const wheel = wheelFile("Root-Is-Purelib: maybe\nTag: py3-none\n");
  expect(wheel.root_is_purelib).toBeNull();
  expect(wheel.tags).toEqual([
    { raw: "py3-none", python: null, abi: null, platform: null },
  ]);
});

it("reads entry point groups and ignores comments", () => {
  expect(
    wheelEntryPoints(
      "# c\n[console_scripts]\na = m:f\n[x.y]\nb = n:g [extra]\n",
    ),
  ).toEqual([
    { group: "console_scripts", name: "a", value: "m:f" },
    { group: "x.y", name: "b", value: "n:g [extra]" },
  ]);
});

it("parses quoted RECORD fields and marks malformed rows", () => {
  const rows = wheelRecordRows('"a,b.py",sha256=AB,3\r\nbad,row\nplain,,\n');
  expect(rows[0]).toMatchObject({
    path: "a,b.py",
    algorithm: "sha256",
    digest: "AB",
    size: 3,
    valid: true,
  });
  expect(rows[1]?.valid).toBe(false);
  expect(rows[2]).toMatchObject({ valid: true, digest: null, size: null });
});

it("classifies paths and unsafe names", () => {
  expect(pythonWheelContentKind("a/b.py")).toBe("python_module");
  expect(pythonWheelContentKind("a/b.pyc")).toBe("bytecode");
  expect(pythonWheelContentKind("a/b.cpython-311-x86_64-linux-gnu.so")).toBe(
    "native_extension",
  );
  expect(pythonWheelContentKind("x-1.dist-info/RECORD")).toBe("dist_info");
  expect(pythonWheelContentKind("x-1.data/scripts/s")).toBe("data");
  expect(isUnsafeWheelPath("../a")).toBe(true);
  expect(isUnsafeWheelPath("/a")).toBe(true);
  expect(isUnsafeWheelPath("a\\b")).toBe(true);
  expect(isUnsafeWheelPath("a/b")).toBe(false);
});

it("applies the documented budget defaults and bounds", () => {
  const input = inspectPythonWheelInputSchema.parse({ path: "/a/b.whl" });
  expect(input).toMatchObject({
    max_entries: 4096,
    max_metadata_bytes: 1048576,
  });
  expect(() =>
    inspectPythonWheelInputSchema.parse({ path: "/a/b.whl", max_entries: 0 }),
  ).toThrow();
});
