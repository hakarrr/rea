import { describe, expect, it } from "vitest";
import { installShieldHeaderFile } from "./installShieldHeader.fixture.js";
import {
  INSTALLSHIELD_HEADER_LIMITATIONS,
  installShieldHeaderSchema,
  installShieldMajorVersion,
  readInstallShieldHeader,
} from "./installShieldHeader.js";
import { ParseFailureError } from "../parseFailure.js";

const failure = (bytes: Buffer) => {
  try {
    readInstallShieldHeader(bytes);
  } catch (cause) {
    expect(cause).toBeInstanceOf(ParseFailureError);
    if (cause instanceof ParseFailureError)
      return { ...cause.failure, message: cause.message };
  }
  throw new Error("Expected a parse failure");
};

describe("readInstallShieldHeader", () => {
  it("reads the common header, descriptor and offset arrays", () => {
    const header = readInstallShieldHeader(installShieldHeaderFile());
    expect(header).toMatchObject({
      version: 0x01005000,
      version_scheme: "v1",
      major_version: 5,
      volume_info: 1,
      descriptor_offset: 20,
      file_table_offset: 0x276,
      file_table_size: 28,
      file_table_size_repeat: 28,
      file_table_offset_repeat: 0x276,
      directory_count: 2,
      file_count: 5,
      file_group_count: 3,
      component_count: 4,
    });
    const report = {
      artifact: {
        path: "/a/data1.hdr",
        sha256: "ab".repeat(32),
        bytes: 20 + 0x276 + 28,
      },
      ...header,
      limitations: [...INSTALLSHIELD_HEADER_LIMITATIONS],
    };
    expect(installShieldHeaderSchema.parse(report)).toEqual(report);
  });

  it("maps version words the way unshield does", () => {
    expect(installShieldMajorVersion(0x01006000)).toEqual({
      scheme: "v1",
      major: 6,
    });
    expect(installShieldMajorVersion(0x02000000 | 1700)).toEqual({
      scheme: "v2",
      major: 17,
    });
    expect(installShieldMajorVersion(0x04000000 | 2400)).toEqual({
      scheme: "v4",
      major: 24,
    });
    expect(installShieldMajorVersion(0x04000000)).toEqual({
      scheme: "v4",
      major: 0,
    });
    expect(installShieldMajorVersion(0x03000064)).toEqual({
      scheme: "unmapped",
      major: null,
    });
  });

  it("honours a descriptor that does not follow the common header", () => {
    expect(
      readInstallShieldHeader(installShieldHeaderFile({ padding: 40 })),
    ).toMatchObject({ descriptor_offset: 60, file_count: 5 });
  });

  it("reports mismatched file table sizes without refusing", () => {
    const header = readInstallShieldHeader(
      installShieldHeaderFile({ sizeRepeat: 99 }),
    );
    expect(header).toMatchObject({
      file_table_size_repeat: 99,
      file_table_sizes_agree: false,
    });
  });

  it("separates a Microsoft Cabinet from other files", () => {
    const mscf = Buffer.alloc(64);
    mscf.write("MSCF", 0, "latin1");
    expect(failure(mscf)).toMatchObject({
      kind: "unrecognized",
      message: expect.stringContaining("Microsoft Cabinet"),
    });
    expect(failure(Buffer.alloc(64))).toMatchObject({ kind: "unrecognized" });
  });

  it("refuses a missing descriptor and reports truncation", () => {
    expect(
      failure(installShieldHeaderFile({ descriptorSize: 0 })),
    ).toMatchObject({ kind: "malformed" });
    const full = installShieldHeaderFile();
    expect(failure(full.subarray(0, 2))).toMatchObject({ kind: "truncated" });
    expect(failure(full.subarray(0, 16))).toMatchObject({ kind: "truncated" });
    expect(failure(full.subarray(0, 20 + 0x276 - 1))).toMatchObject({
      kind: "truncated",
    });
    expect(failure(full.subarray(0, full.length - 1))).toMatchObject({
      kind: "truncated",
    });
  });
});
