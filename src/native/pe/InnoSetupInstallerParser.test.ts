import { describe, expect, it } from "vitest";
import {
  INNO_SETUP_INSTALLER_LIMITATIONS,
  innoSetupInstallerSchema,
  type InnoSetupInstaller,
} from "../../domain/native/innoSetupInstaller.js";
import { ParseFailureError } from "../../domain/parseFailure.js";
import { peOverlayImage } from "./PeOverlay.fixture.js";
import {
  innoInstallerImage,
  innoLegacyBlock,
  innoLegacyVersionString,
  innoLoaderTable,
  innoSizedBlock,
  innoVersionString,
  type InnoFixtureMagic,
} from "./InnoSetupInstaller.fixture.js";
import { parseInnoSetupInstaller } from "./InnoSetupInstallerParser.js";

const artifactFor = (bytes: Buffer): InnoSetupInstaller["artifact"] => ({
  path: "/artifacts/setup.exe",
  sha256: "ab".repeat(32),
  bytes: bytes.length,
});
const parse = (bytes: Buffer) =>
  parseInnoSetupInstaller(bytes, artifactFor(bytes));

const failure = async (bytes: Buffer) => {
  try {
    await parse(bytes);
  } catch (cause) {
    expect(cause).toBeInstanceOf(ParseFailureError);
    if (cause instanceof ParseFailureError) return cause.failure;
  }
  throw new Error("Expected a parse failure");
};

describe("parseInnoSetupInstaller", () => {
  it.each(["resource", "pointer"] as const)(
    "reports the loader table and a stored sized block through the %s",
    async (via) => {
      const bytes = innoInstallerImage({ via });
      const report = await parse(bytes);
      expect(innoSetupInstallerSchema.parse(report)).toEqual(report);
      expect(report).toMatchObject({
        format: "pe32",
        loader: {
          location: via === "resource" ? "pe_resource" : "header_pointer",
          magic: "nS5W7dT-5.1.5",
          since: "5.1.5",
          revision: 1,
          exe_offset: 0x1000,
          exe_uncompressed_size: 0x2000,
          exe_compressed_size: null,
          exe_checksum_algorithm: "crc32",
          message_offset: null,
          table_checksum: "valid",
        },
        setup: {
          version_string: "Inno Setup Setup Data (5.5.6) (u)",
          legacy_version_string: false,
          version: "5.5.6",
          unicode: true,
          isx: false,
        },
        header_block: {
          framing: "sized",
          stored_size: 32,
          uncompressed_size: null,
          compression: "none",
          checksum: "valid",
        },
        limitations: [...INNO_SETUP_INSTALLER_LIMITATIONS],
      });
      expect(report.loader.header_offset).toBe(bytes.length - (64 + 9 + 32));
    },
  );

  it("reports PE32+ images", async () => {
    expect(await parse(innoInstallerImage({ plus: true }))).toMatchObject({
      format: "pe32-plus",
    });
  });

  it("classifies LZMA1 from 4.1.6, zlib before it, and flags a bad block CRC", async () => {
    const lzma = await parse(
      innoInstallerImage({
        version: innoVersionString("Inno Setup Setup Data (6.2.1)"),
        block: innoSizedBlock(Buffer.alloc(16), { compressed: true }),
      }),
    );
    expect(lzma.header_block).toMatchObject({
      compression: "lzma1",
      checksum: "valid",
    });
    expect(lzma.setup).toMatchObject({ version: "6.2.1", unicode: false });
    const zlib = await parse(
      innoInstallerImage({
        magic: "rDlPtS06",
        version: innoVersionString("Inno Setup Setup Data (4.1.0)"),
        block: innoSizedBlock(Buffer.alloc(16), { compressed: true }),
      }),
    );
    expect(zlib.header_block.compression).toBe("zlib");
    const bad = await parse(
      innoInstallerImage({
        block: innoSizedBlock(Buffer.alloc(16), { corruptCrc: true }),
      }),
    );
    expect(bad.header_block.checksum).toBe("mismatch");
  });

  it("reports a table CRC mismatch without refusing the file", async () => {
    const report = await parse(innoInstallerImage({ corruptCrc: true }));
    expect(report.loader.table_checksum).toBe("mismatch");
  });

  it("recognises ISX variants", async () => {
    const report = await parse(
      innoInstallerImage({
        via: "pointer",
        magic: "rDlPtS07",
        version: innoVersionString(
          "My Inno Setup Extensions Setup Data (3.0.6.1)",
        ),
        block: innoLegacyBlock(Buffer.alloc(8)),
      }),
    );
    expect(report.header_block.framing).toBe("legacy_sizes");
    expect(report.setup).toMatchObject({ version: "3.0.6", isx: true });
    expect(report.loader).toMatchObject({
      magic: "rDlPtS07",
      exe_compressed_size: null,
      table_checksum: "valid",
    });
  });

  it.each([
    ["rDlPtS02", { exeCompressed: 0x800, message: 0x300, crc: "absent" }],
    ["rDlPtS04", { exeCompressed: 0x800, message: null, crc: "absent" }],
    ["rDlPtS06", { exeCompressed: 0x800, message: null, crc: "valid" }],
  ] as const)(
    "reads the %s table layout",
    async (magic: InnoFixtureMagic, expected) => {
      const legacy = magic === "rDlPtS02";
      const report = await parse(
        innoInstallerImage({
          via: "pointer",
          magic,
          version: legacy
            ? innoLegacyVersionString()
            : innoVersionString("Inno Setup Setup Data (4.0.9)"),
          block: legacy
            ? innoLegacyBlock(Buffer.alloc(8), { stored: true })
            : innoSizedBlock(Buffer.alloc(8)),
        }),
      );
      expect(report.loader).toMatchObject({
        magic,
        exe_compressed_size: expected.exeCompressed,
        message_offset: expected.message,
        table_checksum: expected.crc,
      });
      if (legacy)
        expect(report).toMatchObject({
          setup: { legacy_version_string: true, version: "1.2.10" },
          header_block: {
            framing: "legacy_sizes",
            compression: "none",
            uncompressed_size: 8,
            checksum: "unchecked",
          },
        });
    },
  );

  it("refuses a PE without a loader table", async () => {
    expect(await failure(peOverlayImage())).toMatchObject({
      kind: "unrecognized",
    });
  });

  it("refuses a pointer whose complement does not match", async () => {
    const bytes = innoInstallerImage({ via: "pointer" });
    bytes.writeUInt32LE(0, 0x38);
    expect(await failure(bytes)).toMatchObject({ kind: "malformed" });
  });

  it("refuses a table with an unknown magic", async () => {
    const bytes = innoInstallerImage({ via: "pointer" });
    const at = bytes.readUInt32LE(0x34);
    bytes.write("XXXXXXXXXXXX", at, "latin1");
    expect(await failure(bytes)).toMatchObject({ kind: "unrecognized" });
  });

  it("refuses a header whose version string does not name Inno Setup", async () => {
    expect(
      await failure(
        innoInstallerImage({
          version: innoVersionString("Setup Data (5.5.6)"),
        }),
      ),
    ).toMatchObject({ kind: "unrecognized" });
    expect(
      await failure(
        innoInstallerImage({ version: innoVersionString("Inno Setup Data") }),
      ),
    ).toMatchObject({ kind: "malformed" });
  });

  it("reports truncation of the table, the header and the block", async () => {
    const full = innoInstallerImage({ via: "pointer" });
    const tableAt = full.readUInt32LE(0x34);
    expect(await failure(full.subarray(0, tableAt + 20))).toMatchObject({
      kind: "truncated",
    });
    const headerAt = full.length - (64 + 9 + 32);
    expect(await failure(full.subarray(0, headerAt + 20))).toMatchObject({
      kind: "truncated",
    });
    expect(await failure(full.subarray(0, full.length - 1))).toMatchObject({
      kind: "truncated",
    });
    const lying = innoInstallerImage({
      block: innoSizedBlock(Buffer.alloc(4), { storedSize: 0xffffff }),
    });
    expect(await failure(lying)).toMatchObject({ kind: "truncated" });
  });

  it("produces a table of the documented size", () => {
    expect(innoLoaderTable({ magic: "nS5W7dT-5.1.5" })).toHaveLength(
      12 + 4 * 7 + 4,
    );
  });
});
