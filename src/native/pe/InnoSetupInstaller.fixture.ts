import { crc32 } from "node:zlib";

import { peResourceFixture } from "../../domain/pe/peResources.fixture.js";
import { peOverlayImage } from "./PeOverlay.fixture.js";

/** Loader magics by label, written out here so the parser's table is checked against them. */
export const INNO_FIXTURE_MAGICS = {
  rDlPtS02: Buffer.from("rDlPtS02\x87eVx", "latin1"),
  rDlPtS04: Buffer.from("rDlPtS04\x87eVx", "latin1"),
  rDlPtS05: Buffer.from("rDlPtS05\x87eVx", "latin1"),
  rDlPtS06: Buffer.from("rDlPtS06\x87eVx", "latin1"),
  rDlPtS07: Buffer.from("rDlPtS07\x87eVx", "latin1"),
  "rDlPtS-5.1.5": Buffer.concat([
    Buffer.from("rDlPtS", "latin1"),
    Buffer.from([0xcd, 0xe6, 0xd7, 0x7b, 0x0b, 0x2a]),
  ]),
  "nS5W7dT-5.1.5": Buffer.concat([
    Buffer.from("nS5W7dT", "latin1"),
    Buffer.from([0x83, 0xaa, 0x1b, 0x0f, 0x6a]),
  ]),
} as const;
export type InnoFixtureMagic = keyof typeof INNO_FIXTURE_MAGICS;

const u32s = (...values: readonly number[]): Buffer => {
  const bytes = Buffer.alloc(values.length * 4);
  values.forEach((value, index) => bytes.writeUInt32LE(value >>> 0, index * 4));
  return bytes;
};

/** Which fields a magic's table carries. */
const FIELDS: Record<
  InnoFixtureMagic,
  { revision: boolean; exeCompressed: boolean; message: boolean; crc: boolean }
> = {
  rDlPtS02: { revision: false, exeCompressed: true, message: true, crc: false },
  rDlPtS04: {
    revision: false,
    exeCompressed: true,
    message: false,
    crc: false,
  },
  rDlPtS05: {
    revision: false,
    exeCompressed: true,
    message: false,
    crc: false,
  },
  rDlPtS06: { revision: false, exeCompressed: true, message: false, crc: true },
  rDlPtS07: {
    revision: false,
    exeCompressed: false,
    message: false,
    crc: true,
  },
  "rDlPtS-5.1.5": {
    revision: true,
    exeCompressed: false,
    message: false,
    crc: true,
  },
  "nS5W7dT-5.1.5": {
    revision: true,
    exeCompressed: false,
    message: false,
    crc: true,
  },
};

export interface InnoTableOptions {
  readonly magic?: InnoFixtureMagic;
  readonly headerOffset?: number;
  readonly dataOffset?: number;
  readonly corruptCrc?: boolean;
}

/** One loader offset table. */
export const innoLoaderTable = (options: InnoTableOptions = {}): Buffer => {
  const label = options.magic ?? "nS5W7dT-5.1.5";
  const fields = FIELDS[label];
  const body = Buffer.concat([
    INNO_FIXTURE_MAGICS[label],
    fields.revision ? u32s(1) : Buffer.alloc(0),
    u32s(0, 0x1000),
    fields.exeCompressed ? u32s(0x800) : Buffer.alloc(0),
    u32s(0x2000, 0xc0ffee),
    fields.message ? u32s(0x300) : Buffer.alloc(0),
    u32s(options.headerOffset ?? 0, options.dataOffset ?? 0x5000),
  ]);
  return fields.crc
    ? Buffer.concat([
        body,
        u32s((crc32(body) >>> 0) ^ (options.corruptCrc === true ? 1 : 0)),
      ])
    : body;
};

/** The 64-byte NUL-padded setup header version string. */
export const innoVersionString = (text: string): Buffer => {
  const bytes = Buffer.alloc(64);
  bytes.write(text, "latin1");
  return bytes;
};

/** The 12-byte version string of releases before 1.3. */
export const innoLegacyVersionString = (version = "1.2.10"): Buffer =>
  Buffer.concat([
    Buffer.from(`i${version}--32`, "latin1"),
    Buffer.from([0x1a]),
  ]);

/** A sized block, as 4.0.9 and later frame it: CRC, stored size, compressed flag, data. */
export const innoSizedBlock = (
  data: Buffer,
  options: {
    compressed?: boolean;
    corruptCrc?: boolean;
    storedSize?: number;
  } = {},
): Buffer => {
  const framing = Buffer.concat([
    u32s(options.storedSize ?? data.length),
    Buffer.from([options.compressed === true ? 1 : 0]),
  ]);
  return Buffer.concat([
    u32s((crc32(framing) >>> 0) ^ (options.corruptCrc === true ? 1 : 0)),
    framing,
    data,
  ]);
};

/** A block of releases before 4.0.9: CRC, compressed size, uncompressed size, data. */
export const innoLegacyBlock = (
  data: Buffer,
  options: { stored?: boolean } = {},
): Buffer =>
  Buffer.concat([
    u32s(0),
    u32s(options.stored === true ? 0xffffffff : data.length, data.length),
    data,
  ]);

export interface InnoInstallerOptions extends InnoTableOptions {
  readonly via?: "resource" | "pointer";
  readonly plus?: boolean;
  readonly version?: Buffer;
  readonly block?: Buffer;
}

/** A PE image carrying a loader table and an Inno setup header after the image. */
export const innoInstallerImage = (
  options: InnoInstallerOptions = {},
): Buffer => {
  const header = Buffer.concat([
    options.version ?? innoVersionString("Inno Setup Setup Data (5.5.6) (u)"),
    options.block ?? innoSizedBlock(Buffer.alloc(32, 7)),
  ]);
  const plus = options.plus === true;
  if (options.via === "pointer") {
    const imageEnd = peOverlayImage({ plus }).length;
    const table = innoLoaderTable({
      ...options,
      headerOffset:
        options.headerOffset ?? imageEnd + innoLoaderTable(options).length,
    });
    const bytes = peOverlayImage({
      plus,
      trailing: Buffer.concat([table, header]),
    });
    bytes.writeUInt32LE(0x6f6e6e49, 0x30);
    bytes.writeUInt32LE(imageEnd, 0x34);
    bytes.writeUInt32LE(~imageEnd >>> 0, 0x38);
    return bytes;
  }
  const resource = (table: Buffer) =>
    peResourceFixture(plus, [
      { type: 10, name: 11111, language: 1033, payload: table },
    ]).bytes;
  const imageLength = resource(innoLoaderTable(options)).length;
  const image = resource(
    innoLoaderTable({
      ...options,
      headerOffset: options.headerOffset ?? imageLength,
    }),
  );
  return Buffer.concat([image, header]);
};
