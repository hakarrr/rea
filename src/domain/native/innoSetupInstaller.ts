import { crc32 } from "node:zlib";
import { z } from "zod";

import { digestSchema } from "../digests.js";
import { absoluteLocalPathStringSchema } from "../localPath.js";
import { parameterBudgetSchema } from "../parameterBudget.js";
import {
  malformedInput,
  truncatedInput,
  unrecognizedInput,
} from "../parseFailure.js";
import { peHeaderAnomaliesSchema } from "./peHeaderAnomalies.js";
import { PE_OVERLAY_FILE_BYTES } from "./peOverlay.js";

const uint = z.number().int().min(0).max(0xffffffff);

/** Format name carried by every Inno Setup parse failure. */
export const INNO_SETUP_FORMAT = "inno-setup-installer" as const;

/** Numeric RT_RCDATA identifier of the loader offset table (Inno Setup 5.1.5 and later). */
export const INNO_LOADER_RESOURCE_ID = 11111 as const;
/** Older loaders keep a pointer to the offset table at this file offset. */
export const INNO_LOADER_POINTER_OFFSET = 0x30 as const;
/** The little-endian word `Inno` that opens that pointer. */
export const INNO_LOADER_POINTER_MAGIC = 0x6f6e6e49 as const;
/** Bytes of the 64-byte NUL-padded setup header version string. */
export const INNO_VERSION_STRING_BYTES = 64 as const;
/** Bytes of the legacy version string, `i1.2.10--16` plus 0x1a. */
export const INNO_LEGACY_VERSION_STRING_BYTES = 12 as const;

export type InnoVersion = readonly [number, number, number];

const magic = (text: string, tail: readonly number[]): Buffer =>
  Buffer.concat([Buffer.from(text, "latin1"), Buffer.from(tail)]);
const rDlPtS = (digits: string) =>
  magic(`rDlPtS${digits}`, [0x87, 0x65, 0x56, 0x78]);

/** Loader table magics, each with the earliest release that writes it. */
export const INNO_LOADER_MAGICS: readonly {
  readonly label: string;
  readonly bytes: Buffer;
  readonly since: InnoVersion;
}[] = [
  { label: "rDlPtS02", bytes: rDlPtS("02"), since: [1, 2, 10] },
  { label: "rDlPtS04", bytes: rDlPtS("04"), since: [4, 0, 0] },
  { label: "rDlPtS05", bytes: rDlPtS("05"), since: [4, 0, 3] },
  { label: "rDlPtS06", bytes: rDlPtS("06"), since: [4, 0, 10] },
  { label: "rDlPtS07", bytes: rDlPtS("07"), since: [4, 1, 6] },
  {
    label: "rDlPtS-5.1.5",
    bytes: magic("rDlPtS", [0xcd, 0xe6, 0xd7, 0x7b, 0x0b, 0x2a]),
    since: [5, 1, 5],
  },
  {
    label: "nS5W7dT-5.1.5",
    bytes: magic("nS5W7dT", [0x83, 0xaa, 0x1b, 0x0f, 0x6a]),
    since: [5, 1, 5],
  },
];

/** `true` when `version` is at or after `other`. */
export const innoVersionAtLeast = (
  version: InnoVersion,
  other: InnoVersion,
): boolean =>
  version[0] !== other[0]
    ? version[0] > other[0]
    : version[1] !== other[1]
      ? version[1] > other[1]
      : version[2] >= other[2];

export const formatInnoVersion = (version: InnoVersion): string =>
  version.join(".");

/** Every limitation the first-slice report states. */
export const INNO_SETUP_INSTALLER_LIMITATIONS = [
  "Only the loader offset table, the setup header version string and the framing of the setup header block are read. The block is not decompressed, so files, registry entries, run entries and Pascal Script are not inventoried.",
  "The setup executable and the file data are located by offset and are not read.",
  "Layouts follow the loader and block formats the innoextract project documents. They are checked against synthetic fixtures, not against real installers.",
] as const;

export type InnoLoaderLocation = "header_pointer" | "pe_resource";

/** Facts the loader offset table declares. */
export interface InnoLoaderTable {
  readonly location: InnoLoaderLocation;
  readonly offset: number;
  readonly magic: string;
  readonly since: InnoVersion;
  readonly revision: number | null;
  readonly exe_offset: number;
  readonly exe_compressed_size: number | null;
  readonly exe_uncompressed_size: number;
  readonly exe_checksum_algorithm: "crc32" | "adler32";
  readonly exe_checksum: number;
  readonly message_offset: number | null;
  readonly header_offset: number;
  readonly data_offset: number;
  readonly table_checksum: "valid" | "mismatch" | "absent";
}

/** Read the loader offset table at `offset`. */
export const readInnoLoaderTable = (
  bytes: Buffer,
  offset: number,
  location: InnoLoaderLocation,
): InnoLoaderTable => {
  if (offset < 0 || offset + 12 > bytes.length)
    throw truncatedInput(
      INNO_SETUP_FORMAT,
      "The loader offset table starts outside the file",
      { offset },
    );
  const head = bytes.subarray(offset, offset + 12);
  const known = INNO_LOADER_MAGICS.find((candidate) =>
    candidate.bytes.equals(head),
  );
  if (known === undefined)
    throw unrecognizedInput(
      INNO_SETUP_FORMAT,
      "The loader offset table has no known Inno Setup magic",
      { offset },
    );
  const since = known.since;
  let at = offset + 12;
  const u32 = (field: string): number => {
    if (at + 4 > bytes.length)
      throw truncatedInput(
        INNO_SETUP_FORMAT,
        `The loader offset table ends inside ${field}`,
        { offset: at, field },
      );
    const value = bytes.readUInt32LE(at);
    at += 4;
    return value;
  };
  const revision = innoVersionAtLeast(since, [5, 1, 5])
    ? u32("revision")
    : null;
  u32("table_size");
  const exeOffset = u32("exe_offset");
  const exeCompressed = innoVersionAtLeast(since, [4, 1, 6])
    ? null
    : u32("exe_compressed_size");
  const exeUncompressed = u32("exe_uncompressed_size");
  const exeChecksum = u32("exe_checksum");
  const messageOffset = innoVersionAtLeast(since, [4, 0, 0])
    ? null
    : u32("message_offset");
  const headerOffset = u32("header_offset");
  const dataOffset = u32("data_offset");
  let tableChecksum: InnoLoaderTable["table_checksum"] = "absent";
  if (innoVersionAtLeast(since, [4, 0, 10])) {
    const covered = bytes.subarray(offset, at);
    tableChecksum =
      crc32(covered) >>> 0 === u32("table_checksum") ? "valid" : "mismatch";
  }
  return {
    location,
    offset,
    magic: known.label,
    since,
    revision,
    exe_offset: exeOffset,
    exe_compressed_size: exeCompressed,
    exe_uncompressed_size: exeUncompressed,
    exe_checksum_algorithm: innoVersionAtLeast(since, [4, 0, 3])
      ? "crc32"
      : "adler32",
    exe_checksum: exeChecksum,
    message_offset: messageOffset,
    header_offset: headerOffset,
    data_offset: dataOffset,
    table_checksum: tableChecksum,
  };
};

/** The pointer older loaders keep at {@link INNO_LOADER_POINTER_OFFSET}, when present. */
export const readInnoLoaderPointer = (bytes: Buffer): number | undefined => {
  if (bytes.length < INNO_LOADER_POINTER_OFFSET + 12) return undefined;
  if (
    bytes.readUInt32LE(INNO_LOADER_POINTER_OFFSET) !== INNO_LOADER_POINTER_MAGIC
  )
    return undefined;
  const target = bytes.readUInt32LE(INNO_LOADER_POINTER_OFFSET + 4);
  const complement = bytes.readUInt32LE(INNO_LOADER_POINTER_OFFSET + 8);
  if (~target >>> 0 !== complement)
    throw malformedInput(
      INNO_SETUP_FORMAT,
      "The loader pointer at 0x30 does not match its complement",
      {
        offset: INNO_LOADER_POINTER_OFFSET + 8,
        field: "offset_table_complement",
      },
    );
  return target;
};

/** The setup header version string and what it implies. */
export interface InnoSetupVersion {
  readonly string: string;
  readonly legacy: boolean;
  readonly version: InnoVersion;
  readonly unicode: boolean;
  readonly isx: boolean;
  /** Bytes the version string occupies before the header block. */
  readonly length: number;
}

const GROUP = /\((\d+)\.(\d+)\.(\d+)(?:\.\d+)?\)?/u;

/** Parse the version string at the start of the setup header. */
export const readInnoSetupVersion = (
  bytes: Buffer,
  offset: number,
): InnoSetupVersion => {
  if (offset < 0 || offset + INNO_LEGACY_VERSION_STRING_BYTES > bytes.length)
    throw truncatedInput(
      INNO_SETUP_FORMAT,
      "The setup header starts outside the file",
      { offset, field: "header_offset" },
    );
  const first = bytes[offset];
  if (
    first === 0x69 &&
    bytes[offset + INNO_LEGACY_VERSION_STRING_BYTES - 1] === 0x1a
  ) {
    const text = bytes.toString(
      "latin1",
      offset,
      offset + INNO_LEGACY_VERSION_STRING_BYTES - 1,
    );
    const match = /^i(\d+)\.(\d+)\.(\d+)--(?:16|32)$/u.exec(text);
    if (match !== null)
      return {
        string: text,
        legacy: true,
        version: [Number(match[1]), Number(match[2]), Number(match[3])],
        unicode: false,
        isx: false,
        length: INNO_LEGACY_VERSION_STRING_BYTES,
      };
  }
  if (offset + INNO_VERSION_STRING_BYTES > bytes.length)
    throw truncatedInput(
      INNO_SETUP_FORMAT,
      "The setup header ends inside its version string",
      { offset, field: "version" },
    );
  const raw = bytes.subarray(offset, offset + INNO_VERSION_STRING_BYTES);
  const nul = raw.indexOf(0);
  const text = raw.toString("latin1", 0, nul < 0 ? raw.length : nul);
  if (!text.includes("Inno Setup"))
    throw unrecognizedInput(
      INNO_SETUP_FORMAT,
      "The setup header version string does not name Inno Setup",
      { offset, field: "version" },
    );
  const match = GROUP.exec(text);
  if (match === null)
    throw malformedInput(
      INNO_SETUP_FORMAT,
      "The setup header version string has no version number",
      { offset, field: "version" },
    );
  return {
    string: text,
    legacy: false,
    version: [Number(match[1]), Number(match[2]), Number(match[3])],
    unicode: text.endsWith("(u)"),
    isx: /ISX|Extensions/u.test(text),
    length: INNO_VERSION_STRING_BYTES,
  };
};

export type InnoBlockCompression = "none" | "zlib" | "lzma1";

/** How the setup header block is framed. */
export interface InnoHeaderBlock {
  readonly offset: number;
  readonly framing: "sized" | "legacy_sizes";
  /** Stored bytes of the block after the framing fields. */
  readonly stored_size: number;
  readonly uncompressed_size: number | null;
  readonly compression: InnoBlockCompression;
  readonly checksum: "valid" | "mismatch" | "unchecked";
}

/** Frame the header block that follows the version string at `offset`. */
export const readInnoHeaderBlock = (
  bytes: Buffer,
  offset: number,
  version: InnoVersion,
): InnoHeaderBlock => {
  const need = (length: number) => {
    if (offset + length > bytes.length)
      throw truncatedInput(
        INNO_SETUP_FORMAT,
        "The setup header block framing leaves the file",
        { offset, field: "header_block" },
      );
  };
  if (innoVersionAtLeast(version, [4, 0, 9])) {
    need(9);
    const expected = bytes.readUInt32LE(offset);
    const stored = bytes.readUInt32LE(offset + 4);
    const compressed = bytes[offset + 8] !== 0;
    const checksum =
      crc32(bytes.subarray(offset + 4, offset + 9)) >>> 0 === expected
        ? "valid"
        : "mismatch";
    const compression: InnoBlockCompression = !compressed
      ? "none"
      : innoVersionAtLeast(version, [4, 1, 6])
        ? "lzma1"
        : "zlib";
    return finishBlock(
      bytes,
      {
        offset,
        framing: "sized",
        stored_size: stored,
        uncompressed_size: null,
        compression,
        checksum,
      },
      offset + 9,
    );
  }
  need(12);
  const compressedSize = bytes.readUInt32LE(offset + 4);
  const uncompressedSize = bytes.readUInt32LE(offset + 8);
  const storedBlock = compressedSize === 0xffffffff;
  return finishBlock(
    bytes,
    {
      offset,
      framing: "legacy_sizes",
      stored_size: storedBlock ? uncompressedSize : compressedSize,
      uncompressed_size: uncompressedSize,
      compression: storedBlock ? "none" : "zlib",
      checksum: "unchecked",
    },
    offset + 12,
  );
};

const finishBlock = (
  bytes: Buffer,
  block: InnoHeaderBlock,
  dataStart: number,
): InnoHeaderBlock => {
  if (dataStart + block.stored_size > bytes.length)
    throw truncatedInput(
      INNO_SETUP_FORMAT,
      `The setup header block declares ${String(block.stored_size)} bytes but only ${String(bytes.length - dataStart)} remain`,
      {
        offset: block.offset,
        field: "stored_size",
        extent: {
          availableBytes: bytes.length - dataStart,
          requiredBytes: block.stored_size,
        },
      },
    );
  return block;
};

/** Input of `inspect_inno_setup_installer`; the file budget is the PE overlay budget. */
export const inspectInnoSetupInstallerInputSchema = z.strictObject({
  path: absoluteLocalPathStringSchema.describe(
    "Absolute filesystem path to an Inno Setup installer",
  ),
  max_file_bytes: parameterBudgetSchema(PE_OVERLAY_FILE_BYTES).describe(
    "Maximum stable artifact bytes to read (default 64 MiB)",
  ),
});
export type InspectInnoSetupInstallerInput = z.infer<
  typeof inspectInnoSetupInstallerInputSchema
>;

const versionSchema = z.string().regex(/^\d+\.\d+\.\d+$/u);

const innoSetupInstallerObjectSchema = z.strictObject({
  artifact: z.strictObject({
    path: z.string().min(1),
    sha256: digestSchema,
    bytes: uint,
  }),
  format: z.enum(["pe32", "pe32-plus"]),
  machine: uint,
  loader: z.strictObject({
    location: z.enum(["header_pointer", "pe_resource"]),
    offset: uint,
    magic: z.string().min(1),
    since: versionSchema,
    revision: uint.nullable(),
    exe_offset: uint,
    exe_compressed_size: uint.nullable(),
    exe_uncompressed_size: uint,
    exe_checksum_algorithm: z.enum(["crc32", "adler32"]),
    exe_checksum: uint,
    message_offset: uint.nullable(),
    header_offset: uint,
    data_offset: uint,
    table_checksum: z.enum(["valid", "mismatch", "absent"]),
  }),
  setup: z.strictObject({
    version_string: z.string().min(1),
    legacy_version_string: z.boolean(),
    version: versionSchema,
    unicode: z.boolean(),
    isx: z.boolean(),
  }),
  header_block: z.strictObject({
    offset: uint,
    framing: z.enum(["sized", "legacy_sizes"]),
    stored_size: uint,
    uncompressed_size: uint.nullable(),
    compression: z.enum(["none", "zlib", "lzma1"]),
    checksum: z.enum(["valid", "mismatch", "unchecked"]),
  }),
  header_anomalies: peHeaderAnomaliesSchema.optional(),
  limitations: z.array(z.string().min(1)),
});

/** Validate the layout facts a provider reported against each other. */
export const innoSetupInstallerSchema = innoSetupInstallerObjectSchema.refine(
  (report) =>
    report.loader.header_offset < report.artifact.bytes &&
    report.header_block.offset > report.loader.header_offset &&
    report.header_block.offset + report.header_block.stored_size <=
      report.artifact.bytes &&
    (report.header_block.framing === "legacy_sizes") ===
      (report.header_block.uncompressed_size !== null),
  "Inno Setup installer layout facts disagree.",
);
export type InnoSetupInstaller = z.infer<typeof innoSetupInstallerSchema>;
