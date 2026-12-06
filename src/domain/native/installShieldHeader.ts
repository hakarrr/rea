import { z } from "zod";

import { digestSchema } from "../digests.js";
import { absoluteLocalPathStringSchema } from "../localPath.js";
import { parameterBudgetSchema } from "../parameterBudget.js";
import {
  malformedInput,
  truncatedInput,
  unrecognizedInput,
} from "../parseFailure.js";
import { PE_OVERLAY_FILE_BYTES } from "./peOverlay.js";

const uint = z.number().int().min(0).max(0xffffffff);

/** Format name carried by every InstallShield header parse failure. */
export const INSTALLSHIELD_FORMAT = "installshield-header" as const;

/** The little-endian word `ISc(` that opens `data1.hdr` and `data1.cab`. */
export const INSTALLSHIELD_SIGNATURE = 0x28635349 as const;
/** The word `MSCF` that opens a Microsoft Cabinet, a different format. */
export const MSCF_SIGNATURE = 0x4643534d as const;
/** `CommonHeader`: signature, version, volume info, descriptor offset and size. */
export const INSTALLSHIELD_COMMON_HEADER_BYTES = 20 as const;
/** Entries in the file group and the component offset arrays. */
export const INSTALLSHIELD_OFFSET_COUNT = 71 as const;
/** Where the file group offsets start, from the cabinet descriptor. */
export const INSTALLSHIELD_GROUP_OFFSETS_AT = 0x3e as const;
/** Where the component offsets start, from the cabinet descriptor. */
export const INSTALLSHIELD_COMPONENT_OFFSETS_AT = 0x15a as const;
/** Bytes of the cabinet descriptor this reader reads: both offset arrays end here. */
export const INSTALLSHIELD_DESCRIPTOR_BYTES = 0x276 as const;

/** Every limitation the first-slice report states. */
export const INSTALLSHIELD_HEADER_LIMITATIONS = [
  "Only the common header, the cabinet descriptor and the extent of the file table are read. File names, file groups, components, volume headers and compressed data are not decoded, and no file is extracted.",
  "The file is a data1.hdr or data1.cab. A setup.exe wrapper, setup.inx InstallScript bytecode and embedded MSI packages are not inspected.",
  "Layouts follow the cabinet format the unshield project documents. They are checked against synthetic fixtures, not real installers.",
] as const;

/**
 * How the version word maps to a major version, after the unshield project:
 * a top byte of 1 keeps the major in bits 12 to 15, and 2 or 4 keep the
 * release times 100 in the low 16 bits. Other top bytes are not mapped.
 */
export type InstallShieldVersionScheme = "v1" | "v2" | "v4" | "unmapped";

export const installShieldMajorVersion = (
  version: number,
): { scheme: InstallShieldVersionScheme; major: number | null } => {
  const scheme = version >>> 24;
  if (scheme === 1) return { scheme: "v1", major: (version >>> 12) & 0xf };
  if (scheme === 2 || scheme === 4) {
    const low = version & 0xffff;
    return {
      scheme: scheme === 2 ? "v2" : "v4",
      major: low === 0 ? 0 : Math.floor(low / 100),
    };
  }
  return { scheme: "unmapped", major: null };
};

/** Facts the common header and the cabinet descriptor declare. */
export interface InstallShieldHeader {
  readonly version: number;
  readonly version_scheme: InstallShieldVersionScheme;
  readonly major_version: number | null;
  readonly volume_info: number;
  readonly descriptor_offset: number;
  readonly descriptor_size: number;
  readonly file_table_offset: number;
  readonly file_table_size: number;
  readonly file_table_size_repeat: number;
  readonly file_table_sizes_agree: boolean;
  readonly file_table_offset_repeat: number;
  readonly directory_count: number;
  readonly file_count: number;
  readonly file_group_count: number;
  readonly component_count: number;
}

/** Decode the common header and cabinet descriptor of an InstallShield header or cabinet. */
export const readInstallShieldHeader = (bytes: Buffer): InstallShieldHeader => {
  if (bytes.length < 4)
    throw truncatedInput(
      INSTALLSHIELD_FORMAT,
      "The file is shorter than a signature",
      { offset: 0 },
    );
  const signature = bytes.readUInt32LE(0);
  if (signature === MSCF_SIGNATURE)
    throw unrecognizedInput(
      INSTALLSHIELD_FORMAT,
      "The file is a Microsoft Cabinet (MSCF), not an InstallShield cabinet",
      { offset: 0 },
    );
  if (signature !== INSTALLSHIELD_SIGNATURE)
    throw unrecognizedInput(
      INSTALLSHIELD_FORMAT,
      "The file does not start with the InstallShield signature",
      { offset: 0 },
    );
  if (bytes.length < INSTALLSHIELD_COMMON_HEADER_BYTES)
    throw truncatedInput(
      INSTALLSHIELD_FORMAT,
      "The file ends inside the common header",
      {
        offset: 0,
        extent: {
          availableBytes: bytes.length,
          requiredBytes: INSTALLSHIELD_COMMON_HEADER_BYTES,
        },
      },
    );
  const version = bytes.readUInt32LE(4);
  const descriptorOffset = bytes.readUInt32LE(12);
  const descriptorSize = bytes.readUInt32LE(16);
  if (descriptorSize === 0)
    throw malformedInput(
      INSTALLSHIELD_FORMAT,
      "The common header declares no cabinet descriptor",
      { offset: 16, field: "cab_descriptor_size" },
    );
  const end = descriptorOffset + INSTALLSHIELD_DESCRIPTOR_BYTES;
  if (end > bytes.length)
    throw truncatedInput(
      INSTALLSHIELD_FORMAT,
      `The cabinet descriptor needs bytes up to ${String(end)} but the file has ${String(bytes.length)}`,
      {
        offset: descriptorOffset,
        field: "cab_descriptor_offset",
        extent: {
          availableBytes: Math.max(0, bytes.length - descriptorOffset),
          requiredBytes: INSTALLSHIELD_DESCRIPTOR_BYTES,
        },
      },
    );
  const d = descriptorOffset;
  const directoryCount = bytes.readUInt32LE(d + 0x1c);
  const fileCount = bytes.readUInt32LE(d + 0x28);
  const fileTableOffset = bytes.readUInt32LE(d + 0xc);
  const entries = directoryCount + fileCount;
  const tableEnd = d + fileTableOffset + entries * 4;
  if (tableEnd > bytes.length)
    throw truncatedInput(
      INSTALLSHIELD_FORMAT,
      `The file table of ${String(entries)} entries ends at ${String(tableEnd)} but the file has ${String(bytes.length)} bytes`,
      {
        offset: d + fileTableOffset,
        field: "file_table_offset",
        extent: {
          availableBytes: Math.max(0, bytes.length - (d + fileTableOffset)),
          requiredBytes: entries * 4,
        },
      },
    );
  const nonZero = (from: number): number => {
    let count = 0;
    for (let index = 0; index < INSTALLSHIELD_OFFSET_COUNT; index += 1)
      if (bytes.readUInt32LE(d + from + index * 4) !== 0) count += 1;
    return count;
  };
  const { scheme, major } = installShieldMajorVersion(version);
  return {
    version,
    version_scheme: scheme,
    major_version: major,
    volume_info: bytes.readUInt32LE(8),
    descriptor_offset: descriptorOffset,
    descriptor_size: descriptorSize,
    file_table_offset: fileTableOffset,
    file_table_size: bytes.readUInt32LE(d + 0x14),
    file_table_size_repeat: bytes.readUInt32LE(d + 0x18),
    file_table_sizes_agree:
      bytes.readUInt32LE(d + 0x14) === bytes.readUInt32LE(d + 0x18),
    file_table_offset_repeat: bytes.readUInt32LE(d + 0x2c),
    directory_count: directoryCount,
    file_count: fileCount,
    file_group_count: nonZero(INSTALLSHIELD_GROUP_OFFSETS_AT),
    component_count: nonZero(INSTALLSHIELD_COMPONENT_OFFSETS_AT),
  };
};

/** Input of `inspect_installshield_header`; the file budget is the PE overlay budget. */
export const inspectInstallShieldHeaderInputSchema = z.strictObject({
  path: absoluteLocalPathStringSchema.describe(
    "Absolute filesystem path to an InstallShield data1.hdr or data1.cab",
  ),
  max_file_bytes: parameterBudgetSchema(PE_OVERLAY_FILE_BYTES).describe(
    "Maximum stable artifact bytes to read (default 64 MiB)",
  ),
});
export type InspectInstallShieldHeaderInput = z.infer<
  typeof inspectInstallShieldHeaderInputSchema
>;

const installShieldHeaderObjectSchema = z.strictObject({
  artifact: z.strictObject({
    path: z.string().min(1),
    sha256: digestSchema,
    bytes: uint,
  }),
  version: uint,
  version_scheme: z.enum(["v1", "v2", "v4", "unmapped"]),
  major_version: z.number().int().min(0).nullable(),
  volume_info: uint,
  descriptor_offset: uint,
  descriptor_size: uint,
  file_table_offset: uint,
  file_table_size: uint,
  file_table_size_repeat: uint,
  file_table_sizes_agree: z.boolean(),
  file_table_offset_repeat: uint,
  directory_count: uint,
  file_count: uint,
  file_group_count: z.number().int().min(0).max(71),
  component_count: z.number().int().min(0).max(71),
  limitations: z.array(z.string().min(1)),
});

/** Validate the layout facts a provider reported against each other. */
export const installShieldHeaderSchema = installShieldHeaderObjectSchema.refine(
  (report) =>
    report.descriptor_offset + INSTALLSHIELD_DESCRIPTOR_BYTES <=
      report.artifact.bytes &&
    report.file_table_sizes_agree ===
      (report.file_table_size === report.file_table_size_repeat) &&
    (report.version_scheme === "unmapped") === (report.major_version === null),
  "InstallShield header layout facts disagree.",
);
export type InstallShieldHeaderReport = z.infer<
  typeof installShieldHeaderSchema
>;
