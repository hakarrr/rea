import type { Result } from "../result.js";
import { err, ok } from "../result.js";
import type { RegionDecodeFailure } from "../firmware/regionDecoder.js";
import { readLeveldbLogFrames } from "./leveldbLog.js";

/** VersionEdit tags from leveldb's version_edit.cc. */
export const LEVELDB_VERSION_EDIT_TAG = {
  comparator: 1,
  logNumber: 2,
  nextFileNumber: 3,
  lastSequence: 4,
  compactPointer: 5,
  deletedFile: 6,
  newFile: 7,
  prevLogNumber: 9,
} as const;

export interface LeveldbManifestLimits {
  readonly manifestBytes: number;
  readonly editBytes: number;
  readonly editCount: number;
}

export const DEFAULT_LEVELDB_MANIFEST_LIMITS: LeveldbManifestLimits = {
  manifestBytes: 64 * 1024 * 1024,
  editBytes: 16 * 1024 * 1024,
  editCount: 100_000,
};

/** One file a VersionEdit adds to a level, with its internal-key range. */
export interface LeveldbManifestNewFile {
  readonly level: number;
  readonly fileNumber: number;
  readonly fileSize: number;
  readonly smallestKey: Buffer;
  readonly largestKey: Buffer;
}

/** The fields one decoded VersionEdit sets; absent tags stay undefined. */
export interface LeveldbVersionEdit {
  readonly offset: number;
  /** The record's raw payload bytes. */
  readonly payload: Buffer;
  readonly comparator?: string | undefined;
  readonly logNumber?: number | undefined;
  readonly prevLogNumber?: number | undefined;
  readonly nextFileNumber?: number | undefined;
  readonly lastSequence?: number | undefined;
  readonly compactPointers: readonly {
    level: number;
    internalKey: Buffer;
  }[];
  readonly deletedFiles: readonly { level: number; fileNumber: number }[];
  readonly newFiles: readonly LeveldbManifestNewFile[];
}

export interface LeveldbManifestInventory {
  readonly edits: readonly LeveldbVersionEdit[];
  /** Edits whose payload did not decode after their frames verified. */
  readonly corruptEdits: number;
  /** Blocks whose tail was skipped after a bad or short frame. */
  readonly droppedBlocks: number;
  /** Folded state: the last value each singleton tag took. */
  readonly comparator: string | null;
  readonly logNumber: number | null;
  readonly prevLogNumber: number | null;
  readonly nextFileNumber: number | null;
  readonly lastSequence: number | null;
  /** Live (added minus deleted) file numbers per level, in add order. */
  readonly liveFiles: readonly LeveldbManifestNewFile[];
}

const malformed = (message: string): RegionDecodeFailure => ({
  kind: "malformed",
  message,
});

const readVarint32 = (
  bytes: Uint8Array,
  position: number,
): { value: number; next: number } | undefined => {
  let value = 0;
  let shift = 0;
  let cursor = position;
  for (;;) {
    if (cursor >= bytes.length || shift > 28) return undefined;
    const byte = bytes[cursor]!;
    cursor += 1;
    value |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return { value: value >>> 0, next: cursor };
    shift += 7;
  }
};

/** Varint64, bounded to the 56-bit file numbers and sequences leveldb uses. */
const readVarint56 = (
  bytes: Uint8Array,
  position: number,
): { value: number; next: number } | undefined => {
  let value = 0;
  let shift = 0;
  let cursor = position;
  for (;;) {
    if (cursor >= bytes.length || shift > 56) return undefined;
    const byte = bytes[cursor]!;
    cursor += 1;
    if (shift === 56 && byte > 0) return undefined;
    value += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0)
      return Number.isSafeInteger(value) ? { value, next: cursor } : undefined;
    shift += 7;
  }
};

const readLengthPrefixed = (
  bytes: Uint8Array,
  position: number,
): { value: Buffer; next: number } | undefined => {
  const length = readVarint32(bytes, position);
  if (length === undefined || length.next + length.value > bytes.length)
    return undefined;
  return {
    value: Buffer.from(
      bytes.buffer,
      bytes.byteOffset + length.next,
      length.value,
    ),
    next: length.next + length.value,
  };
};

/** Decode one VersionEdit payload; undefined when it does not parse fully. */
export const parseLeveldbVersionEdit = (
  edit: Uint8Array,
  offset: number,
): LeveldbVersionEdit | undefined => {
  let comparator: string | undefined;
  let logNumber: number | undefined;
  let prevLogNumber: number | undefined;
  let nextFileNumber: number | undefined;
  let lastSequence: number | undefined;
  const compactPointers: { level: number; internalKey: Buffer }[] = [];
  const deletedFiles: { level: number; fileNumber: number }[] = [];
  const newFiles: LeveldbManifestNewFile[] = [];
  let cursor = 0;
  while (cursor < edit.length) {
    const tag = readVarint32(edit, cursor);
    if (tag === undefined) return undefined;
    cursor = tag.next;
    if (tag.value === LEVELDB_VERSION_EDIT_TAG.comparator) {
      const name = readLengthPrefixed(edit, cursor);
      if (name === undefined) return undefined;
      comparator = name.value.toString("utf8");
      cursor = name.next;
    } else if (
      tag.value === LEVELDB_VERSION_EDIT_TAG.logNumber ||
      tag.value === LEVELDB_VERSION_EDIT_TAG.prevLogNumber ||
      tag.value === LEVELDB_VERSION_EDIT_TAG.nextFileNumber ||
      tag.value === LEVELDB_VERSION_EDIT_TAG.lastSequence
    ) {
      const number = readVarint56(edit, cursor);
      if (number === undefined) return undefined;
      cursor = number.next;
      if (tag.value === LEVELDB_VERSION_EDIT_TAG.logNumber)
        logNumber = number.value;
      else if (tag.value === LEVELDB_VERSION_EDIT_TAG.prevLogNumber)
        prevLogNumber = number.value;
      else if (tag.value === LEVELDB_VERSION_EDIT_TAG.nextFileNumber)
        nextFileNumber = number.value;
      else lastSequence = number.value;
    } else if (tag.value === LEVELDB_VERSION_EDIT_TAG.compactPointer) {
      const level = readVarint32(edit, cursor);
      if (level === undefined) return undefined;
      const key = readLengthPrefixed(edit, level.next);
      if (key === undefined) return undefined;
      compactPointers.push({ level: level.value, internalKey: key.value });
      cursor = key.next;
    } else if (tag.value === LEVELDB_VERSION_EDIT_TAG.deletedFile) {
      const level = readVarint32(edit, cursor);
      if (level === undefined) return undefined;
      const fileNumber = readVarint56(edit, level.next);
      if (fileNumber === undefined) return undefined;
      deletedFiles.push({ level: level.value, fileNumber: fileNumber.value });
      cursor = fileNumber.next;
    } else if (tag.value === LEVELDB_VERSION_EDIT_TAG.newFile) {
      const level = readVarint32(edit, cursor);
      if (level === undefined) return undefined;
      const fileNumber = readVarint56(edit, level.next);
      if (fileNumber === undefined) return undefined;
      const fileSize = readVarint56(edit, fileNumber.next);
      if (fileSize === undefined) return undefined;
      const smallestKey = readLengthPrefixed(edit, fileSize.next);
      if (smallestKey === undefined) return undefined;
      const largestKey = readLengthPrefixed(edit, smallestKey.next);
      if (largestKey === undefined) return undefined;
      newFiles.push({
        level: level.value,
        fileNumber: fileNumber.value,
        fileSize: fileSize.value,
        smallestKey: smallestKey.value,
        largestKey: largestKey.value,
      });
      cursor = largestKey.next;
    } else {
      // An unknown tag: the manifest is from a newer writer.
      return undefined;
    }
  }
  return {
    offset,
    payload: Buffer.from(edit.buffer, edit.byteOffset, edit.byteLength),
    ...(comparator === undefined ? {} : { comparator }),
    ...(logNumber === undefined ? {} : { logNumber }),
    ...(prevLogNumber === undefined ? {} : { prevLogNumber }),
    ...(nextFileNumber === undefined ? {} : { nextFileNumber }),
    ...(lastSequence === undefined ? {} : { lastSequence }),
    compactPointers,
    deletedFiles,
    newFiles,
  };
};

/**
 * Whether a prefix opens with one CRC-verified frame whose payload decodes
 * as a VersionEdit naming leveldb's Bytewise comparator.
 */
export const hasLeveldbManifestFrame = (prefix: Uint8Array): boolean => {
  if (prefix.length < 7) return false;
  const length = prefix[4]! | (prefix[5]! << 8);
  const type = prefix[6]!;
  if (type !== 1 && type !== 2) return false;
  if (7 + length > prefix.length) return false;
  // The frame CRC itself was checked by the log framing; here the payload
  // must decode as a VersionEdit that starts with the comparator tag.
  if (length < 3) return false;
  const payload = prefix.subarray(7, 7 + length);
  if (payload[0] !== LEVELDB_VERSION_EDIT_TAG.comparator) return false;
  const name = readLengthPrefixed(payload, 1);
  return (
    name !== undefined && name.value.toString("utf8").startsWith("leveldb.")
  );
};

/**
 * Read one MANIFEST into its VersionEdits and the folded live-file state.
 * Corrupt framing and undecodable edits are reported, as leveldb's own
 * reporter does; budget admissions refuse.
 */
export const readLeveldbManifest = (
  manifest: Buffer,
  limits: LeveldbManifestLimits = DEFAULT_LEVELDB_MANIFEST_LIMITS,
): Result<LeveldbManifestInventory, RegionDecodeFailure> => {
  const framed = readLeveldbLogFrames(
    manifest,
    {
      logBytes: limits.manifestBytes,
      recordBytes: limits.editBytes,
      recordCount: limits.editCount,
    },
    {
      logBytes: "artifact_limits.leveldb_manifest.manifest_bytes",
      recordBytes: "artifact_limits.leveldb_manifest.edit_bytes",
      recordCount: "artifact_limits.leveldb_manifest.edit_count",
    },
  );
  if (!framed.ok) return framed;
  const edits: LeveldbVersionEdit[] = [];
  let corruptEdits = 0;
  for (const record of framed.value.records) {
    const edit = parseLeveldbVersionEdit(record.payload, record.offset);
    if (edit === undefined) corruptEdits += 1;
    else edits.push(edit);
  }
  let comparator: string | null = null;
  let logNumber: number | null = null;
  let prevLogNumber: number | null = null;
  let nextFileNumber: number | null = null;
  let lastSequence: number | null = null;
  const live = new Map<string, LeveldbManifestNewFile>();
  for (const edit of edits) {
    if (edit.comparator !== undefined) comparator = edit.comparator;
    if (edit.logNumber !== undefined) logNumber = edit.logNumber;
    if (edit.prevLogNumber !== undefined) prevLogNumber = edit.prevLogNumber;
    if (edit.nextFileNumber !== undefined) nextFileNumber = edit.nextFileNumber;
    if (edit.lastSequence !== undefined) lastSequence = edit.lastSequence;
    for (const deleted of edit.deletedFiles)
      live.delete(`${String(deleted.level)}:${String(deleted.fileNumber)}`);
    for (const file of edit.newFiles)
      live.set(`${String(file.level)}:${String(file.fileNumber)}`, file);
  }
  return ok({
    edits,
    corruptEdits,
    droppedBlocks: framed.value.droppedBlocks,
    comparator,
    logNumber,
    prevLogNumber,
    nextFileNumber,
    lastSequence,
    liveFiles: [...live.values()],
  });
};
