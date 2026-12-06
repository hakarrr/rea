import { maskCrc32c, Crc32c } from "./crc32c.js";
import {
  LEVELDB_LOG_BLOCK_BYTES,
  LEVELDB_LOG_HEADER_BYTES,
  LEVELDB_LOG_FRAME_TYPE,
} from "./leveldbLog.js";
import { LEVELDB_VERSION_EDIT_TAG } from "./leveldbManifest.js";

const varint = (value: number): Buffer => {
  const bytes: number[] = [];
  let rest = value;
  do {
    let byte = rest % 128;
    rest = Math.floor(rest / 128);
    if (rest > 0) byte |= 0x80;
    bytes.push(byte);
  } while (rest > 0);
  return Buffer.from(bytes);
};

const lengthPrefixed = (value: Buffer): Buffer =>
  Buffer.concat([varint(value.length), value]);

/** One file a fixture VersionEdit adds. */
export interface LeveldbManifestFixtureNewFile {
  readonly level: number;
  readonly fileNumber: number;
  readonly fileSize: number;
  readonly smallestKey?: string;
  readonly largestKey?: string;
}

/** The fields one fixture VersionEdit encodes; absent fields are not tagged. */
export interface LeveldbManifestFixtureEdit {
  readonly comparator?: string;
  readonly logNumber?: number;
  readonly prevLogNumber?: number;
  readonly nextFileNumber?: number;
  readonly lastSequence?: number;
  readonly compactPointers?: readonly { level: number; key: string }[];
  readonly deletedFiles?: readonly { level: number; fileNumber: number }[];
  readonly newFiles?: readonly LeveldbManifestFixtureNewFile[];
}

/** The reassembled bytes of one VersionEdit record. */
export const versionEditBytes = (edit: LeveldbManifestFixtureEdit): Buffer => {
  const pieces: Buffer[] = [];
  if (edit.comparator !== undefined)
    pieces.push(
      varint(LEVELDB_VERSION_EDIT_TAG.comparator),
      lengthPrefixed(Buffer.from(edit.comparator, "utf8")),
    );
  if (edit.logNumber !== undefined)
    pieces.push(
      varint(LEVELDB_VERSION_EDIT_TAG.logNumber),
      varint(edit.logNumber),
    );
  if (edit.nextFileNumber !== undefined)
    pieces.push(
      varint(LEVELDB_VERSION_EDIT_TAG.nextFileNumber),
      varint(edit.nextFileNumber),
    );
  if (edit.lastSequence !== undefined)
    pieces.push(
      varint(LEVELDB_VERSION_EDIT_TAG.lastSequence),
      varint(edit.lastSequence),
    );
  for (const pointer of edit.compactPointers ?? [])
    pieces.push(
      varint(LEVELDB_VERSION_EDIT_TAG.compactPointer),
      varint(pointer.level),
      lengthPrefixed(Buffer.from(pointer.key, "utf8")),
    );
  for (const deleted of edit.deletedFiles ?? [])
    pieces.push(
      varint(LEVELDB_VERSION_EDIT_TAG.deletedFile),
      varint(deleted.level),
      varint(deleted.fileNumber),
    );
  for (const file of edit.newFiles ?? [])
    pieces.push(
      varint(LEVELDB_VERSION_EDIT_TAG.newFile),
      varint(file.level),
      varint(file.fileNumber),
      varint(file.fileSize),
      lengthPrefixed(Buffer.from(file.smallestKey ?? "", "utf8")),
      lengthPrefixed(Buffer.from(file.largestKey ?? "", "utf8")),
    );
  if (edit.prevLogNumber !== undefined)
    pieces.push(
      varint(LEVELDB_VERSION_EDIT_TAG.prevLogNumber),
      varint(edit.prevLogNumber),
    );
  return Buffer.concat(pieces);
};

const frame = (type: number, payload: Buffer): Buffer => {
  const crc = new Crc32c();
  crc.write(Buffer.from([type]));
  crc.write(payload);
  const header = Buffer.alloc(LEVELDB_LOG_HEADER_BYTES);
  header.writeUInt32LE(maskCrc32c(crc.digest()), 0);
  header.writeUInt16LE(payload.length, 4);
  header.writeUInt8(type, 6);
  return Buffer.concat([header, payload]);
};

export interface LeveldbManifestFixtureOptions {
  readonly edits: readonly LeveldbManifestFixtureEdit[];
  /** Corrupt the last frame's stored CRC. */
  readonly corruptLastCrc?: boolean;
}

/** A MANIFEST holding the edits, framed as leveldb's log writer frames them. */
export const buildLeveldbManifest = (
  options: LeveldbManifestFixtureOptions,
): Buffer => {
  const pieces: Buffer[] = [];
  let blockUsed = 0;
  options.edits.forEach((edit, index) => {
    let bytes = frame(LEVELDB_LOG_FRAME_TYPE.full, versionEditBytes(edit));
    if (options.corruptLastCrc === true && index === options.edits.length - 1)
      bytes = Buffer.concat([
        Buffer.from([bytes[0]! ^ 0xff]),
        bytes.subarray(1),
      ]);
    if (blockUsed + bytes.length > LEVELDB_LOG_BLOCK_BYTES) {
      pieces.push(Buffer.alloc(LEVELDB_LOG_BLOCK_BYTES - blockUsed));
      blockUsed = 0;
    }
    pieces.push(bytes);
    blockUsed += bytes.length;
  });
  return Buffer.concat(pieces);
};
