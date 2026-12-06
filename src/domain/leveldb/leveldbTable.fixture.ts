import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { Crc32c, maskCrc32c } from "./crc32c.js";
import { LEVELDB_VALUE_TYPE } from "./leveldbTable.js";

/**
 * Build real LevelDB table files for tests: blocks with prefix-compressed
 * internal keys and restart arrays, CRC-verified trailers, and a 48-byte
 * footer, optionally with Snappy-compressed blocks from a literal-only
 * encoder. The writer is minimal but the bytes are exactly what LevelDB
 * reads, so the parser is tested against the format, not a stub.
 */

/** One record a fixture table stores. */
export interface LeveldbFixtureRecord {
  readonly userKey: string;
  readonly sequence: number;
  readonly type: "value" | "deletion";
  readonly value?: string;
}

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

const internalKey = (record: LeveldbFixtureRecord): Buffer => {
  const tag =
    (BigInt(record.sequence) << 8n) |
    BigInt(LEVELDB_VALUE_TYPE[record.type === "value" ? "value" : "deletion"]);
  const trailer = Buffer.alloc(8);
  trailer.writeUInt32LE(Number(tag & 0xffffffffn), 0);
  trailer.writeUInt32LE(Number((tag >> 32n) & 0xffffffffn), 4);
  return Buffer.concat([Buffer.from(record.userKey, "utf8"), trailer]);
};

/** Encode entries with shared-key compression and a restart array. */
const encodeBlock = (
  entries: readonly { key: Buffer; value: Buffer }[],
  restartInterval = 16,
): Buffer => {
  const chunks: Buffer[] = [];
  const restarts: number[] = [0];
  let offset = 0;
  let previousKey = Buffer.alloc(0);
  entries.forEach((entry, index) => {
    let shared = 0;
    if (index % restartInterval === 0) {
      if (index !== 0) restarts.push(offset);
    } else {
      while (
        shared < previousKey.length &&
        shared < entry.key.length &&
        previousKey[shared] === entry.key[shared]
      )
        shared += 1;
    }
    const delta = entry.key.subarray(shared);
    for (const part of [
      varint(shared),
      varint(delta.length),
      varint(entry.value.length),
      delta,
      entry.value,
    ]) {
      chunks.push(part);
      offset += part.length;
    }
    previousKey = entry.key;
  });
  const trailer = Buffer.alloc((restarts.length + 1) * 4);
  restarts.forEach((restart, index) =>
    trailer.writeUInt32LE(restart, index * 4),
  );
  trailer.writeUInt32LE(restarts.length, restarts.length * 4);
  return Buffer.concat([...chunks, trailer]);
};

/** A Snappy block holding its input as plain literals (no copies). */
export const snappyLiteralOnly = (input: Buffer): Buffer => {
  const chunks: Buffer[] = [varint(input.length)];
  let position = 0;
  while (position < input.length) {
    const length = Math.min(input.length - position, 4096);
    const stored = length - 1;
    const header = Buffer.alloc(3);
    header[0] = 61 << 2; // literal with a two-byte length
    header.writeUInt16LE(stored, 1);
    chunks.push(header, input.subarray(position, position + length));
    position += length;
  }
  return Buffer.concat(chunks);
};

const blockWithTrailer = (contents: Buffer, snappy: boolean): Buffer => {
  const stored = snappy ? snappyLiteralOnly(contents) : contents;
  const type = snappy ? 1 : 0;
  const crc = new Crc32c();
  crc.write(stored);
  crc.write(Uint8Array.of(type));
  const trailer = Buffer.alloc(5);
  trailer[0] = type;
  trailer.writeUInt32LE(maskCrc32c(crc.digest()), 1);
  return Buffer.concat([stored, trailer]);
};

/** Sort records the way LevelDB orders internal keys: user key, then sequence descending. */
const sortRecords = (
  records: readonly LeveldbFixtureRecord[],
): LeveldbFixtureRecord[] =>
  [...records].sort((left, right) => {
    const byKey = Buffer.from(left.userKey, "utf8").compare(
      Buffer.from(right.userKey, "utf8"),
    );
    return byKey !== 0 ? byKey : right.sequence - left.sequence;
  });

export interface LeveldbSstableFixtureOptions {
  readonly records: readonly LeveldbFixtureRecord[];
  /** Compress the data block with Snappy. */
  readonly snappy?: boolean;
  /** Records per restart interval; 1 exercises the restart path. */
  readonly restartInterval?: number;
}

/** The bytes of one valid table holding the records in one data block. */
export const buildLeveldbSstable = (
  options: LeveldbSstableFixtureOptions,
): Buffer => {
  const records = sortRecords(options.records);
  const dataBlock = encodeBlock(
    records.map((record) => ({
      key: internalKey(record),
      value:
        record.type === "value"
          ? Buffer.from(record.value ?? "", "utf8")
          : Buffer.alloc(0),
    })),
    options.restartInterval ?? 16,
  );
  const metaindexBlock = encodeBlock([]);
  let offset = 0;
  const dataStored = blockWithTrailer(dataBlock, options.snappy ?? false);
  // A block handle sizes the stored (maybe compressed) contents, trailer excluded.
  const dataHandle = Buffer.concat([
    varint(offset),
    varint(dataStored.length - 5),
  ]);
  offset += dataStored.length;
  const metaindexStored = blockWithTrailer(metaindexBlock, false);
  const metaindexHandle = Buffer.concat([
    varint(offset),
    varint(metaindexStored.length - 5),
  ]);
  offset += metaindexStored.length;
  const indexBlock = encodeBlock([
    {
      key:
        records.length === 0
          ? Buffer.alloc(0)
          : internalKey(records[records.length - 1]!),
      value: dataHandle,
    },
  ]);
  const indexStored = blockWithTrailer(indexBlock, false);
  const indexHandle = Buffer.concat([
    varint(offset),
    varint(indexStored.length - 5),
  ]);
  const footer = Buffer.alloc(48);
  metaindexHandle.copy(footer, 0);
  indexHandle.copy(footer, metaindexHandle.length);
  footer.writeUInt32LE(0x8b80fb57, 40);
  footer.writeUInt32LE(0xdb477524, 44);
  return Buffer.concat([dataStored, metaindexStored, indexStored, footer]);
};

/** Write one fixture table into `directory`, returning its path. */
export const writeLeveldbSstableFixture = async (
  directory: string,
  name: string,
  options: LeveldbSstableFixtureOptions,
): Promise<{ path: string; bytes: Buffer }> => {
  await mkdir(directory, { recursive: true });
  const bytes = buildLeveldbSstable(options);
  const path = join(directory, name);
  await writeFile(path, bytes);
  return { path, bytes };
};
