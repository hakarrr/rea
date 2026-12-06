import { maskCrc32c, Crc32c } from "./crc32c.js";
import {
  LEVELDB_LOG_BLOCK_BYTES,
  LEVELDB_LOG_HEADER_BYTES,
  LEVELDB_LOG_FRAME_TYPE,
} from "./leveldbLog.js";

/** One record a fixture WriteBatch stores. */
export interface LeveldbLogFixtureRecord {
  readonly userKey: string;
  readonly value?: string | undefined;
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

/** The reassembled bytes of one WriteBatch. */
export const writeBatchBytes = (
  sequence: number,
  records: readonly LeveldbLogFixtureRecord[],
): Buffer => {
  const header = Buffer.alloc(12);
  header.writeUInt32LE(sequence >>> 0, 0);
  header.writeUInt32LE(Math.floor(sequence / 0x1_0000_0000), 4);
  header.writeUInt32LE(records.length, 8);
  return Buffer.concat([
    header,
    ...records.map((record) => {
      const key = Buffer.from(record.userKey, "utf8");
      if (record.value === undefined)
        return Buffer.concat([Buffer.from([0]), varint(key.length), key]);
      const value = Buffer.from(record.value, "utf8");
      return Buffer.concat([
        Buffer.from([1]),
        varint(key.length),
        key,
        varint(value.length),
        value,
      ]);
    }),
  ]);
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

export interface LeveldbLogFixtureOptions {
  readonly batches: readonly {
    readonly sequence: number;
    readonly records: readonly LeveldbLogFixtureRecord[];
  }[];
  /** Fragment the first batch across a block boundary. */
  readonly fragment?: boolean;
  /** Which batch to fragment; defaults to the first. */
  readonly fragmentBatch?: number;
  /** Corrupt the last frame's stored CRC. */
  readonly corruptLastCrc?: boolean;
  /** Pad the log to a whole number of blocks with zeroed preallocation. */
  readonly padToBlock?: boolean;
}

/** A WAL holding the batches, laid out as leveldb's writer lays them out. */
export const buildLeveldbLog = (options: LeveldbLogFixtureOptions): Buffer => {
  const pieces: Buffer[] = [];
  let blockUsed = 0;
  options.batches.forEach((batch, index) => {
    const payload = writeBatchBytes(batch.sequence, batch.records);
    let chunks: { type: number; payload: Buffer }[];
    if (
      options.fragment === true &&
      index === (options.fragmentBatch ?? 0) &&
      payload.length > 16
    ) {
      // FIRST fills the first block; LAST lands in the next.
      const firstBytes =
        LEVELDB_LOG_BLOCK_BYTES - blockUsed - LEVELDB_LOG_HEADER_BYTES;
      chunks = [
        {
          type: LEVELDB_LOG_FRAME_TYPE.first,
          payload: payload.subarray(0, firstBytes),
        },
        {
          type: LEVELDB_LOG_FRAME_TYPE.last,
          payload: payload.subarray(firstBytes),
        },
      ];
    } else {
      chunks = [{ type: LEVELDB_LOG_FRAME_TYPE.full, payload }];
    }
    for (const chunk of chunks) {
      let bytes = frame(chunk.type, Buffer.from(chunk.payload));
      if (
        options.corruptLastCrc === true &&
        index === options.batches.length - 1
      )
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
    }
  });
  if (options.padToBlock === true && blockUsed > 0)
    pieces.push(Buffer.alloc(LEVELDB_LOG_BLOCK_BYTES - blockUsed));
  return Buffer.concat(pieces);
};
