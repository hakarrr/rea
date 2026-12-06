import { ok, err, type Result } from "../result.js";
import type { RegionDecodeFailure } from "../firmware/regionDecoder.js";
import { Crc32c, unmaskCrc32c } from "./crc32c.js";

/**
 * LevelDB write-ahead log (leveldb db/log_format.h): 32 KiB blocks of
 * physical frames, each a 7-byte header (masked CRC-32C of type+payload,
 * little-endian length, type) and a payload. A logical WriteBatch is one
 * FULL frame or a FIRST/MIDDLE/LAST chain. A short or bad frame ends the
 * block; the rest of the block is skipped, as leveldb's reader does.
 */

export const LEVELDB_LOG_BLOCK_BYTES = 32_768;
export const LEVELDB_LOG_HEADER_BYTES = 7;

export const LEVELDB_LOG_FRAME_TYPE = {
  full: 1,
  first: 2,
  middle: 3,
  last: 4,
} as const;

export interface LeveldbLogLimits {
  readonly logBytes: number;
  /** Reassembled bytes of one logical record. */
  readonly batchBytes: number;
  readonly recordCount: number;
}

export const DEFAULT_LEVELDB_LOG_LIMITS: LeveldbLogLimits = {
  logBytes: 64 * 1024 * 1024,
  batchBytes: 16 * 1024 * 1024,
  recordCount: 100_000,
};

export interface LeveldbLogRecord {
  readonly userKey: Buffer;
  /** Present for a put, undefined for a deletion. */
  readonly value: Buffer | undefined;
}

export interface LeveldbLogBatch {
  /** First sequence number of the batch. */
  readonly sequence: number;
  readonly records: readonly LeveldbLogRecord[];
  /** Offset of the batch's first frame in the log. */
  readonly offset: number;
}

export interface LeveldbLogInventory {
  readonly batches: readonly LeveldbLogBatch[];
  /** Batches whose WriteBatch framing did not parse. */
  readonly corruptBatches: number;
  /** Blocks whose tail was skipped after a bad or short frame. */
  readonly droppedBlocks: number;
}

/**
 * Whether a prefix opens with one complete CRC-verified WAL frame. A log
 * whose first frame is longer than the prefix is not claimed here.
 */
export const hasLeveldbLogFrame = (prefix: Uint8Array): boolean => {
  if (prefix.length < LEVELDB_LOG_HEADER_BYTES) return false;
  const length = prefix[4]! | (prefix[5]! << 8);
  const type = prefix[6]!;
  if (type < 1 || type > 4) return false;
  if (LEVELDB_LOG_HEADER_BYTES + length > prefix.length) return false;
  if (LEVELDB_LOG_HEADER_BYTES + length > LEVELDB_LOG_BLOCK_BYTES) return false;
  const stored =
    (prefix[0]! |
      (prefix[1]! << 8) |
      (prefix[2]! << 16) |
      (prefix[3]! << 24)) >>>
    0;
  const crc = new Crc32c();
  crc.write(prefix.subarray(6, 7));
  crc.write(
    prefix.subarray(
      LEVELDB_LOG_HEADER_BYTES,
      LEVELDB_LOG_HEADER_BYTES + length,
    ),
  );
  return unmaskCrc32c(stored) === crc.digest();
};

const malformed = (message: string): RegionDecodeFailure => ({
  kind: "malformed",
  message,
});

const limit = (
  message: string,
  parameter: string,
  effective: number,
  required: number,
  unit: "bytes" | "count",
): RegionDecodeFailure => ({
  kind: "limit",
  message,
  readerLimit: { parameter, effective, required, unit } as never,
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

/** Parse one reassembled WriteBatch; undefined when its framing is bad. */
export const parseLeveldbWriteBatch = (
  batch: Uint8Array,
  offset: number,
): LeveldbLogBatch | undefined => {
  if (batch.length < 12) return undefined;
  const dv = new DataView(batch.buffer, batch.byteOffset, batch.byteLength);
  const low = dv.getUint32(0, true);
  const high = dv.getUint32(4, true);
  if (high > 0xffff) return undefined;
  const sequence = high * 0x1_0000_0000 + low;
  const count = dv.getUint32(8, true);
  const records: LeveldbLogRecord[] = [];
  let cursor = 12;
  for (let index = 0; index < count; index += 1) {
    if (cursor >= batch.length) return undefined;
    const type = batch[cursor]!;
    cursor += 1;
    const key = readVarint32(batch, cursor);
    if (key === undefined || key.next + key.value > batch.length)
      return undefined;
    const userKey = Buffer.from(
      batch.buffer,
      batch.byteOffset + key.next,
      key.value,
    );
    cursor = key.next + key.value;
    if (type === 0) {
      records.push({ userKey, value: undefined });
      continue;
    }
    if (type !== 1) return undefined;
    const value = readVarint32(batch, cursor);
    if (value === undefined || value.next + value.value > batch.length)
      return undefined;
    records.push({
      userKey,
      value: Buffer.from(
        batch.buffer,
        batch.byteOffset + value.next,
        value.value,
      ),
    });
    cursor = value.next + value.value;
  }
  if (cursor !== batch.length) return undefined;
  return { sequence, records, offset };
};

/**
 * Reassembled records of a framed log (a WAL or a MANIFEST), each with the
 * offset of its first frame. Corrupt framing drops the rest of its block and
 * is counted, as leveldb's own reporter does; budget admissions refuse.
 */
export interface LeveldbLogFrames {
  readonly records: readonly { payload: Buffer; offset: number }[];
  /** Blocks whose tail was skipped after a bad or short frame. */
  readonly droppedBlocks: number;
}

export interface LeveldbLogFrameLimits {
  readonly logBytes: number;
  /** One reassembled record's byte budget. */
  readonly recordBytes: number;
  /** Retained reassembled records. */
  readonly recordCount: number;
}

/** Read the framed records of a log without interpreting their payloads. */
export const readLeveldbLogFrames = (
  log: Buffer,
  limits: LeveldbLogFrameLimits,
  parameters: {
    readonly logBytes: string;
    readonly recordBytes: string;
    readonly recordCount: string;
  },
): Result<LeveldbLogFrames, RegionDecodeFailure> => {
  if (log.length > limits.logBytes)
    return err(
      limit(
        `LevelDB log of ${String(log.length)} bytes exceeds the ${String(limits.logBytes)}-byte admission.`,
        parameters.logBytes,
        limits.logBytes,
        log.length,
        "bytes",
      ),
    );
  const records: { payload: Buffer; offset: number }[] = [];
  let droppedBlocks = 0;
  let offset = 0;
  let pending: Buffer[] | undefined;
  let pendingOffset = 0;
  while (offset < log.length) {
    const blockEnd = Math.min(offset + LEVELDB_LOG_BLOCK_BYTES, log.length);
    let cursor = offset;
    for (;;) {
      const remaining = blockEnd - cursor;
      if (remaining < LEVELDB_LOG_HEADER_BYTES) {
        // A short tail is preallocation padding.
        break;
      }
      const storedCrc = log.readUInt32LE(cursor);
      const length = log.readUInt16LE(cursor + 4);
      const type = log[cursor + 6]!;
      if (type === 0 && length === 0) break; // Zeroed preallocation.
      if (cursor + LEVELDB_LOG_HEADER_BYTES + length > blockEnd) {
        // The frame overruns its block: drop the block's rest, as leveldb.
        droppedBlocks += 1;
        pending = undefined;
        break;
      }
      const payload = log.subarray(
        cursor + LEVELDB_LOG_HEADER_BYTES,
        cursor + LEVELDB_LOG_HEADER_BYTES + length,
      );
      const crc = new Crc32c();
      crc.write(log.subarray(cursor + 6, cursor + 7));
      crc.write(payload);
      if (unmaskCrc32c(storedCrc) !== crc.digest()) {
        droppedBlocks += 1;
        pending = undefined;
        break;
      }
      const frameOffset = cursor;
      cursor += LEVELDB_LOG_HEADER_BYTES + length;
      if (length > limits.recordBytes)
        return err(
          limit(
            `LevelDB log record of ${String(length)} bytes exceeds the ${String(limits.recordBytes)}-byte admission.`,
            parameters.recordBytes,
            limits.recordBytes,
            length,
            "bytes",
          ),
        );
      if (type === LEVELDB_LOG_FRAME_TYPE.full) {
        pending = undefined;
        records.push({ payload: Buffer.from(payload), offset: frameOffset });
      } else if (type === LEVELDB_LOG_FRAME_TYPE.first) {
        pending = [Buffer.from(payload)];
        pendingOffset = frameOffset;
      } else if (type === LEVELDB_LOG_FRAME_TYPE.middle) {
        if (pending !== undefined) pending.push(Buffer.from(payload));
      } else if (type === LEVELDB_LOG_FRAME_TYPE.last) {
        if (pending !== undefined) {
          pending.push(Buffer.from(payload));
          records.push({
            payload: Buffer.concat(pending),
            offset: pendingOffset,
          });
          pending = undefined;
        }
      } else {
        // An unknown type: the log is from a newer writer; stop like a drop.
        droppedBlocks += 1;
        pending = undefined;
        break;
      }
      if (records.length > limits.recordCount)
        return err(
          limit(
            `LevelDB log holds more than the ${String(limits.recordCount)}-record admission.`,
            parameters.recordCount,
            limits.recordCount,
            records.length,
            "count",
          ),
        );
    }
    offset += LEVELDB_LOG_BLOCK_BYTES;
  }
  return ok({ records, droppedBlocks });
};

/**
 * Read one WAL into its WriteBatches. Corrupt framing is reported in the
 * inventory, like leveldb's own reporter; budget admissions refuse.
 */
export const readLeveldbLog = (
  log: Buffer,
  limits: LeveldbLogLimits = DEFAULT_LEVELDB_LOG_LIMITS,
): Result<LeveldbLogInventory, RegionDecodeFailure> => {
  const framed = readLeveldbLogFrames(
    log,
    {
      logBytes: limits.logBytes,
      recordBytes: limits.batchBytes,
      recordCount: limits.recordCount,
    },
    {
      logBytes: "artifact_limits.leveldb_wal.log_bytes",
      recordBytes: "artifact_limits.leveldb_wal.batch_bytes",
      recordCount: "artifact_limits.leveldb_wal.record_count",
    },
  );
  if (!framed.ok) return framed;
  const batches: LeveldbLogBatch[] = [];
  let corruptBatches = 0;
  let recordCount = 0;
  for (const record of framed.value.records) {
    const batch = parseLeveldbWriteBatch(record.payload, record.offset);
    if (batch === undefined) {
      corruptBatches += 1;
      continue;
    }
    batches.push(batch);
    recordCount += batch.records.length;
    if (recordCount > limits.recordCount)
      return err(
        limit(
          `LevelDB log holds more than the ${String(limits.recordCount)}-record admission.`,
          "artifact_limits.leveldb_wal.record_count",
          limits.recordCount,
          recordCount,
          "count",
        ),
      );
  }
  return ok({
    batches,
    corruptBatches,
    droppedBlocks: framed.value.droppedBlocks,
  });
};
