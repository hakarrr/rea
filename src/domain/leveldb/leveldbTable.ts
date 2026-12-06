import { readUint32At } from "../binaryContainer.js";
import type { ArtifactReaderLimitParameter } from "../artifactReaderLimits.js";
import { err, ok, type Result } from "../result.js";
import type { RegionDecodeFailure } from "../firmware/regionDecoder.js";
import { Crc32c, unmaskCrc32c } from "./crc32c.js";
import { decompressSnappy } from "./snappy.js";

/**
 * The LevelDB table format (doc/table_format.md): a sequence of blocks, then
 * a 48-byte footer naming the metaindex and index blocks by handle. Every
 * block carries a 5-byte trailer: one compression-type byte and the masked
 * CRC-32C of the block contents with that byte. Data block entries share key
 * prefixes and restart at recorded points; every stored key is an internal
 * key whose final 8 bytes pack a 56-bit sequence number and a value type.
 */

/** The 8-byte magic ending every table footer (leveldb table/format.h). */
const TABLE_MAGIC_LO = 0x8b80fb57;
const TABLE_MAGIC_HI = 0xdb477524;

/** A table's footer is its final 48 bytes; the magic is their final 8. */
export const LEVELDB_TABLE_FOOTER_BYTES = 48;

/** The compression byte plus masked CRC-32C following every block. */
const BLOCK_TRAILER_BYTES = 5;

/** Block compression type: stored (leveldb table/format.h). */
const BLOCK_COMPRESSION_NONE = 0;
/** Block compression type: Snappy (leveldb table/format.h). */
const BLOCK_COMPRESSION_SNAPPY = 1;

/** Internal key value types (leveldb db/dbformat.h). */
export const LEVELDB_VALUE_TYPE = {
  deletion: 0,
  value: 1,
} as const;

/** The per-call admissions a table inventory is read under. */
export interface LeveldbTableLimits {
  /** The table bytes one inventory reads; Chromium flushes near 2 MiB. */
  readonly tableBytes: number;
  /** The bytes one block may declare, before and after Snappy. */
  readonly blockBytes: number;
  /** The records one inventory retains descriptors for. */
  readonly recordCount: number;
}

/** Default admissions, mirrored by the artifact_limits.leveldb_sstable group. */
export const DEFAULT_LEVELDB_TABLE_LIMITS: LeveldbTableLimits = {
  tableBytes: 64 * 1024 * 1024,
  blockBytes: 16 * 1024 * 1024,
  recordCount: 100_000,
};

const admissionFailure = (
  parameter: ArtifactReaderLimitParameter,
  effective: number,
  required: number,
  unit: "bytes" | "count",
): RegionDecodeFailure => ({
  kind: "limit",
  message: `LevelDB table admission reached ${parameter}: requires ${String(required)} ${unit} under ${String(effective)}.`,
  readerLimit: { parameter, effective, required, unit },
});

/** The final 8 bytes of a suffix are the table magic, from the file's end. */
export const hasLeveldbTableMagic = (suffix: Uint8Array): boolean =>
  suffix.length >= 8 &&
  readUint32At(suffix, suffix.length - 8, true) === TABLE_MAGIC_LO &&
  readUint32At(suffix, suffix.length - 4, true) === TABLE_MAGIC_HI;

/** A block's position in the table file: the varint64 offset/size pair. */
export interface LeveldbBlockHandle {
  readonly offset: number;
  readonly size: number;
}

/** One decoded data-block record, before value bytes are served. */
export interface LeveldbTableRecord {
  /** The internal key's user key. */
  readonly userKey: Buffer;
  /** The internal key's 56-bit sequence number. */
  readonly sequence: number;
  /** Whether the record is a Put or a Delete tombstone. */
  readonly valueType: "value" | "deletion";
  /** The value's byte count; a deletion declares none. */
  readonly valueLength: number;
  /** The data block holding the record, for a later value read. */
  readonly block: LeveldbBlockHandle;
  /** The record's position inside its decoded data block. */
  readonly recordIndex: number;
}

/** What a table inventory established about the file. */
export interface LeveldbTableInventory {
  readonly records: readonly LeveldbTableRecord[];
  readonly dataBlocks: number;
  readonly propertiesEntries: number;
  /** Index block entries that named no decodable data block handle. */
  readonly malformedIndexEntries: number;
  readonly limitations: readonly string[];
}

const failure = (
  kind: RegionDecodeFailure["kind"],
  message: string,
): RegionDecodeFailure => ({ kind, message });

const malformed = (message: string): RegionDecodeFailure =>
  failure("malformed", message);
const truncated = (message: string): RegionDecodeFailure =>
  failure("truncated", message);

/**
 * Read one bounded varint64 at `position`. Values past 2^53 are refused:
 * offsets and sizes must stay safe integers.
 */
const readVarint64 = (
  bytes: Uint8Array,
  position: number,
): Result<{ value: number; next: number }, RegionDecodeFailure> => {
  let value = 0n;
  let shift = 0n;
  let cursor = position;
  for (;;) {
    if (cursor >= bytes.length)
      return err(truncated("A varint ends at the structure's end."));
    if (cursor - position >= 10)
      return err(malformed("A varint64 runs past ten bytes."));
    const byte = bytes[cursor]!;
    cursor += 1;
    value |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7n;
  }
  if (value > BigInt(Number.MAX_SAFE_INTEGER))
    return err(malformed("A varint64 declares a value past 2^53."));
  return ok({ value: Number(value), next: cursor });
};

const readVarint32 = (
  bytes: Uint8Array,
  position: number,
): Result<{ value: number; next: number }, RegionDecodeFailure> => {
  const read = readVarint64(bytes, position);
  if (!read.ok) return read;
  if (read.value.value > 0xffffffff)
    return err(malformed("A varint32 declares a value past 2^32."));
  return read;
};

/** Decode the two varint64s of a block handle. */
export const parseLeveldbBlockHandle = (
  bytes: Uint8Array,
): Result<LeveldbBlockHandle, RegionDecodeFailure> => {
  const offset = readVarint64(bytes, 0);
  if (!offset.ok) return offset;
  const size = readVarint64(bytes, offset.value.next);
  if (!size.ok) return size;
  return ok({ offset: offset.value.value, size: size.value.value });
};

/** Parse the footer's metaindex and index handles; the magic was checked. */
export const parseLeveldbTableFooter = (
  table: Uint8Array,
): Result<
  { metaindex: LeveldbBlockHandle; index: LeveldbBlockHandle },
  RegionDecodeFailure
> => {
  if (table.length < LEVELDB_TABLE_FOOTER_BYTES)
    return err(
      truncated(
        `The table is ${String(table.length)} bytes; its footer alone needs ${String(LEVELDB_TABLE_FOOTER_BYTES)}.`,
      ),
    );
  if (!hasLeveldbTableMagic(table.subarray(table.length - 8)))
    return err(malformed("The table footer does not end with the magic."));
  const footer = table.subarray(
    table.length - LEVELDB_TABLE_FOOTER_BYTES,
    table.length - 8,
  );
  const metaindexOffset = readVarint64(footer, 0);
  if (!metaindexOffset.ok) return metaindexOffset;
  const metaindexSize = readVarint64(footer, metaindexOffset.value.next);
  if (!metaindexSize.ok) return metaindexSize;
  const indexOffset = readVarint64(footer, metaindexSize.value.next);
  if (!indexOffset.ok) return indexOffset;
  const indexSize = readVarint64(footer, indexOffset.value.next);
  if (!indexSize.ok) return indexSize;
  return ok({
    metaindex: {
      offset: metaindexOffset.value.value,
      size: metaindexSize.value.value,
    },
    index: { offset: indexOffset.value.value, size: indexSize.value.value },
  });
};

/** Read, verify and decompress one block's contents. */
export const readLeveldbBlock = (
  table: Uint8Array,
  handle: LeveldbBlockHandle,
  limits: LeveldbTableLimits = DEFAULT_LEVELDB_TABLE_LIMITS,
): Result<Buffer, RegionDecodeFailure> => {
  if (
    handle.offset > table.length ||
    handle.size > table.length - handle.offset ||
    handle.offset + handle.size + BLOCK_TRAILER_BYTES > table.length
  )
    return err(
      truncated(
        `A block at ${String(handle.offset)} of ${String(handle.size)} bytes runs past the table.`,
      ),
    );
  if (handle.size > limits.blockBytes)
    return err(
      admissionFailure(
        "artifact_limits.leveldb_sstable.block_bytes",
        limits.blockBytes,
        handle.size,
        "bytes",
      ),
    );
  const contents = table.subarray(handle.offset, handle.offset + handle.size);
  const trailer = handle.offset + handle.size;
  const compression = table[trailer]!;
  const storedCrc = readUint32At(table, trailer + 1, true);
  const crc = new Crc32c();
  crc.write(contents);
  crc.write(Uint8Array.of(compression));
  if (unmaskCrc32c(storedCrc) !== crc.digest())
    return err(
      malformed(
        `The block at ${String(handle.offset)} failed its CRC-32C check.`,
      ),
    );
  if (compression === BLOCK_COMPRESSION_NONE) return ok(Buffer.from(contents));
  if (compression === BLOCK_COMPRESSION_SNAPPY)
    return decompressSnappy(contents, limits.blockBytes);
  return err(
    failure(
      "unsupported",
      `The block at ${String(handle.offset)} uses compression type ${String(compression)}, which is not Snappy or stored.`,
    ),
  );
};

/**
 * Decode one block's entries. Key deltas resolve against the entry before
 * them; restart points are cross-checked against the restart array.
 */
const decodeBlockEntries = (
  block: Uint8Array,
  onEntry: (
    key: Buffer,
    value: Buffer,
    entryOffset: number,
  ) => Result<void, RegionDecodeFailure>,
): Result<number, RegionDecodeFailure> => {
  if (block.length < 4) return err(truncated("A block has no restart count."));
  const restarts = readUint32At(block, block.length - 4, true);
  const restartBytes = (restarts + 1) * 4;
  if (restartBytes > block.length)
    return err(
      malformed(
        `A block declares ${String(restarts)} restarts past its own bytes.`,
      ),
    );
  const entriesEnd = block.length - restartBytes;
  let position = 0;
  let key = Buffer.alloc(0);
  let count = 0;
  while (position < entriesEnd) {
    const entryOffset = position;
    const shared = readVarint32(block, position);
    if (!shared.ok) return shared;
    const nonShared = readVarint32(block, shared.value.next);
    if (!nonShared.ok) return nonShared;
    const valueLength = readVarint32(block, nonShared.value.next);
    if (!valueLength.ok) return valueLength;
    position = valueLength.value.next;
    if (shared.value.value > key.length)
      return err(
        malformed("A block entry shares more key than its predecessor has."),
      );
    if (
      nonShared.value.value > entriesEnd - position ||
      valueLength.value.value > entriesEnd - position - nonShared.value.value
    )
      return err(truncated("A block entry runs past the restart array."));
    key = Buffer.concat([
      key.subarray(0, shared.value.value),
      Buffer.from(block.subarray(position, position + nonShared.value.value)),
    ]);
    position += nonShared.value.value;
    const value = Buffer.from(
      block.subarray(position, position + valueLength.value.value),
    );
    position += valueLength.value.value;
    const used = onEntry(key, value, entryOffset);
    if (!used.ok) return used;
    count += 1;
  }
  if (position !== entriesEnd)
    return err(malformed("Block entries do not end at the restart array."));
  return ok(count);
};

/**
 * Split an internal key into its user key, sequence number and value type.
 * Unknown value types are kept as deletions: they name a record this reader
 * must not serve as a live value (leveldb db/dbformat.h kTypeDeletion=0,
 * kTypeValue=1).
 */
const splitInternalKey = (
  key: Buffer,
): Result<
  Omit<LeveldbTableRecord, "block" | "recordIndex" | "valueLength">,
  RegionDecodeFailure
> => {
  if (key.length < 8)
    return err(
      malformed("A data block key is shorter than its 8-byte internal tag."),
    );
  const tag =
    readUint32At(key, key.length - 8, true) +
    readUint32At(key, key.length - 4, true) * 2 ** 32;
  const sequence = Math.floor(tag / 256);
  const type = tag & 0xff;
  return ok({
    userKey: Buffer.from(key.subarray(0, key.length - 8)),
    sequence,
    valueType:
      type === LEVELDB_VALUE_TYPE.value ? "value" : ("deletion" as const),
  });
};

/**
 * Inventory one table: verify its footer, walk the index to every data
 * block, verify and decode each block, and describe every record. Value
 * bytes are not retained; a record's block and index serve them later.
 */
export const inventoryLeveldbTable = (
  table: Uint8Array,
  limits: LeveldbTableLimits = DEFAULT_LEVELDB_TABLE_LIMITS,
): Result<LeveldbTableInventory, RegionDecodeFailure> => {
  if (table.length > limits.tableBytes)
    return err(
      admissionFailure(
        "artifact_limits.leveldb_sstable.table_bytes",
        limits.tableBytes,
        table.length,
        "bytes",
      ),
    );
  const footer = parseLeveldbTableFooter(table);
  if (!footer.ok) return footer;
  const limitations: string[] = [];
  const indexBlock = readLeveldbBlock(table, footer.value.index, limits);
  if (!indexBlock.ok) return indexBlock;
  const handles: LeveldbBlockHandle[] = [];
  let malformedIndexEntries = 0;
  const indexed = decodeBlockEntries(indexBlock.value, (_key, value) => {
    const handle = parseLeveldbBlockHandle(value);
    if (handle.ok) handles.push(handle.value);
    else malformedIndexEntries += 1;
    return ok(undefined);
  });
  if (!indexed.ok) return indexed;
  const records: LeveldbTableRecord[] = [];
  let dataBlocks = 0;
  for (const handle of handles) {
    const block = readLeveldbBlock(table, handle, limits);
    if (!block.ok) return block;
    dataBlocks += 1;
    let recordIndex = 0;
    const decoded = decodeBlockEntries(block.value, (key, value) => {
      const split = splitInternalKey(key);
      if (!split.ok) return split;
      if (records.length >= limits.recordCount)
        return err(
          admissionFailure(
            "artifact_limits.leveldb_sstable.record_count",
            limits.recordCount,
            records.length + 1,
            "count",
          ),
        );
      records.push({
        ...split.value,
        valueLength: split.value.valueType === "value" ? value.length : 0,
        block: handle,
        recordIndex,
      });
      recordIndex += 1;
      return ok(undefined);
    });
    if (!decoded.ok) return decoded;
  }
  const metaindexBlock = readLeveldbBlock(
    table,
    footer.value.metaindex,
    limits,
  );
  if (!metaindexBlock.ok) return metaindexBlock;
  const properties = decodeBlockEntries(metaindexBlock.value, () =>
    ok(undefined),
  );
  if (!properties.ok) return properties;
  if (malformedIndexEntries > 0)
    limitations.push(
      `${String(malformedIndexEntries)} index entr${
        malformedIndexEntries === 1 ? "y" : "ies"
      } did not decode as block handles; their data blocks are not inventoried.`,
    );
  return ok({
    records,
    dataBlocks,
    propertiesEntries: properties.value,
    malformedIndexEntries,
    limitations,
  });
};

/** Serve one record's value bytes from its block, re-verified on every read. */
export const readLeveldbRecordValue = (
  table: Uint8Array,
  record: LeveldbTableRecord,
  limits: LeveldbTableLimits = DEFAULT_LEVELDB_TABLE_LIMITS,
): Result<Buffer, RegionDecodeFailure> => {
  const block = readLeveldbBlock(table, record.block, limits);
  if (!block.ok) return block;
  let found: Buffer | undefined;
  let index = 0;
  const decoded = decodeBlockEntries(block.value, (key, value) => {
    if (index === record.recordIndex) {
      const split = splitInternalKey(key);
      if (!split.ok) return split;
      if (split.value.userKey.equals(record.userKey)) found = value;
    }
    index += 1;
    return ok(undefined);
  });
  if (!decoded.ok) return decoded;
  if (found === undefined)
    return err(
      malformed("A record's block no longer decodes to the same record."),
    );
  return ok(found);
};
