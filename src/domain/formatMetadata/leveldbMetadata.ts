import { z } from "zod";
import { offset, uint32 } from "./primitives.js";

/** Sequence numbers pack 56 bits, inside JavaScript's safe integers. */
const sequence = z.int().min(0).max(Number.MAX_SAFE_INTEGER);

/** File-level facts one table inventory established from its own bytes. */
export const leveldbSstableMetadataSchema = z.strictObject({
  kind: z.literal("leveldb-sstable"),
  data_blocks: uint32,
  records: uint32,
  /** Records by internal-key value type; tombstones name deleted state. */
  value_records: uint32,
  deletion_records: uint32,
  /** Oldest and newest sequence numbers the records carry. */
  oldest_sequence: sequence.nullable(),
  newest_sequence: sequence.nullable(),
  properties_entries: uint32,
  /** Index entries that named no decodable data block handle. */
  malformed_index_entries: uint32,
});

/** One inventoried record's identity: its internal key and value length. */
export const leveldbSstableRecordMetadataSchema = z.strictObject({
  kind: z.literal("leveldb-sstable-record"),
  /** The user key as hex; keys are arbitrary Chromium-serialized bytes. */
  user_key_hex: z.string(),
  sequence,
  value_type: z.enum(["value", "deletion"]),
  value_length: offset,
  /** The record's data block in the table file, trailer excluded. */
  block_offset: offset,
  block_size: offset,
});

export type LeveldbSstableMetadata = z.infer<
  typeof leveldbSstableMetadataSchema
>;
export type LeveldbSstableRecordMetadata = z.infer<
  typeof leveldbSstableRecordMetadataSchema
>;

/** File-level facts one write-ahead log inventory established from its frames. */
export const leveldbWalMetadataSchema = z.strictObject({
  kind: z.literal("leveldb-wal"),
  batches: uint32,
  records: uint32,
  /** Batches whose WriteBatch framing did not parse after CRC-verified frames. */
  corrupt_batches: uint32,
  /** Block tails dropped after bad, short or unknown frames. */
  dropped_blocks: uint32,
  /** Oldest and newest sequence numbers the batches carry. */
  oldest_sequence: sequence.nullable(),
  newest_sequence: sequence.nullable(),
});

/** One inventoried WriteBatch record's identity. */
export const leveldbWalRecordMetadataSchema = z.strictObject({
  kind: z.literal("leveldb-wal-record"),
  /** The user key as hex; keys are arbitrary Chromium-serialized bytes. */
  user_key_hex: z.string(),
  sequence,
  /** The record's WriteBatch in log order. */
  batch: uint32,
  value_length: offset,
});

export type LeveldbWalMetadata = z.infer<typeof leveldbWalMetadataSchema>;
export type LeveldbWalRecordMetadata = z.infer<
  typeof leveldbWalRecordMetadataSchema
>;

/** File-level facts one MANIFEST inventory established from its frames. */
export const leveldbManifestMetadataSchema = z.strictObject({
  kind: z.literal("leveldb-manifest"),
  edits: uint32,
  /** Edits whose VersionEdit payload did not decode after verified frames. */
  corrupt_edits: uint32,
  /** Block tails dropped after bad, short or unknown frames. */
  dropped_blocks: uint32,
  comparator: z.string().nullable(),
  log_number: uint32.nullable(),
  prev_log_number: uint32.nullable(),
  next_file_number: uint32.nullable(),
  last_sequence: sequence.nullable(),
  /** Live (added minus deleted) table files, in add order. */
  live_files: z.array(
    z.strictObject({
      level: uint32,
      file_number: uint32,
      file_size: offset,
      /** Internal keys as hex; keys are arbitrary bytes. */
      smallest_key_hex: z.string(),
      largest_key_hex: z.string(),
    }),
  ),
});

/** One inventoried VersionEdit's identity: its position and set tags. */
export const leveldbManifestEditMetadataSchema = z.strictObject({
  kind: z.literal("leveldb-manifest-edit"),
  /** The edit's position in the MANIFEST's record order. */
  edit: uint32,
  /** Wire names of the tags the edit sets. */
  tags: z.array(z.string()),
  new_files: uint32,
  deleted_files: uint32,
  compact_pointers: uint32,
});

export type LeveldbManifestMetadata = z.infer<
  typeof leveldbManifestMetadataSchema
>;
export type LeveldbManifestEditMetadata = z.infer<
  typeof leveldbManifestEditMetadataSchema
>;
