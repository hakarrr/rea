import { Readable } from "node:stream";

import {
  DEFAULT_LEVELDB_TABLE_LIMITS,
  inventoryLeveldbTable,
  readLeveldbRecordValue,
  type LeveldbTableLimits,
  type LeveldbTableRecord,
} from "../domain/leveldb/leveldbTable.js";
import type { LeveldbSstableMetadata } from "../domain/formatMetadata/leveldbMetadata.js";
import type { RegionDecodeFailure } from "../domain/firmware/regionDecoder.js";
import {
  malformedInput,
  truncatedInput,
  unsupportedInput,
} from "../domain/parseFailure.js";
import type { ArtifactFormatMetadata } from "../domain/artifactFormatMetadata.js";
import type { StableRegularFileDescriptor } from "../filesystem/RegularFile.js";
import { readFileHandleChunks } from "../filesystem/readFileHandleChunks.js";
import {
  ArtifactFileSource,
  ArtifactReaderFailure,
  artifactReaderLimitFailure,
  ArtifactResourceScope,
  artifactParseFailure,
  assertArtifactReadActive,
  assertProducedEntry,
  copyArtifactEntry,
  type ArtifactEntry,
  type ArtifactReader,
  type ArtifactReaderTraversal,
  type ArtifactTraversalOptions,
} from "../resources/index.js";
import { ArtifactPreparation } from "./ArtifactPreparation.js";

const FORMAT = "leveldb-sstable";

type LeveldbEntry = ArtifactEntry & {
  readonly formatMetadata: Extract<
    ArtifactFormatMetadata,
    { kind: "leveldb-sstable-record" }
  >;
};

interface PreparedTable {
  readonly entries: ReadonlyMap<
    string,
    { entry: LeveldbEntry; record: LeveldbTableRecord }
  >;
  readonly coverage: ArtifactReaderTraversal;
  readonly metadata: LeveldbSstableMetadata;
}

/** The path one record inventories under: its user key, sequence and state. */
const recordPath = (record: LeveldbTableRecord, index: number): string => {
  const keyHex = record.userKey.toString("hex");
  const shown = keyHex.length <= 48 ? keyHex : `${keyHex.slice(0, 48)}~`;
  return `records/${String(index).padStart(6, "0")}-${shown}#${String(record.sequence)}${record.valueType === "deletion" ? ".deleted" : ""}`;
};

/** Map a domain refusal to the typed parse failure the reader reports. */
const tableFailure = (
  failure: RegionDecodeFailure,
  signatureSeen: boolean,
): ArtifactReaderFailure => {
  if (failure.kind === "limit" && failure.readerLimit !== undefined)
    return artifactReaderLimitFailure(
      failure.readerLimit.parameter,
      failure.readerLimit.effective,
      failure.readerLimit.parameter.endsWith("_bytes") ? "bytes" : "count",
      failure.readerLimit.required,
    );
  const cause =
    failure.kind === "unsupported" || failure.kind === "limit"
      ? unsupportedInput(FORMAT, failure.message, { undecodedContent: true })
      : signatureSeen
        ? truncatedInput(FORMAT, failure.message)
        : malformedInput(FORMAT, failure.message);
  const mapped = artifactParseFailure(cause, undefined);
  if (mapped instanceof ArtifactReaderFailure) return mapped;
  throw mapped;
};

/**
 * A Chromium LevelDB table (`*.ldb`, `*.sst`): entries are its internal-key
 * records, oldest versions and tombstones included. Preparation verifies the
 * footer, every block's masked CRC-32C and Snappy payloads once. Opening a
 * record re-reads and re-verifies its data block before the value is served,
 * so a changed table fails the read instead of serving stale bytes.
 */
export class LeveldbSstableArtifactReader implements ArtifactReader {
  readonly format = FORMAT;
  readonly #scope = new ArtifactResourceScope();
  readonly #source: ArtifactFileSource;
  readonly #preparation = new ArtifactPreparation();
  readonly #limits: LeveldbTableLimits;
  #prepared: PreparedTable | undefined;
  #closing = false;

  constructor(
    path: string,
    admitted?: StableRegularFileDescriptor,
    limits?: {
      readonly table_bytes: number;
      readonly block_bytes: number;
      readonly record_count: number;
    },
  ) {
    this.#source = new ArtifactFileSource(path, "LevelDB table", admitted);
    this.#limits =
      limits === undefined
        ? DEFAULT_LEVELDB_TABLE_LIMITS
        : {
            tableBytes: limits.table_bytes,
            blockBytes: limits.block_bytes,
            recordCount: limits.record_count,
          };
  }

  formatMetadata(): LeveldbSstableMetadata | undefined {
    return this.#prepared === undefined
      ? undefined
      : { ...this.#prepared.metadata };
  }

  async prepareContainer(
    expectedSha256: string,
    signal?: AbortSignal,
  ): Promise<void> {
    await this.#scope.run(async () => {
      this.#assertOpen(signal);
      await this.#source.bindSha256(expectedSha256, signal);
    });
  }

  async *entries(
    signal?: AbortSignal,
    options?: ArtifactTraversalOptions,
  ): AsyncIterable<ArtifactEntry> {
    await this.#scope.run(async () => {
      this.#assertOpen(signal);
      if (this.#prepared !== undefined) await this.#source.read(signal);
      await this.#preparation.run(
        signal,
        () => this.#prepare(signal),
        () => this.#assertOpen(signal),
      );
    });
    this.#assertOpen(signal);
    const prepared = this.#prepared;
    if (prepared === undefined)
      throw new ArtifactReaderFailure(
        "unavailable",
        "LevelDB table preparation did not complete",
      );
    options?.onCoverage?.({
      ...prepared.coverage,
      limitations: [...prepared.coverage.limitations],
    });
    for (const { entry } of prepared.entries.values()) {
      this.#assertOpen(signal);
      yield copyArtifactEntry(entry);
    }
  }

  async open(entry: ArtifactEntry, signal?: AbortSignal): Promise<Readable> {
    return this.#scope.run(async () => {
      this.#assertOpen(signal);
      const stored = this.#prepared?.entries.get(entry.adapterKey);
      assertProducedEntry(
        entry,
        stored?.entry,
        "LevelDB table entry does not match its owning inventory",
      );
      if (stored === undefined)
        throw new ArtifactReaderFailure(
          "unavailable",
          `LevelDB table entry is not inventoried: ${entry.path}`,
        );
      // A tombstone is a record with no value: it opens as zero bytes and
      // its metadata names the deletion, so extraction never fails on it.
      if (stored.record.valueType === "deletion")
        return Readable.from([Buffer.alloc(0)]);
      const bytes = await this.#readCarrier(signal);
      const value = readLeveldbRecordValue(bytes, stored.record, this.#limits);
      if (!value.ok) throw tableFailure(value.error, true);
      return Readable.from([value.value]);
    });
  }

  async close(): Promise<void> {
    this.#closing = true;
    await this.#scope.close();
    await this.#source.close();
    this.#prepared = undefined;
  }

  provenance(): readonly [] {
    return [];
  }

  #assertOpen(signal?: AbortSignal): void {
    assertArtifactReadActive(signal);
    if (this.#closing)
      throw new ArtifactReaderFailure(
        "unavailable",
        "LevelDB table reader is closed",
      );
  }

  /** Read the whole admitted table, bounded by the table-byte admission. */
  async #readCarrier(signal?: AbortSignal): Promise<Buffer> {
    const { handle, initial } = await this.#source.read(signal);
    if (initial.size > this.#limits.tableBytes)
      throw artifactReaderLimitFailure(
        "artifact_limits.leveldb_sstable.table_bytes",
        this.#limits.tableBytes,
        "bytes",
        initial.size,
      );
    const parts: Buffer[] = [];
    for await (const chunk of readFileHandleChunks(handle, {
      end: initial.size - 1,
      signal,
      cancellationFailure: (reason) =>
        new ArtifactReaderFailure("cancelled", "LevelDB table read cancelled", {
          cause: reason,
        }),
    }) as AsyncIterable<Buffer>) {
      this.#assertOpen(signal);
      parts.push(chunk);
    }
    return Buffer.concat(parts);
  }

  async #prepare(signal?: AbortSignal): Promise<void> {
    const bytes = await this.#readCarrier(signal);
    const inventory = inventoryLeveldbTable(bytes, this.#limits);
    if (!inventory.ok) {
      // A changing file must surface as an identity failure, not parse damage.
      await this.#source.read(signal);
      throw tableFailure(
        inventory.error,
        bytes.length >= 48 &&
          bytes.readUInt32LE(bytes.length - 8) === 0x8b80fb57 &&
          bytes.readUInt32LE(bytes.length - 4) === 0xdb477524,
      );
    }
    await this.#source.read(signal);
    const { records } = inventory.value;
    const entries = new Map<
      string,
      { entry: LeveldbEntry; record: LeveldbTableRecord }
    >();
    let valueRecords = 0;
    let oldest: number | null = null;
    let newest: number | null = null;
    records.forEach((record, index) => {
      if (record.valueType === "value") valueRecords += 1;
      oldest =
        oldest === null ? record.sequence : Math.min(oldest, record.sequence);
      newest =
        newest === null ? record.sequence : Math.max(newest, record.sequence);
      const path = recordPath(record, index);
      const entry: LeveldbEntry = {
        path,
        kind: "file",
        declaredSize: record.valueLength,
        compressedSize: null,
        executable: false,
        encrypted: false,
        byteOffset: record.block.offset,
        declaredIntegrity: null,
        unpacked: false,
        limitations:
          record.valueType === "deletion"
            ? ["A tombstone records a deletion; it has no value bytes to open."]
            : [],
        adapterKey: `leveldb-sstable:${path}`,
        formatMetadata: {
          kind: "leveldb-sstable-record",
          user_key_hex: record.userKey.toString("hex"),
          sequence: record.sequence,
          value_type: record.valueType,
          value_length: record.valueLength,
          block_offset: record.block.offset,
          block_size: record.block.size,
        },
      };
      entries.set(entry.adapterKey, { entry, record });
    });
    this.#prepared = {
      entries,
      coverage:
        inventory.value.limitations.length === 0
          ? { status: "complete", limitations: [] }
          : { status: "unknown", limitations: inventory.value.limitations },
      metadata: {
        kind: "leveldb-sstable",
        data_blocks: inventory.value.dataBlocks,
        records: records.length,
        value_records: valueRecords,
        deletion_records: records.length - valueRecords,
        oldest_sequence: oldest,
        newest_sequence: newest,
        properties_entries: inventory.value.propertiesEntries,
        malformed_index_entries: inventory.value.malformedIndexEntries,
      },
    };
  }
}
