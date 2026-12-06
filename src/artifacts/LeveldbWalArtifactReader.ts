import { Readable } from "node:stream";

import {
  DEFAULT_LEVELDB_LOG_LIMITS,
  readLeveldbLog,
  type LeveldbLogLimits,
  type LeveldbLogRecord,
} from "../domain/leveldb/leveldbLog.js";
import type { LeveldbWalMetadata } from "../domain/formatMetadata/leveldbMetadata.js";
import type { RegionDecodeFailure } from "../domain/firmware/regionDecoder.js";
import { malformedInput, unsupportedInput } from "../domain/parseFailure.js";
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

const FORMAT = "leveldb-wal";

type LeveldbWalEntry = ArtifactEntry & {
  readonly formatMetadata: Extract<
    ArtifactFormatMetadata,
    { kind: "leveldb-wal-record" }
  >;
};

interface PreparedLog {
  readonly entries: ReadonlyMap<
    string,
    { entry: LeveldbWalEntry; record: LeveldbLogRecord }
  >;
  readonly coverage: ArtifactReaderTraversal;
  readonly metadata: LeveldbWalMetadata;
}

/** The path one batch record inventories under: batch, sequence and state. */
const recordPath = (
  record: LeveldbLogRecord,
  batchIndex: number,
  sequence: number,
  index: number,
): string => {
  const keyHex = record.userKey.toString("hex");
  const shown = keyHex.length <= 48 ? keyHex : `${keyHex.slice(0, 48)}~`;
  return `batches/${String(batchIndex).padStart(6, "0")}/records/${String(index).padStart(6, "0")}-${shown}#${String(sequence + index)}${record.value === undefined ? ".deleted" : ""}`;
};

const logFailure = (failure: RegionDecodeFailure): ArtifactReaderFailure => {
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
      : malformedInput(FORMAT, failure.message);
  const mapped = artifactParseFailure(cause, undefined);
  if (mapped instanceof ArtifactReaderFailure) return mapped;
  throw mapped;
};

/**
 * A Chromium LevelDB write-ahead log (`*.log`): entries are the records of
 * its WriteBatches, in log order. Preparation verifies every frame's masked
 * CRC-32C once; corrupt framing drops the rest of its block and is reported
 * in the inventory, as leveldb's own reader reports it. A deleted record
 * opens as zero bytes.
 */
export class LeveldbWalArtifactReader implements ArtifactReader {
  readonly format = FORMAT;
  readonly #scope = new ArtifactResourceScope();
  readonly #source: ArtifactFileSource;
  readonly #preparation = new ArtifactPreparation();
  readonly #limits: LeveldbLogLimits;
  #prepared: PreparedLog | undefined;
  #closing = false;

  constructor(
    path: string,
    admitted?: StableRegularFileDescriptor,
    limits?: {
      readonly log_bytes: number;
      readonly batch_bytes: number;
      readonly record_count: number;
    },
  ) {
    this.#source = new ArtifactFileSource(path, "LevelDB log", admitted);
    this.#limits =
      limits === undefined
        ? DEFAULT_LEVELDB_LOG_LIMITS
        : {
            logBytes: limits.log_bytes,
            batchBytes: limits.batch_bytes,
            recordCount: limits.record_count,
          };
  }

  formatMetadata(): LeveldbWalMetadata | undefined {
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
        "LevelDB log preparation did not complete",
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
        "LevelDB log entry does not match its owning inventory",
      );
      if (stored === undefined)
        throw new ArtifactReaderFailure(
          "unavailable",
          `LevelDB log entry is not inventoried: ${entry.path}`,
        );
      return Readable.from([stored.record.value ?? Buffer.alloc(0)]);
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
        "LevelDB log reader is closed",
      );
  }

  /** Read the whole admitted log, bounded by the log-byte admission. */
  async #readCarrier(signal?: AbortSignal): Promise<Buffer> {
    const { handle, initial } = await this.#source.read(signal);
    if (initial.size > this.#limits.logBytes)
      throw artifactReaderLimitFailure(
        "artifact_limits.leveldb_wal.log_bytes",
        this.#limits.logBytes,
        "bytes",
        initial.size,
      );
    const parts: Buffer[] = [];
    for await (const chunk of readFileHandleChunks(handle, {
      end: initial.size - 1,
      signal,
      cancellationFailure: (reason) =>
        new ArtifactReaderFailure("cancelled", "LevelDB log read cancelled", {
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
    const inventory = readLeveldbLog(bytes, this.#limits);
    if (!inventory.ok) {
      // A changing file must surface as an identity failure, not parse damage.
      await this.#source.read(signal);
      throw logFailure(inventory.error);
    }
    await this.#source.read(signal);
    const { batches, corruptBatches, droppedBlocks } = inventory.value;
    const entries = new Map<
      string,
      { entry: LeveldbWalEntry; record: LeveldbLogRecord }
    >();
    let recordCount = 0;
    let oldest: number | null = null;
    let newest: number | null = null;
    batches.forEach((batch, batchIndex) => {
      oldest =
        oldest === null ? batch.sequence : Math.min(oldest, batch.sequence);
      newest =
        newest === null
          ? batch.sequence + batch.records.length - 1
          : Math.max(newest, batch.sequence + batch.records.length - 1);
      batch.records.forEach((record, index) => {
        recordCount += 1;
        const path = recordPath(record, batchIndex, batch.sequence, index);
        const entry: LeveldbWalEntry = {
          path,
          kind: "file",
          declaredSize: record.value?.length ?? 0,
          compressedSize: null,
          executable: false,
          encrypted: false,
          byteOffset: batch.offset,
          declaredIntegrity: null,
          unpacked: false,
          limitations:
            record.value === undefined
              ? ["A deletion record has no value bytes to open."]
              : [],
          adapterKey: `leveldb-wal:${path}`,
          formatMetadata: {
            kind: "leveldb-wal-record",
            user_key_hex: record.userKey.toString("hex"),
            sequence: batch.sequence + index,
            batch: batchIndex,
            value_length: record.value?.length ?? 0,
          },
        };
        entries.set(entry.adapterKey, { entry, record });
      });
    });
    const limitations: string[] = [];
    if (corruptBatches > 0)
      limitations.push(
        `${String(corruptBatches)} WriteBatch(es) did not parse after their frames verified; their records are absent from the inventory.`,
      );
    if (droppedBlocks > 0)
      limitations.push(
        `${String(droppedBlocks)} block tail(s) were dropped after bad or short frames; records past them in those blocks are absent.`,
      );
    this.#prepared = {
      entries,
      coverage: {
        status:
          corruptBatches > 0 || droppedBlocks > 0 ? "unknown" : "complete",
        limitations,
        examinedEntries: recordCount,
      },
      metadata: {
        kind: "leveldb-wal",
        batches: batches.length,
        records: recordCount,
        corrupt_batches: corruptBatches,
        dropped_blocks: droppedBlocks,
        oldest_sequence: oldest,
        newest_sequence: newest,
      },
    };
  }
}
