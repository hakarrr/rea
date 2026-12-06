import { Readable } from "node:stream";

import {
  DEFAULT_LEVELDB_MANIFEST_LIMITS,
  readLeveldbManifest,
  type LeveldbManifestLimits,
  type LeveldbVersionEdit,
} from "../domain/leveldb/leveldbManifest.js";
import { LEVELDB_VERSION_EDIT_TAG } from "../domain/leveldb/leveldbManifest.js";
import type { LeveldbManifestMetadata } from "../domain/formatMetadata/leveldbMetadata.js";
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

const FORMAT = "leveldb-manifest";

type LeveldbManifestEntry = ArtifactEntry & {
  readonly formatMetadata: Extract<
    ArtifactFormatMetadata,
    { kind: "leveldb-manifest-edit" }
  >;
};

interface PreparedManifest {
  readonly entries: ReadonlyMap<
    string,
    { entry: LeveldbManifestEntry; payload: Buffer }
  >;
  readonly payloads: readonly Buffer[];
  readonly coverage: ArtifactReaderTraversal;
  readonly metadata: LeveldbManifestMetadata;
}

const TAG_NAMES: Readonly<Record<number, string>> = {
  [LEVELDB_VERSION_EDIT_TAG.comparator]: "comparator",
  [LEVELDB_VERSION_EDIT_TAG.logNumber]: "log_number",
  [LEVELDB_VERSION_EDIT_TAG.nextFileNumber]: "next_file_number",
  [LEVELDB_VERSION_EDIT_TAG.lastSequence]: "last_sequence",
  [LEVELDB_VERSION_EDIT_TAG.compactPointer]: "compact_pointer",
  [LEVELDB_VERSION_EDIT_TAG.deletedFile]: "deleted_file",
  [LEVELDB_VERSION_EDIT_TAG.newFile]: "new_file",
  [LEVELDB_VERSION_EDIT_TAG.prevLogNumber]: "prev_log_number",
};

/** The tags one decoded edit set, in wire order of their tag numbers. */
const editTags = (edit: LeveldbVersionEdit): string[] => {
  const tags: string[] = [];
  if (edit.comparator !== undefined) tags.push(TAG_NAMES[1]!);
  if (edit.logNumber !== undefined) tags.push(TAG_NAMES[2]!);
  if (edit.nextFileNumber !== undefined) tags.push(TAG_NAMES[3]!);
  if (edit.lastSequence !== undefined) tags.push(TAG_NAMES[4]!);
  if (edit.compactPointers.length > 0) tags.push(TAG_NAMES[5]!);
  if (edit.deletedFiles.length > 0) tags.push(TAG_NAMES[6]!);
  if (edit.newFiles.length > 0) tags.push(TAG_NAMES[7]!);
  if (edit.prevLogNumber !== undefined) tags.push(TAG_NAMES[9]!);
  return tags;
};

const manifestFailure = (
  failure: RegionDecodeFailure,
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
      : malformedInput(FORMAT, failure.message);
  const mapped = artifactParseFailure(cause, undefined);
  if (mapped instanceof ArtifactReaderFailure) return mapped;
  throw mapped;
};

/**
 * A Chromium LevelDB MANIFEST (`MANIFEST-*`): entries are its VersionEdit
 * records in log order, opening to their raw payload bytes. Preparation
 * verifies every frame's masked CRC-32C once; corrupt framing drops the rest
 * of its block and is reported, as leveldb's own reader reports it. The root
 * metadata folds the edits into the comparator, file-number counters, the
 * last sequence and the live (added minus deleted) table files.
 */
export class LeveldbManifestArtifactReader implements ArtifactReader {
  readonly format = FORMAT;
  readonly #scope = new ArtifactResourceScope();
  readonly #source: ArtifactFileSource;
  readonly #preparation = new ArtifactPreparation();
  readonly #limits: LeveldbManifestLimits;
  #prepared: PreparedManifest | undefined;
  #closing = false;

  constructor(
    path: string,
    admitted?: StableRegularFileDescriptor,
    limits?: {
      readonly manifest_bytes: number;
      readonly edit_bytes: number;
      readonly edit_count: number;
    },
  ) {
    this.#source = new ArtifactFileSource(path, "LevelDB manifest", admitted);
    this.#limits =
      limits === undefined
        ? DEFAULT_LEVELDB_MANIFEST_LIMITS
        : {
            manifestBytes: limits.manifest_bytes,
            editBytes: limits.edit_bytes,
            editCount: limits.edit_count,
          };
  }

  formatMetadata(): LeveldbManifestMetadata | undefined {
    return this.#prepared === undefined
      ? undefined
      : {
          ...this.#prepared.metadata,
          live_files: [...this.#prepared.metadata.live_files],
        };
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
        "LevelDB manifest preparation did not complete",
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
        "LevelDB manifest entry does not match its owning inventory",
      );
      if (stored === undefined)
        throw new ArtifactReaderFailure(
          "unavailable",
          `LevelDB manifest entry is not inventoried: ${entry.path}`,
        );
      return Readable.from([stored.payload]);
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
        "LevelDB manifest reader is closed",
      );
  }

  /** Read the whole admitted manifest, bounded by the byte admission. */
  async #readCarrier(signal?: AbortSignal): Promise<Buffer> {
    const { handle, initial } = await this.#source.read(signal);
    if (initial.size > this.#limits.manifestBytes)
      throw artifactReaderLimitFailure(
        "artifact_limits.leveldb_manifest.manifest_bytes",
        this.#limits.manifestBytes,
        "bytes",
        initial.size,
      );
    const parts: Buffer[] = [];
    for await (const chunk of readFileHandleChunks(handle, {
      end: initial.size - 1,
      signal,
      cancellationFailure: (reason) =>
        new ArtifactReaderFailure(
          "cancelled",
          "LevelDB manifest read cancelled",
          { cause: reason },
        ),
    }) as AsyncIterable<Buffer>) {
      this.#assertOpen(signal);
      parts.push(chunk);
    }
    return Buffer.concat(parts);
  }

  async #prepare(signal?: AbortSignal): Promise<void> {
    const bytes = await this.#readCarrier(signal);
    const inventory = readLeveldbManifest(bytes, this.#limits);
    if (!inventory.ok) {
      // A changing file must surface as an identity failure, not parse damage.
      await this.#source.read(signal);
      throw manifestFailure(inventory.error);
    }
    await this.#source.read(signal);
    const { edits, corruptEdits, droppedBlocks } = inventory.value;
    const entries = new Map<
      string,
      { entry: LeveldbManifestEntry; payload: Buffer }
    >();
    const payloads: Buffer[] = [];
    edits.forEach((edit, index) => {
      const path = `edits/${String(index).padStart(6, "0")}`;
      const payload = edit.payload;
      payloads.push(payload);
      const entry: LeveldbManifestEntry = {
        path,
        kind: "file",
        declaredSize: payload.length,
        compressedSize: null,
        executable: false,
        encrypted: false,
        byteOffset: edit.offset,
        declaredIntegrity: null,
        unpacked: false,
        limitations: [],
        adapterKey: `leveldb-manifest:${path}`,
        formatMetadata: {
          kind: "leveldb-manifest-edit",
          edit: index,
          tags: editTags(edit),
          new_files: edit.newFiles.length,
          deleted_files: edit.deletedFiles.length,
          compact_pointers: edit.compactPointers.length,
        },
      };
      entries.set(entry.adapterKey, { entry, payload });
    });
    const limitations: string[] = [];
    if (corruptEdits > 0)
      limitations.push(
        `${String(corruptEdits)} VersionEdit(s) did not parse after their frames verified; they are absent from the inventory.`,
      );
    if (droppedBlocks > 0)
      limitations.push(
        `${String(droppedBlocks)} block tail(s) were dropped after bad or short frames; edits past them in those blocks are absent.`,
      );
    this.#prepared = {
      entries,
      payloads,
      coverage: {
        status: corruptEdits > 0 || droppedBlocks > 0 ? "unknown" : "complete",
        limitations,
        examinedEntries: edits.length,
      },
      metadata: {
        kind: "leveldb-manifest",
        edits: edits.length,
        corrupt_edits: corruptEdits,
        dropped_blocks: droppedBlocks,
        comparator: inventory.value.comparator,
        log_number: inventory.value.logNumber,
        prev_log_number: inventory.value.prevLogNumber,
        next_file_number: inventory.value.nextFileNumber,
        last_sequence: inventory.value.lastSequence,
        live_files: inventory.value.liveFiles.map((file) => ({
          level: file.level,
          file_number: file.fileNumber,
          file_size: file.fileSize,
          smallest_key_hex: file.smallestKey.toString("hex"),
          largest_key_hex: file.largestKey.toString("hex"),
        })),
      },
    };
  }
}
