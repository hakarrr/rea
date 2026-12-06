import { createHash } from "node:crypto";

import { Reader, ZipReader, type Entry, type FileEntry } from "@zip.js/zip.js";

import type { PrefixedByteSource } from "../domain/byteSource.js";
import {
  decodeLimit,
  malformedInput,
  unrecognizedInput,
} from "../domain/parseFailure.js";
import {
  PYTHON_WHEEL_FORMAT,
  isUnsafeWheelPath,
  pythonWheelContentKind,
  wheelEntryPoints,
  wheelFile,
  wheelMetadata,
  wheelRecordRows,
  type InspectPythonWheelInput,
  type PythonWheel,
} from "../domain/python/pythonWheel.js";
import { decodeStrictUtf8 } from "../domain/strictUtf8.js";
import { hasZipSignature } from "../domain/zipPackageFormat.js";
import { accountZipMemberRegion } from "../domain/zip/zipMemberRegion.js";
import {
  assertArtifactReadActive,
  ArtifactReaderFailure,
  isZipFileEntry,
  malformedArtifact,
  readBoundedZipMember,
  throwZipPackageFailure,
  zipDirectoryRecords,
  zipEntryNameLimitations,
  zipEntryPath,
  zipListingCoverage,
  zipLocalRecord,
  zipMemberSize,
  ZIP_READER_OPTIONS,
} from "../resources/index.js";

const BASE_LIMITATIONS = [
  "This workflow reads the wheel ZIP and its .dist-info metadata without importing, installing, or executing anything and without contacting a package index.",
  "METADATA, WHEEL and RECORD are claims the archive makes about itself; they do not show what the code does or that it is safe.",
  "Only sha256, sha384 and sha512 RECORD digests are recomputed; a matching digest shows the member agrees with RECORD, not that RECORD is trustworthy.",
  "Directory ZIP markers are omitted from contents; only file members are listed.",
] as const;

const RECORD_EXEMPT = new Set(["RECORD", "RECORD.jws", "RECORD.p7s"]);
const HASHES = new Set<string>(["sha256", "sha384", "sha512"]);

const wrapZipFailure = (cause: unknown, compressionMethod?: number): never =>
  throwZipPackageFailure(
    cause,
    PYTHON_WHEEL_FORMAT,
    "Python wheel",
    compressionMethod,
  );

const readMember = async (
  entry: FileEntry,
  signal: AbortSignal | undefined,
  maximum: number,
  budget: "max_metadata_bytes" | "max_hash_bytes",
  label: string,
): Promise<Uint8Array> => {
  const exceeded = (required?: number) =>
    decodeLimit(
      PYTHON_WHEEL_FORMAT,
      `${label} exceeds the ${String(maximum)}-byte ${budget} budget.`,
      {
        name: budget,
        maximum,
        ...(required === undefined ? {} : { required }),
      },
    );
  try {
    return await readBoundedZipMember(entry, signal, maximum, exceeded);
  } catch (cause: unknown) {
    return wrapZipFailure(cause, entry.compressionMethod);
  }
};

class RandomAccessZipReader extends Reader<undefined> {
  readonly #source: PrefixedByteSource;
  readonly #path: string;

  constructor(source: PrefixedByteSource, path: string) {
    super(undefined);
    this.#source = source;
    this.#path = path;
    this.size = source.size;
  }

  override async readUint8Array(
    index: number,
    length: number,
  ): Promise<Uint8Array> {
    const readBytes = Math.min(length, this.size - index);
    if (readBytes < 0)
      throw malformedArtifact(
        "zip",
        `ZIP archive is malformed: read at ${String(index)} extends beyond the ${String(this.size)}-byte archive`,
      );
    const bytes = await this.#source.readRange(index, readBytes);
    if (bytes.length !== readBytes)
      throw new ArtifactReaderFailure(
        "integrity",
        `ZIP source ended before its admitted extent: ${this.#path}`,
        { integrityCheck: "read-coverage" },
      );
    return bytes;
  }
}

const decodeText = (bytes: Uint8Array): string | undefined => {
  try {
    return decodeStrictUtf8(bytes, "strip-signature");
  } catch {
    return undefined;
  }
};

type Finding = NonNullable<PythonWheel["record"]>["findings"][number];

/** Decode one bounded Python wheel without importing, installing, or network. */
export const parsePythonWheel = async (
  source: PrefixedByteSource,
  artifact: { path: string; sha256: string; bytes: number },
  input: InspectPythonWheelInput,
  signal?: AbortSignal,
): Promise<PythonWheel> => {
  if (source.size !== artifact.bytes)
    throw malformedInput(
      PYTHON_WHEEL_FORMAT,
      "Selected artifact length disagrees with the retained bytes.",
    );
  if (!hasZipSignature(source.prefix))
    throw unrecognizedInput(
      PYTHON_WHEEL_FORMAT,
      "Selected file is not a ZIP archive (Python wheel).",
    );
  const reader = new ZipReader(
    new RandomAccessZipReader(source, artifact.path),
    ZIP_READER_OPTIONS,
  );
  const limitations: string[] = [...BASE_LIMITATIONS];
  const zipAbort = signal === undefined ? undefined : new AbortController();
  const zipSignal = zipAbort?.signal;
  const onAbort = () =>
    zipAbort?.abort(
      new ArtifactReaderFailure("cancelled", "Artifact read cancelled", {
        cause: signal?.reason,
      }),
    );
  if (signal?.aborted) onAbort();
  else signal?.addEventListener("abort", onAbort, { once: true });
  try {
    assertArtifactReadActive(signal);
    const entries: Entry[] = [];
    try {
      for await (const { entry, declaredEntries } of zipDirectoryRecords(
        reader,
      )) {
        assertArtifactReadActive(signal);
        if (entries.length >= input.max_entries)
          throw decodeLimit(
            PYTHON_WHEEL_FORMAT,
            `Python wheel ZIP declares ${String(declaredEntries)} entries, above the ${String(input.max_entries)}-entry budget.`,
            {
              name: "max_entries",
              maximum: input.max_entries,
              required: declaredEntries,
            },
          );
        entries.push(entry);
      }
    } catch (cause: unknown) {
      return wrapZipFailure(cause);
    }
    assertArtifactReadActive(signal);
    const directoryOffset = reader.directoryOffset;
    const listing = zipListingCoverage(
      directoryOffset === undefined
        ? undefined
        : await accountZipMemberRegion(
            entries.map(zipLocalRecord),
            directoryOffset,
            (at, length) => source.readRange(at, length),
          ),
    );
    limitations.push(...listing.limitations);

    const files: { entry: FileEntry; name: string }[] = [];
    const contents: PythonWheel["contents"] = [];
    for (const entry of entries) {
      if (!isZipFileEntry(entry)) continue;
      const name = zipEntryPath(entry);
      if (name === "") continue;
      for (const limitation of zipEntryNameLimitations(entry))
        limitations.push(`ZIP member ${JSON.stringify(name)}: ${limitation}`);
      files.push({ entry, name });
      contents.push({
        path: name,
        uncompressed_size: zipMemberSize(entry.uncompressedSize),
        compressed_size: zipMemberSize(entry.compressedSize),
        kind: pythonWheelContentKind(name),
        encrypted: entry.encrypted === true,
      });
    }

    let examined = 0;
    let hashed = 0;
    const byName = new Map<string, FileEntry[]>();
    for (const file of files) {
      const list = byName.get(file.name) ?? [];
      list.push(file.entry);
      byName.set(file.name, list);
    }
    const report = (
      distInfo: string | null,
      metadata: PythonWheel["metadata"],
      wheel: PythonWheel["wheel"],
      entryPoints: PythonWheel["entry_points"],
      record: PythonWheel["record"],
      partial: boolean,
    ): PythonWheel => ({
      artifact: {
        path: artifact.path,
        sha256: artifact.sha256,
        bytes: artifact.bytes,
      },
      dist_info: distInfo,
      metadata,
      wheel,
      entry_points: entryPoints,
      contents,
      record,
      coverage: {
        status:
          partial && listing.status === "complete" ? "partial" : listing.status,
        entries: contents.length,
        examined_metadata_bytes: examined,
        hashed_bytes: hashed,
      },
      limitations,
    });

    const roots = [
      ...new Set(
        files
          .map((file) => /^([^/]+\.dist-info)\//u.exec(file.name)?.[1])
          .filter((root): root is string => root !== undefined),
      ),
    ];
    if (roots.length !== 1) {
      limitations.push(
        roots.length === 0
          ? "No root .dist-info directory was found."
          : "More than one root .dist-info directory is present; metadata was not decoded.",
      );
      return report(null, null, null, [], null, true);
    }
    const distInfo = roots[0]!;

    const readText = async (leaf: string): Promise<string | undefined> => {
      const path = `${distInfo}/${leaf}`;
      const matches = byName.get(path) ?? [];
      if (matches.length === 0) {
        limitations.push(`${path} is not in the archive.`);
        return undefined;
      }
      if (matches.length > 1) {
        limitations.push(
          `${path} appears more than once in the ZIP; it was not decoded.`,
        );
        return undefined;
      }
      const entry = matches[0]!;
      if (entry.encrypted) {
        limitations.push(`${path} is encrypted and was not extracted.`);
        return undefined;
      }
      const bytes = await readMember(
        entry,
        zipSignal,
        input.max_metadata_bytes,
        "max_metadata_bytes",
        path,
      );
      examined += bytes.length;
      const text = decodeText(bytes);
      if (text === undefined)
        limitations.push(`${path} is not valid UTF-8 and was not decoded.`);
      return text;
    };

    const metadataText = await readText("METADATA");
    const wheelText = await readText("WHEEL");
    const entryText = byName.has(`${distInfo}/entry_points.txt`)
      ? await readText("entry_points.txt")
      : undefined;
    const recordText = await readText("RECORD");

    let record: PythonWheel["record"] = null;
    let partial = false;
    if (recordText !== undefined) {
      const findings: Finding[] = [];
      let truncated = false;
      const add = (finding: Finding): void => {
        if (findings.length >= input.max_entries) truncated = true;
        else findings.push(finding);
      };
      const rows = wheelRecordRows(recordText);
      let verified = 0;
      let mismatched = 0;
      let unverified = 0;
      const seen = new Set<string>();
      const recordPath = `${distInfo}/RECORD`;
      for (const [name, list] of byName)
        if (list.length > 1)
          add({
            kind: "duplicate_archive_path",
            path: name,
            detail: `${String(list.length)} ZIP members share this name`,
          });
      for (const row of rows) {
        assertArtifactReadActive(signal);
        if (!row.valid) {
          add({ kind: "malformed_row", path: row.path, detail: null });
          continue;
        }
        if (seen.has(row.path)) {
          add({ kind: "duplicate_record_path", path: row.path, detail: null });
          continue;
        }
        seen.add(row.path);
        if (isUnsafeWheelPath(row.path))
          add({ kind: "unsafe_path", path: row.path, detail: null });
        if (row.path === recordPath) continue;
        const matches = byName.get(row.path);
        if (matches === undefined) {
          add({ kind: "missing_from_archive", path: row.path, detail: null });
          unverified += 1;
          continue;
        }
        const entry = matches[0]!;
        const declared = zipMemberSize(entry.uncompressedSize);
        if (row.size !== null && declared !== null && row.size !== declared)
          add({
            kind: "size_mismatch",
            path: row.path,
            detail: `RECORD says ${String(row.size)}, archive says ${String(declared)}`,
          });
        if (
          row.algorithm === null ||
          row.digest === null ||
          row.digest === ""
        ) {
          add({ kind: "no_hash", path: row.path, detail: null });
          unverified += 1;
          continue;
        }
        if (!HASHES.has(row.algorithm)) {
          add({
            kind: "unsupported_hash_algorithm",
            path: row.path,
            detail: row.algorithm,
          });
          unverified += 1;
          continue;
        }
        const notChecked = (reason: string): void => {
          add({ kind: "hash_not_checked", path: row.path, detail: reason });
          unverified += 1;
          partial = true;
        };
        if (matches.length > 1) {
          notChecked("duplicate archive path");
          continue;
        }
        if (entry.encrypted) {
          notChecked("encrypted");
          continue;
        }
        const remaining = input.max_hash_bytes - hashed;
        if (declared !== null && declared > remaining) {
          notChecked("max_hash_bytes exhausted");
          continue;
        }
        const bytes = await readMember(
          entry,
          zipSignal,
          remaining,
          "max_hash_bytes",
          row.path,
        );
        hashed += bytes.length;
        const actual = createHash(row.algorithm)
          .update(bytes)
          .digest("base64url");
        if (actual === row.digest.replace(/=+$/u, "")) verified += 1;
        else {
          mismatched += 1;
          add({
            kind: "hash_mismatch",
            path: row.path,
            detail: row.algorithm,
          });
        }
      }
      for (const [name] of byName) {
        if (seen.has(name)) continue;
        if (name === recordPath) continue;
        if (
          name.startsWith(`${distInfo}/`) &&
          RECORD_EXEMPT.has(name.slice(distInfo.length + 1))
        )
          continue;
        add({ kind: "unlisted_in_archive", path: name, detail: null });
      }
      if (truncated)
        limitations.push(
          "RECORD findings were capped at the max_entries budget.",
        );
      record = {
        rows: rows.length,
        verified,
        mismatched,
        unverified,
        findings,
        findings_truncated: truncated,
      };
    } else partial = true;

    return report(
      distInfo,
      metadataText === undefined ? null : wheelMetadata(metadataText),
      wheelText === undefined ? null : wheelFile(wheelText),
      entryText === undefined ? [] : wheelEntryPoints(entryText),
      record,
      partial || metadataText === undefined || wheelText === undefined,
    );
  } finally {
    signal?.removeEventListener("abort", onAbort);
    await reader.close().catch(() => undefined);
  }
};
