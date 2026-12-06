import { Reader, ZipReader, type Entry } from "@zip.js/zip.js";

import type { PrefixedByteSource } from "../domain/byteSource.js";
import {
  decodeLimit,
  malformedInput,
  unrecognizedInput,
} from "../domain/parseFailure.js";
import {
  SYSDIAGNOSE_BUNDLE_FORMAT,
  SYSDIAGNOSE_FAMILIES,
  sysdiagnoseBundleRoot,
  sysdiagnoseFamily,
  type InspectSysdiagnoseBundleInput,
  type SysdiagnoseBundle,
  type SysdiagnoseFamily,
} from "../domain/sysdiagnose/sysdiagnoseBundle.js";
import { hasGzipMagic, hasTarHeader } from "../domain/tarFormat.js";
import { hasZipSignature } from "../domain/zipPackageFormat.js";
import { accountZipMemberRegion } from "../domain/zip/zipMemberRegion.js";
import { TarArtifactReader } from "../artifacts/tar/TarArtifactReader.js";
import {
  assertArtifactReadActive,
  ArtifactReaderFailure,
  malformedArtifact,
  throwZipPackageFailure,
  zipDirectoryRecords,
  zipEntryNameLimitations,
  zipEntryPath,
  zipListingCoverage,
  zipLocalRecord,
  zipMemberSize,
  ZIP_READER_OPTIONS,
} from "../resources/index.js";

/** Bytes of the file start kept to choose a packaging; one tar header block is 512. */
export const SYSDIAGNOSE_PREFIX_BYTES = 512;

const BASE_LIMITATIONS = [
  "This workflow lists archive members without extracting, parsing, or executing any of them and without contacting a device.",
  "Families come from member names only. They are heuristics: a name that matches does not show the member holds that kind of data.",
  "Nested archives are listed as ordinary members and are not opened. Recognized artifacts are not parsed by this tool.",
] as const;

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

type Member = {
  readonly path: string;
  readonly kind: "file" | "directory" | "symlink";
  readonly size: number | null;
};

/** Accumulates the inventory under the entry and listing budgets. */
class Inventory {
  readonly members: Member[] = [];
  readonly listed: SysdiagnoseBundle["entries"] = [];
  readonly families = new Map<
    SysdiagnoseFamily,
    { files: number; bytes: number }
  >();
  readonly paths: string[] = [];
  files = 0;
  directories = 0;
  totalBytes = 0;
  // not-an-allowance: compared with max_entries before each member is counted
  count = 0;
  truncated = false;

  constructor(private readonly input: InspectSysdiagnoseBundleInput) {}

  add(member: Member, declared: number): void {
    if (this.count >= this.input.max_entries)
      throw decodeLimit(
        SYSDIAGNOSE_BUNDLE_FORMAT,
        `Archive declares ${String(declared)} entries, above the ${String(this.input.max_entries)}-entry budget.`,
        {
          name: "max_entries",
          maximum: this.input.max_entries,
          required: declared,
        },
      );
    this.count += 1;
    const family = sysdiagnoseFamily(member.path);
    if (member.kind === "directory") this.directories += 1;
    else {
      this.files += 1;
      const bytes = member.size ?? 0;
      this.totalBytes += bytes;
      const row = this.families.get(family) ?? { files: 0, bytes: 0 };
      row.files += 1;
      row.bytes += bytes;
      this.families.set(family, row);
    }
    this.paths.push(member.path);
    if (this.listed.length < this.input.max_listed_entries)
      this.listed.push({
        path: member.path,
        kind: member.kind,
        size: member.size,
        family,
      });
    else this.truncated = true;
  }
}

const wrapZipFailure = (cause: unknown): never =>
  throwZipPackageFailure(
    cause,
    SYSDIAGNOSE_BUNDLE_FORMAT,
    "sysdiagnose archive",
  );

const inventoryZip = async (
  source: PrefixedByteSource,
  artifact: { path: string },
  inventory: Inventory,
  limitations: string[],
  signal: AbortSignal | undefined,
): Promise<"complete" | "partial" | "unknown"> => {
  const reader = new ZipReader(
    new RandomAccessZipReader(source, artifact.path),
    ZIP_READER_OPTIONS,
  );
  try {
    const entries: Entry[] = [];
    try {
      for await (const { entry, declaredEntries } of zipDirectoryRecords(
        reader,
      )) {
        assertArtifactReadActive(signal);
        // Count before retaining so an oversized directory stops at the budget.
        inventory.add(
          {
            path: zipEntryPath(entry),
            kind: entry.directory ? "directory" : "file",
            size: entry.directory
              ? null
              : zipMemberSize(entry.uncompressedSize),
          },
          declaredEntries,
        );
        for (const note of zipEntryNameLimitations(entry))
          limitations.push(
            `ZIP member ${JSON.stringify(zipEntryPath(entry))}: ${note}`,
          );
        entries.push(entry);
      }
    } catch (cause: unknown) {
      return wrapZipFailure(cause);
    }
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
    return listing.status;
  } finally {
    await reader.close().catch(() => undefined);
  }
};

const inventoryTar = async (
  path: string,
  sha256: string,
  inventory: Inventory,
  limitations: string[],
  signal: AbortSignal | undefined,
): Promise<"complete" | "partial" | "unknown"> => {
  const reader = new TarArtifactReader(path);
  let status: "complete" | "partial" | "unknown" = "unknown";
  let omissions = 0;
  try {
    await reader.prepareContainer(sha256, signal);
    for await (const entry of reader.entries(signal, {
      onCoverage: (coverage) => {
        status = coverage.status;
        limitations.push(...coverage.limitations);
      },
      onOmission: () => {
        omissions += 1;
      },
    })) {
      assertArtifactReadActive(signal);
      if (
        entry.kind !== "file" &&
        entry.kind !== "directory" &&
        entry.kind !== "symlink"
      )
        continue;
      inventory.add(
        {
          path: entry.path,
          kind: entry.kind,
          size: entry.kind === "file" ? entry.declaredSize : null,
        },
        inventory.count + 1,
      );
    }
  } finally {
    await reader.close().catch(() => undefined);
  }
  if (omissions > 0)
    limitations.push(
      `${String(omissions)} tar member(s) of an unsupported kind (hard link, device, FIFO or sparse) were omitted and not read.`,
    );
  return status;
};

/** Inventory one bounded sysdiagnose archive by member name, without reading members. */
export const parseSysdiagnoseBundle = async (
  source: PrefixedByteSource,
  artifact: { path: string; sha256: string; bytes: number },
  input: InspectSysdiagnoseBundleInput,
  signal?: AbortSignal,
): Promise<SysdiagnoseBundle> => {
  if (source.size !== artifact.bytes)
    throw malformedInput(
      SYSDIAGNOSE_BUNDLE_FORMAT,
      "Selected artifact length disagrees with the retained bytes.",
    );
  const zip = hasZipSignature(source.prefix);
  const gzip = hasGzipMagic(source.prefix);
  if (!zip && !gzip && !hasTarHeader(source.prefix))
    throw unrecognizedInput(
      SYSDIAGNOSE_BUNDLE_FORMAT,
      "Selected file is not a ZIP, tar or gzip-compressed tar archive.",
    );
  assertArtifactReadActive(signal);
  const limitations: string[] = [...BASE_LIMITATIONS];
  const inventory = new Inventory(input);
  const status = zip
    ? await inventoryZip(source, artifact, inventory, limitations, signal)
    : await inventoryTar(
        artifact.path,
        artifact.sha256,
        inventory,
        limitations,
        signal,
      );
  return {
    artifact: {
      path: artifact.path,
      sha256: artifact.sha256,
      bytes: artifact.bytes,
    },
    packaging: zip ? "zip" : gzip ? "tar.gz" : "tar",
    bundle_root: sysdiagnoseBundleRoot(inventory.paths),
    entry_count: inventory.count,
    files: inventory.files,
    directories: inventory.directories,
    total_file_bytes: inventory.totalBytes,
    families: SYSDIAGNOSE_FAMILIES.flatMap((family) => {
      const row = inventory.families.get(family);
      return row === undefined ? [] : [{ family, ...row }];
    }),
    entries: inventory.listed,
    entries_truncated: inventory.truncated,
    coverage: { status, entries: inventory.count },
    limitations,
  };
};
