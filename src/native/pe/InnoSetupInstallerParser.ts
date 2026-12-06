import {
  formatInnoVersion,
  INNO_LOADER_RESOURCE_ID,
  INNO_SETUP_FORMAT,
  INNO_SETUP_INSTALLER_LIMITATIONS,
  readInnoHeaderBlock,
  readInnoLoaderPointer,
  readInnoLoaderTable,
  readInnoSetupVersion,
  type InnoLoaderTable,
  type InnoSetupInstaller,
} from "../../domain/native/innoSetupInstaller.js";
import { readPeImage } from "../../domain/native/peImage.js";
import { MAX_INSPECT_PE_DIRECTORY_ENTRIES } from "../../domain/native/peResources.js";
import {
  malformedInput,
  ParseFailureError,
  unrecognizedInput,
} from "../../domain/parseFailure.js";
import { locatePeResourcePayloads } from "../../domain/pe/peResourceLayout.js";

const RT_RCDATA = 10;

const locateTable = async (
  bytes: Buffer,
): Promise<{ offset: number; location: InnoLoaderTable["location"] }> => {
  let payloads: Awaited<ReturnType<typeof locatePeResourcePayloads>>;
  try {
    payloads = await locatePeResourcePayloads(
      bytes,
      bytes.length,
      async (offset, length) =>
        offset < 0 || length > bytes.length - offset
          ? undefined
          : bytes.subarray(offset, offset + length),
      RT_RCDATA,
      INNO_LOADER_RESOURCE_ID,
      MAX_INSPECT_PE_DIRECTORY_ENTRIES,
    );
  } catch (cause) {
    if (cause instanceof ParseFailureError && cause.failure.kind === "limit")
      throw malformedInput(
        INNO_SETUP_FORMAT,
        `The PE resource directory exceeds ${String(MAX_INSPECT_PE_DIRECTORY_ENTRIES)} entries`,
      );
    throw cause;
  }
  const [resource] = payloads;
  if (resource !== undefined)
    return { offset: resource.offset, location: "pe_resource" };
  const pointer = readInnoLoaderPointer(bytes);
  if (pointer !== undefined)
    return { offset: pointer, location: "header_pointer" };
  throw unrecognizedInput(
    INNO_SETUP_FORMAT,
    "The PE image has neither an RCDATA 11111 loader resource nor an Inno loader pointer at 0x30",
  );
};

/**
 * Find the Inno Setup loader offset table, then read the setup header version
 * string and the framing of the header block. Nothing is decompressed.
 */
export const parseInnoSetupInstaller = async (
  bytes: Buffer,
  artifact: InnoSetupInstaller["artifact"],
): Promise<InnoSetupInstaller> => {
  const image = readPeImage(bytes, "headers");
  const { offset, location } = await locateTable(bytes);
  const table = readInnoLoaderTable(bytes, offset, location);
  const version = readInnoSetupVersion(bytes, table.header_offset);
  const block = readInnoHeaderBlock(
    bytes,
    table.header_offset + version.length,
    version.version,
  );
  return {
    artifact,
    format: image.bits === 64 ? "pe32-plus" : "pe32",
    machine: image.pe_machine,
    loader: { ...table, since: formatInnoVersion(table.since) },
    setup: {
      version_string: version.string,
      legacy_version_string: version.legacy,
      version: formatInnoVersion(version.version),
      unicode: version.unicode,
      isx: version.isx,
    },
    header_block: block,
    header_anomalies: [...image.pe_header_anomalies],
    limitations: [...INNO_SETUP_INSTALLER_LIMITATIONS],
  };
};
