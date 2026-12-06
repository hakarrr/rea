import { z } from "zod";

import { coverageStatusSchema } from "../coverage.js";
import { digestSchema } from "../digests.js";
import { absoluteLocalPathStringSchema } from "../localPath.js";
import {
  parameterBudgetLimitFor,
  parameterBudgetSchema,
} from "../parameterBudget.js";

/** Format identity for typed Python wheel parse failures. */
export const PYTHON_WHEEL_FORMAT = "python-wheel";

const uint = z.number().int().min(0).max(0xffffffff);

/** Hard ceiling on the caller-selected input read budget. */
export const MAX_INSPECT_PYTHON_WHEEL_FILE_BYTES = 536870912;
/** Hard ceiling on ZIP members inventoried in one wheel. */
export const MAX_INSPECT_PYTHON_WHEEL_ENTRIES = 65536;
/** Hard ceiling on decoded bytes of each metadata member. */
export const MAX_INSPECT_PYTHON_WHEEL_METADATA_BYTES = 16 * 1024 * 1024;
/** Hard ceiling on the decoded bytes hashed to check RECORD. */
export const MAX_INSPECT_PYTHON_WHEEL_HASH_BYTES = 536870912;

/** Each per-call budget's schema bounds and omitted value. */
export const PYTHON_WHEEL_BUDGETS = {
  max_file_bytes: {
    unit: "bytes",
    minimum: 16,
    maximum: MAX_INSPECT_PYTHON_WHEEL_FILE_BYTES,
    default_value: 256 * 1024 * 1024,
  },
  max_entries: {
    unit: "count",
    minimum: 1,
    maximum: MAX_INSPECT_PYTHON_WHEEL_ENTRIES,
    default_value: 4096,
  },
  max_metadata_bytes: {
    unit: "bytes",
    minimum: 1,
    maximum: MAX_INSPECT_PYTHON_WHEEL_METADATA_BYTES,
    default_value: 1024 * 1024,
  },
  max_hash_bytes: {
    unit: "bytes",
    minimum: 1,
    maximum: MAX_INSPECT_PYTHON_WHEEL_HASH_BYTES,
    default_value: 64 * 1024 * 1024,
  },
} as const;
export type PythonWheelBudget = keyof typeof PYTHON_WHEEL_BUDGETS;

/** The per-call control that stopped a wheel read, from the schema's bounds. */
export const pythonWheelBudgetLimit =
  parameterBudgetLimitFor<PythonWheelBudget>(PYTHON_WHEEL_BUDGETS);

/** RECORD digest algorithms this reader recomputes. */
export const PYTHON_WHEEL_HASH_ALGORITHMS = [
  "sha256",
  "sha384",
  "sha512",
] as const;

export const PYTHON_WHEEL_CONTENT_KINDS = [
  "python_module",
  "bytecode",
  "native_extension",
  "dist_info",
  "data",
  "other",
] as const;
export type PythonWheelContentKind =
  (typeof PYTHON_WHEEL_CONTENT_KINDS)[number];

/** A ZIP member name that is absolute, escapes its root, or is not a portable path. */
export const isUnsafeWheelPath = (name: string): boolean =>
  name.startsWith("/") ||
  name.includes("\\") ||
  name.includes("\0") ||
  /^[A-Za-z]:/u.test(name) ||
  name.split("/").includes("..");

/** Kind of one archive file from its path; dist-info and data folders win over the extension. */
export const pythonWheelContentKind = (
  name: string,
): PythonWheelContentKind => {
  const head = name.split("/")[0] ?? "";
  if (name.includes("/") && head.endsWith(".dist-info")) return "dist_info";
  if (name.includes("/") && head.endsWith(".data")) return "data";
  const lower = name.toLowerCase();
  if (lower.endsWith(".py")) return "python_module";
  if (lower.endsWith(".pyc")) return "bytecode";
  if (/\.(?:so(?:\.\d+)*|pyd|dylib|dll)$/u.test(lower))
    return "native_extension";
  return "other";
};

/** RFC 822 style headers up to the first blank line; names are lower-cased, repeats kept in order. */
export const parseWheelHeaders = (text: string): Map<string, string[]> => {
  const headers = new Map<string, string[]>();
  let last: string[] | undefined;
  for (const line of text.split(/\r?\n/u)) {
    if (line === "") break;
    if (/^[ \t]/u.test(line)) {
      if (last !== undefined && last.length > 0)
        last[last.length - 1] += `\n${line.trim()}`;
      continue;
    }
    const colon = line.indexOf(":");
    if (colon <= 0) {
      last = undefined;
      continue;
    }
    const key = line.slice(0, colon).trim().toLowerCase();
    const values = headers.get(key) ?? [];
    values.push(line.slice(colon + 1).trim());
    headers.set(key, values);
    last = values;
  }
  return headers;
};

const first = (headers: Map<string, string[]>, key: string): string | null => {
  const value = headers.get(key)?.[0];
  return value === undefined || value === "" ? null : value;
};

const all = (headers: Map<string, string[]>, key: string): string[] =>
  (headers.get(key) ?? []).filter((value) => value !== "");

/** The wheel-level facts METADATA declares. */
export const wheelMetadata = (text: string) => {
  const headers = parseWheelHeaders(text);
  return {
    metadata_version: first(headers, "metadata-version"),
    name: first(headers, "name"),
    version: first(headers, "version"),
    summary: first(headers, "summary"),
    requires_python: first(headers, "requires-python"),
    license: first(headers, "license"),
    license_expression: first(headers, "license-expression"),
    requires_dist: all(headers, "requires-dist"),
    provides_extra: all(headers, "provides-extra"),
  };
};

/** The compatibility facts the WHEEL file declares; tags keep their dotted compressed sets. */
export const wheelFile = (text: string) => {
  const headers = parseWheelHeaders(text);
  const purelib = first(headers, "root-is-purelib")?.toLowerCase();
  return {
    wheel_version: first(headers, "wheel-version"),
    generator: first(headers, "generator"),
    root_is_purelib:
      purelib === "true" ? true : purelib === "false" ? false : null,
    build: first(headers, "build"),
    tags: all(headers, "tag").map((raw) => {
      const [python, abi, platform, ...rest] = raw.split("-");
      return rest.length === 0 &&
        python !== undefined &&
        abi !== undefined &&
        platform !== undefined
        ? { raw, python, abi, platform }
        : { raw, python: null, abi: null, platform: null };
    }),
  };
};

/** `[group]` sections of entry_points.txt as group, name and value triples. */
export const wheelEntryPoints = (
  text: string,
): { group: string; name: string; value: string }[] => {
  const points: { group: string; name: string; value: string }[] = [];
  let group: string | undefined;
  for (const raw of text.split(/\r?\n/u)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#") || line.startsWith(";")) continue;
    const section = /^\[(.+)\]$/u.exec(line);
    if (section !== null) {
      group = section[1]?.trim();
      continue;
    }
    if (group === undefined) continue;
    const equals = line.indexOf("=");
    if (equals <= 0) continue;
    points.push({
      group,
      name: line.slice(0, equals).trim(),
      value: line.slice(equals + 1).trim(),
    });
  }
  return points;
};

/** One RECORD row; `size` and `digest` are null when the column is empty or not a valid value. */
export interface WheelRecordRow {
  readonly path: string;
  readonly algorithm: string | null;
  readonly digest: string | null;
  readonly size: number | null;
  readonly valid: boolean;
}

const csvRows = (text: string): string[][] => {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  let touched = false;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (quoted) {
      if (char === '"' && text[index + 1] === '"') {
        field += '"';
        index += 1;
      } else if (char === '"') quoted = false;
      else field += char;
      continue;
    }
    if (char === '"') {
      quoted = true;
      touched = true;
    } else if (char === ",") {
      row.push(field);
      field = "";
      touched = true;
    } else if (char === "\n" || char === "\r") {
      if (char === "\r" && text[index + 1] === "\n") index += 1;
      if (touched || field !== "") {
        row.push(field);
        rows.push(row);
      }
      row = [];
      field = "";
      touched = false;
    } else {
      field += char;
      touched = true;
    }
  }
  if (touched || field !== "") {
    row.push(field);
    rows.push(row);
  }
  return rows;
};

/** Parse RECORD into rows; a row that is not path,hash,size is kept with `valid` false. */
export const wheelRecordRows = (text: string): WheelRecordRow[] =>
  csvRows(text).map((columns) => {
    const [path = "", hash = "", size = ""] = columns;
    if (columns.length !== 3 || path === "")
      return { path, algorithm: null, digest: null, size: null, valid: false };
    const equals = hash.indexOf("=");
    const algorithm = equals > 0 ? hash.slice(0, equals).toLowerCase() : null;
    const digest = equals > 0 ? hash.slice(equals + 1) : null;
    const sized = /^\d+$/u.test(size) ? Number(size) : null;
    const valid =
      (hash === "" || algorithm !== null) && (size === "" || sized !== null);
    return { path, algorithm, digest, size: sized, valid };
  });

/** Complete bounded inspection of one Python wheel ZIP. */
export const inspectPythonWheelInputSchema = z.strictObject({
  path: absoluteLocalPathStringSchema.describe(
    "Absolute filesystem path to a Python wheel (.whl)",
  ),
  max_file_bytes: parameterBudgetSchema(
    PYTHON_WHEEL_BUDGETS.max_file_bytes,
  ).describe(
    `Maximum stable artifact bytes to read (default ${String(PYTHON_WHEEL_BUDGETS.max_file_bytes.default_value)})`,
  ),
  max_entries: parameterBudgetSchema(PYTHON_WHEEL_BUDGETS.max_entries).describe(
    "Maximum ZIP entries to inventory; exceeding the budget fails without partial success",
  ),
  max_metadata_bytes: parameterBudgetSchema(
    PYTHON_WHEEL_BUDGETS.max_metadata_bytes,
  ).describe(
    "Maximum expanded bytes to decode for each of METADATA, WHEEL, entry_points.txt and RECORD; exceeding the budget fails without partial success",
  ),
  max_hash_bytes: parameterBudgetSchema(
    PYTHON_WHEEL_BUDGETS.max_hash_bytes,
  ).describe(
    "Maximum total expanded bytes to hash when checking RECORD digests; members past the budget stay unverified",
  ),
});
export type InspectPythonWheelInput = z.infer<
  typeof inspectPythonWheelInputSchema
>;

const nullableText = z.string().min(1).nullable();

export const PYTHON_WHEEL_FINDING_KINDS = [
  "malformed_row",
  "duplicate_record_path",
  "missing_from_archive",
  "unlisted_in_archive",
  "duplicate_archive_path",
  "unsafe_path",
  "size_mismatch",
  "hash_mismatch",
  "no_hash",
  "unsupported_hash_algorithm",
  "hash_not_checked",
] as const;

/** Observed wheel identity, tags, entry points, inventory and RECORD reconciliation; unknowns stay null. */
export const pythonWheelSchema = z.strictObject({
  artifact: z.strictObject({
    path: z.string().min(1),
    sha256: digestSchema,
    bytes: uint,
  }),
  dist_info: nullableText,
  metadata: z
    .strictObject({
      metadata_version: nullableText,
      name: nullableText,
      version: nullableText,
      summary: nullableText,
      requires_python: nullableText,
      license: nullableText,
      license_expression: nullableText,
      requires_dist: z.array(z.string().min(1)),
      provides_extra: z.array(z.string().min(1)),
    })
    .nullable(),
  wheel: z
    .strictObject({
      wheel_version: nullableText,
      generator: nullableText,
      root_is_purelib: z.boolean().nullable(),
      build: nullableText,
      tags: z.array(
        z.strictObject({
          raw: z.string().min(1),
          python: nullableText,
          abi: nullableText,
          platform: nullableText,
        }),
      ),
    })
    .nullable(),
  entry_points: z.array(
    z.strictObject({
      group: z.string().min(1),
      name: z.string(),
      value: z.string(),
    }),
  ),
  contents: z.array(
    z.strictObject({
      path: z.string().min(1),
      uncompressed_size: z.number().int().nonnegative().nullable(),
      compressed_size: z.number().int().nonnegative().nullable(),
      kind: z.enum(PYTHON_WHEEL_CONTENT_KINDS),
      encrypted: z.boolean(),
    }),
  ),
  record: z
    .strictObject({
      rows: uint,
      verified: uint,
      mismatched: uint,
      unverified: uint,
      findings: z.array(
        z.strictObject({
          kind: z.enum(PYTHON_WHEEL_FINDING_KINDS),
          path: z.string(),
          detail: nullableText,
        }),
      ),
      findings_truncated: z.boolean(),
    })
    .nullable(),
  coverage: z.strictObject({
    status: coverageStatusSchema,
    entries: uint,
    examined_metadata_bytes: uint,
    hashed_bytes: uint,
  }),
  limitations: z.array(z.string().min(1)).min(1),
});

export type PythonWheel = z.infer<typeof pythonWheelSchema>;
