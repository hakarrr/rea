import { createHash } from "node:crypto";

import { Uint8ArrayWriter, ZipWriter } from "@zip.js/zip.js";

import { addText } from "../domain/zip/zipTextMember.fixture.js";

export const WHEEL_METADATA = [
  "Metadata-Version: 2.1",
  "Name: demo-pkg",
  "Version: 1.2.3",
  "Summary: A demo",
  "Requires-Python: >=3.9",
  "Requires-Dist: requests (>=2)",
  "Requires-Dist: pytest ; extra == 'test'",
  "Provides-Extra: test",
  "",
  "Long body text.",
  "",
].join("\n");

export const WHEEL_FILE = [
  "Wheel-Version: 1.0",
  "Generator: bdist_wheel (0.42.0)",
  "Root-Is-Purelib: false",
  "Tag: cp311-cp311-manylinux_2_17_x86_64",
  "Tag: cp311-cp311-musllinux_1_1_x86_64",
  "",
].join("\n");

export const WHEEL_ENTRY_POINTS = [
  "[console_scripts]",
  "demo = demo.cli:main",
  "",
  "[gui_scripts]",
  "demo-gui = demo.gui:main",
  "",
].join("\n");

export const sha256Record = (text: string | Uint8Array): string =>
  `sha256=${createHash("sha256").update(text).digest("base64url")}`;

export interface WheelFixtureOptions {
  /** Replace a member's RECORD row hash with this value. */
  readonly badHash?: string;
  /** Extra RECORD lines appended verbatim. */
  readonly extraRecord?: readonly string[];
  /** Extra archive members absent from RECORD. */
  readonly unlisted?: Readonly<Record<string, string>>;
  /** Drop RECORD rows for these paths. */
  readonly dropRows?: readonly string[];
  /** Override RECORD size column for a path. */
  readonly sizes?: Readonly<Record<string, number>>;
  /** Members to write beyond the defaults; they are listed in RECORD. */
  readonly extraMembers?: Readonly<Record<string, string>>;
  readonly omitRecord?: boolean;
  readonly omitMetadata?: boolean;
  /** Additional root dist-info directory to make the wheel ambiguous. */
  readonly secondDistInfo?: boolean;
}

/** Build an inert, valid wheel ZIP; options damage exactly one aspect. */
export const pythonWheelFixture = async (
  options: WheelFixtureOptions = {},
): Promise<Uint8Array> => {
  const dist = "demo_pkg-1.2.3.dist-info";
  const members: Record<string, string> = {
    "demo/__init__.py": "VERSION = '1.2.3'\n",
    "demo/cli.py": "def main():\n    return 0\n",
    "demo/_speed.cpython-311-x86_64-linux-gnu.so": "ELF-not-really",
    "demo_pkg-1.2.3.data/scripts/demo-run": "#!python\n",
    [`${dist}/WHEEL`]: WHEEL_FILE,
    [`${dist}/entry_points.txt`]: WHEEL_ENTRY_POINTS,
    ...(options.omitMetadata ? {} : { [`${dist}/METADATA`]: WHEEL_METADATA }),
    ...options.extraMembers,
  };
  const rows = Object.entries(members)
    .filter(([name]) => !options.dropRows?.includes(name))
    .map(([name, text]) => {
      const hash =
        options.badHash !== undefined && name === "demo/cli.py"
          ? options.badHash
          : sha256Record(text);
      const size = options.sizes?.[name] ?? Buffer.byteLength(text);
      return `${name},${hash},${String(size)}`;
    });
  rows.push(`${dist}/RECORD,,`, ...(options.extraRecord ?? []));
  const writer = new ZipWriter(new Uint8ArrayWriter());
  for (const [name, text] of Object.entries(members))
    await addText(writer, name, text);
  for (const [name, text] of Object.entries(options.unlisted ?? {}))
    await addText(writer, name, text);
  if (options.secondDistInfo)
    await addText(writer, "other-1.0.dist-info/METADATA", "Name: other\n");
  if (!options.omitRecord)
    await addText(writer, `${dist}/RECORD`, `${rows.join("\n")}\n`);
  return writer.close();
};
