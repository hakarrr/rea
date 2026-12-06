const COMMON = 20;
const DESCRIPTOR = 0x276;

export interface InstallShieldFixtureOptions {
  readonly version?: number;
  readonly directories?: number;
  readonly files?: number;
  readonly groups?: number;
  readonly components?: number;
  readonly descriptorSize?: number;
  readonly sizeRepeat?: number;
  readonly signature?: number;
  /** Bytes of padding between the common header and the descriptor. */
  readonly padding?: number;
}

/** A common header, a cabinet descriptor and a zeroed file table. */
export const installShieldHeaderFile = (
  options: InstallShieldFixtureOptions = {},
): Buffer => {
  const directories = options.directories ?? 2;
  const files = options.files ?? 5;
  const table = (directories + files) * 4;
  const padding = options.padding ?? 0;
  const at = COMMON + padding;
  const bytes = Buffer.alloc(at + DESCRIPTOR + table);
  bytes.writeUInt32LE(options.signature ?? 0x28635349, 0);
  bytes.writeUInt32LE((options.version ?? 0x01005000) >>> 0, 4);
  bytes.writeUInt32LE(1, 8);
  bytes.writeUInt32LE(at, 12);
  bytes.writeUInt32LE(options.descriptorSize ?? DESCRIPTOR + table, 16);
  bytes.writeUInt32LE(DESCRIPTOR, at + 0xc);
  bytes.writeUInt32LE(table, at + 0x14);
  bytes.writeUInt32LE(options.sizeRepeat ?? table, at + 0x18);
  bytes.writeUInt32LE(directories, at + 0x1c);
  bytes.writeUInt32LE(files, at + 0x28);
  bytes.writeUInt32LE(DESCRIPTOR, at + 0x2c);
  for (let index = 0; index < (options.groups ?? 3); index += 1)
    bytes.writeUInt32LE(0x1000 + index, at + 0x3e + index * 4);
  for (let index = 0; index < (options.components ?? 4); index += 1)
    bytes.writeUInt32LE(0x2000 + index, at + 0x15a + index * 4);
  return bytes;
};
