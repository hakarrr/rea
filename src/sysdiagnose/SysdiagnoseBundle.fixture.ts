import { Uint8ArrayWriter, ZipWriter } from "@zip.js/zip.js";

import { addText } from "../domain/zip/zipTextMember.fixture.js";

const ROOT = "sysdiagnose_2026.01.02_10-00-00-0800_iPhone-OS_iPhone_23A";

/** Member name to text; contents are placeholders because members are never read. */
export const SYSDIAGNOSE_MEMBERS: Readonly<Record<string, string>> = {
  [`${ROOT}/system_logs.logarchive/Info.plist`]: "plist",
  [`${ROOT}/system_logs.logarchive/Persist/0000.tracev3`]: "trace",
  [`${ROOT}/crashes_and_spins/app.ips`]: "{}",
  [`${ROOT}/crashes_and_spins/hang.spin`]: "spin",
  [`${ROOT}/ps.txt`]: "ps",
  [`${ROOT}/netstat.txt`]: "net",
  [`${ROOT}/nested.zip`]: "PK-not-opened",
  [`${ROOT}/README.txt`]: "readme",
};

export const SYSDIAGNOSE_ROOT = ROOT;

export const sysdiagnoseZipFixture = async (
  members: Readonly<Record<string, string>> = SYSDIAGNOSE_MEMBERS,
): Promise<Uint8Array> => {
  const writer = new ZipWriter(new Uint8ArrayWriter());
  for (const [name, text] of Object.entries(members))
    await addText(writer, name, text);
  return writer.close();
};
