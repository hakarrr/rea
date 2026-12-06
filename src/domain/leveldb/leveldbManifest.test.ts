import { expect, it } from "vitest";

import {
  buildLeveldbManifest,
  versionEditBytes,
} from "./leveldbManifest.fixture.js";
import {
  DEFAULT_LEVELDB_MANIFEST_LIMITS,
  hasLeveldbManifestFrame,
  parseLeveldbVersionEdit,
  readLeveldbManifest,
} from "./leveldbManifest.js";
import { buildLeveldbLog } from "./leveldbLog.fixture.js";

const SNAPSHOT: Parameters<typeof buildLeveldbManifest>[0]["edits"] = [
  {
    comparator: "leveldb.BytewiseComparator",
    logNumber: 9,
    nextFileNumber: 11,
    lastSequence: 104,
  },
  {
    newFiles: [
      {
        level: 0,
        fileNumber: 5,
        fileSize: 42_100,
        smallestKey: "alpha",
        largestKey: "omega",
      },
    ],
    deletedFiles: [{ level: 1, fileNumber: 3 }],
  },
];

it("decodes every VersionEdit tag and folds the live state", () => {
  const read = readLeveldbManifest(buildLeveldbManifest({ edits: SNAPSHOT }));
  expect(read.ok).toBe(true);
  if (!read.ok) return;
  expect(read.value).toMatchObject({
    corruptEdits: 0,
    droppedBlocks: 0,
    comparator: "leveldb.BytewiseComparator",
    logNumber: 9,
    nextFileNumber: 11,
    lastSequence: 104,
    prevLogNumber: null,
  });
  expect(read.value.edits).toHaveLength(2);
  const added = read.value.edits[1]?.newFiles[0];
  expect(added).toMatchObject({ level: 0, fileNumber: 5, fileSize: 42_100 });
  expect(added?.smallestKey.toString("utf8")).toBe("alpha");
  // File 3 was deleted from level 1; file 5 is live on level 0.
  expect(
    read.value.liveFiles.map((file) => [file.level, file.fileNumber]),
  ).toEqual([[0, 5]]);
});

it("decodes compact pointers and a previous log number", () => {
  const edit = parseLeveldbVersionEdit(
    versionEditBytes({
      prevLogNumber: 4,
      compactPointers: [{ level: 2, key: "middle" }],
    }),
    0,
  );
  expect(edit).toMatchObject({
    prevLogNumber: 4,
    compactPointers: [{ level: 2 }],
  });
  expect(edit?.compactPointers[0]?.internalKey.toString("utf8")).toBe("middle");
});

it("reports a corrupt frame as a dropped block and keeps earlier edits", () => {
  const read = readLeveldbManifest(
    buildLeveldbManifest({ edits: SNAPSHOT, corruptLastCrc: true }),
  );
  expect(read.ok).toBe(true);
  if (!read.ok) return;
  expect(read.value.droppedBlocks).toBe(1);
  expect(read.value.edits).toHaveLength(1);
  expect(read.value.lastSequence).toBe(104);
});

it("refuses a manifest over the edit-count admission", () => {
  const read = readLeveldbManifest(buildLeveldbManifest({ edits: SNAPSHOT }), {
    ...DEFAULT_LEVELDB_MANIFEST_LIMITS,
    editCount: 1,
  });
  expect(read).toMatchObject({
    ok: false,
    error: {
      kind: "limit",
      readerLimit: {
        parameter: "artifact_limits.leveldb_manifest.edit_count",
      },
    },
  });
});

it("recognizes a manifest by its first frame, not a WAL", () => {
  const manifest = buildLeveldbManifest({ edits: SNAPSHOT });
  expect(hasLeveldbManifestFrame(manifest)).toBe(true);
  const wal = buildLeveldbLog({
    batches: [{ sequence: 1, records: [{ userKey: "a", value: "b" }] }],
  });
  expect(hasLeveldbManifestFrame(wal)).toBe(false);
});
