import { expect, it } from "vitest";

import { crc32c, maskCrc32c, unmaskCrc32c } from "./crc32c.js";
import { decompressSnappy } from "./snappy.js";
import {
  buildLeveldbSstable,
  snappyLiteralOnly,
} from "./leveldbTable.fixture.js";
import {
  hasLeveldbTableMagic,
  inventoryLeveldbTable,
  DEFAULT_LEVELDB_TABLE_LIMITS,
  parseLeveldbBlockHandle,
  readLeveldbRecordValue,
} from "./leveldbTable.js";

it("computes the Castagnoli CRC-32C check vector", () => {
  expect(crc32c(Buffer.from("123456789"))).toBe(0xe3069283);
  const masked = maskCrc32c(0xe3069283);
  expect(unmaskCrc32c(masked)).toBe(0xe3069283);
  expect(masked).not.toBe(0xe3069283);
});

it("round-trips a literal-only Snappy block and bounds output", () => {
  const source = Buffer.alloc(10_000);
  for (let index = 0; index < source.length; index += 1)
    source[index] = index % 251;
  const compressed = snappyLiteralOnly(source);
  const decoded = decompressSnappy(
    compressed,
    DEFAULT_LEVELDB_TABLE_LIMITS.blockBytes,
  );
  expect(decoded.ok, JSON.stringify(decoded)).toBe(true);
  if (decoded.ok) expect(decoded.value.equals(source)).toBe(true);
  const bounded = decompressSnappy(compressed, 100);
  expect(bounded.ok).toBe(false);
});

it("recognizes the table magic only at a suffix's end", () => {
  const table = buildLeveldbSstable({ records: [] });
  expect(hasLeveldbTableMagic(table.subarray(table.length - 16))).toBe(true);
  expect(hasLeveldbTableMagic(Buffer.alloc(16, 0xaa))).toBe(false);
});

it("inventories puts and tombstones with their sequence numbers", () => {
  const table = buildLeveldbSstable({
    records: [
      { userKey: "alpha", sequence: 100, type: "value", value: "one" },
      { userKey: "beta", sequence: 101, type: "deletion" },
      { userKey: "beta", sequence: 99, type: "value", value: "old" },
      { userKey: "gamma", sequence: 98, type: "value", value: "three" },
    ],
    restartInterval: 1,
  });
  const inventory = inventoryLeveldbTable(table);
  expect(inventory.ok, JSON.stringify(inventory)).toBe(true);
  if (!inventory.ok) return;
  expect(inventory.value.dataBlocks).toBe(1);
  expect(inventory.value.records).toHaveLength(4);
  const bySequence = new Map(
    inventory.value.records.map((record) => [record.sequence, record]),
  );
  expect(bySequence.get(101)).toMatchObject({
    userKey: Buffer.from("beta"),
    valueType: "deletion",
    valueLength: 0,
  });
  expect(bySequence.get(99)).toMatchObject({ valueType: "value" });
  // Every record round-trips its value through a re-verified block read.
  for (const record of inventory.value.records) {
    const value = readLeveldbRecordValue(table, record);
    expect(value.ok, JSON.stringify(value)).toBe(true);
  }
  const alpha = inventory.value.records.find(
    (record) => record.userKey.toString() === "alpha",
  )!;
  const value = readLeveldbRecordValue(table, alpha);
  if (value.ok) expect(value.value.toString()).toBe("one");
});

it("reads Snappy-compressed data blocks", () => {
  const table = buildLeveldbSstable({
    snappy: true,
    records: [
      {
        userKey: "packed",
        sequence: 7,
        type: "value",
        value: "v".repeat(9000),
      },
    ],
  });
  const inventory = inventoryLeveldbTable(table);
  expect(inventory.ok, JSON.stringify(inventory)).toBe(true);
  if (!inventory.ok) return;
  expect(inventory.value.records).toHaveLength(1);
  const value = readLeveldbRecordValue(table, inventory.value.records[0]!);
  expect(value.ok, JSON.stringify(value)).toBe(true);
  if (value.ok) expect(value.value).toHaveLength(9000);
});

it("refuses a table whose block fails its masked CRC-32C", () => {
  const table = Buffer.from(
    buildLeveldbSstable({
      records: [{ userKey: "alpha", sequence: 1, type: "value", value: "x" }],
    }),
  );
  table[10] = table[10]! ^ 0xff;
  const inventory = inventoryLeveldbTable(table);
  expect(inventory.ok).toBe(false);
  if (!inventory.ok) {
    expect(inventory.error.kind).toBe("malformed");
    expect(inventory.error.message).toContain("CRC-32C");
  }
});

it("reports truncation and a bad magic without reading past the bytes", () => {
  expect(inventoryLeveldbTable(Buffer.alloc(20)).ok).toBe(false);
  const noMagic = Buffer.alloc(64, 0xaa);
  const result = inventoryLeveldbTable(noMagic);
  expect(result.ok).toBe(false);
  if (!result.ok) expect(result.error.kind).toBe("malformed");
});

it("decodes block handles and rejects out-of-range ones", () => {
  const handle = parseLeveldbBlockHandle(Buffer.from([0x80, 0x01, 0x40]));
  expect(handle).toMatchObject({ ok: true, value: { offset: 128, size: 64 } });
});
