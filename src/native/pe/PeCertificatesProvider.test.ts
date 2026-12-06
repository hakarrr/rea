import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";
import { createTestTempDirectory } from "../../../tests/fixtures/temporaryDirectory.js";
import { repeatedCertificateSignedData } from "../../../tests/fixtures/peCertificateAllowance.js";
import {
  indefinite,
  tlv,
  signedDataBlock,
  signerInfo,
  LEAF_CERTIFICATE,
} from "../../../tests/fixtures/apkSignature/v1SignatureBlock.js";
import { inspectPeCertificatesInputSchema } from "../../domain/native/peCertificates.js";
import {
  AnalysisTargetFailureError,
  AnalysisResourceConstraintError,
} from "../../domain/analysisErrorCore.js";
import { peCertificateFixture } from "./PeCertificates.fixture.js";
import { PeCertificatesProvider } from "./PeCertificatesProvider.js";

const encapsulated = (depth: number): Buffer => {
  let content = tlv(0x04, Uint8Array.of(1));
  for (let level = 0; level < depth; level += 1)
    content = indefinite(0x24, content);
  return Buffer.from(
    signedDataBlock({
      certificates: [LEAF_CERTIFICATE],
      signerInfos: [signerInfo({ names: LEAF_CERTIFICATE })],
      encapsulatedContent: content,
    }),
  );
};

const writePe = async (payload: Buffer): Promise<string> => {
  const path = join(
    await createTestTempDirectory("rea-pe-decoder-budget-"),
    "inert.exe",
  );
  await writeFile(path, peCertificateFixture(false, payload));
  return path;
};

const inspect = async (payload: Buffer) => {
  const path = join(
    await createTestTempDirectory("rea-pe-decoder-allowance-"),
    "inert.exe",
  );
  await writeFile(path, peCertificateFixture(false, payload));
  const provider = new PeCertificatesProvider();
  try {
    return await provider.inspect(
      inspectPeCertificatesInputSchema.parse({ path }),
    );
  } finally {
    await provider.close();
  }
};

it.each([
  {
    name: "depth",
    payload: () => encapsulated(72),
    limits: { max_asn1_depth: 64 },
    ceiling: { limit: 64, unit: "nesting levels per PKCS#7 payload" },
  },
])(
  "reports the fixed $name allowance with its own resource and recovery",
  async ({ payload, limits, ceiling }) => {
    const result = await inspect(payload());
    expect(result.ok).toBe(false);
    if (result.ok) throw new Error("Expected decoder refusal");
    expect(result.error).toBeInstanceOf(AnalysisResourceConstraintError);
    if (!(result.error instanceof AnalysisResourceConstraintError))
      throw result.error;
    expect(result.error.reportedLimits).toEqual(limits);
    expect(result.error.retryable).toBe(false);
    expect(result.error.fixedAllowance).toMatchObject({
      kind: "parser",
      ...ceiling,
    });
  },
);

it.each([
  {
    name: "max_asn1_values",
    payload: () => repeatedCertificateSignedData(600),
    // The repeated-certificate payload also exceeds the text default.
    raised: { max_asn1_values: 1_048_576, max_decoded_text_bytes: 16_777_216 },
    default: 16_384,
  },
  {
    name: "max_decoded_text_bytes",
    payload: () => repeatedCertificateSignedData(350),
    raised: { max_decoded_text_bytes: 16_777_216 },
    default: 65_536,
  },
])(
  "refuses past the default $name budget and succeeds once it is raised",
  async ({ name, payload, raised, default: limit }) => {
    const path = await writePe(payload());
    const provider = new PeCertificatesProvider();
    try {
      const refused = await provider.inspect(
        inspectPeCertificatesInputSchema.parse({ path }),
      );
      expect(refused.ok).toBe(false);
      if (refused.ok) throw new Error("Expected budget refusal");
      expect(refused.error).toBeInstanceOf(AnalysisResourceConstraintError);
      if (!(refused.error instanceof AnalysisResourceConstraintError))
        throw refused.error;
      expect(refused.error.reportedLimits).toEqual({ [name]: limit });
      expect(refused.error.limit).toMatchObject({
        parameter: name,
        effective_value: limit,
      });
      expect(refused.error.limit?.required_value).toBeUndefined();
      const accepted = await provider.inspect(
        inspectPeCertificatesInputSchema.parse({ path, ...raised }),
      );
      expect(accepted.ok).toBe(true);
    } finally {
      await provider.close();
    }
  },
);

it("accepts shallower valid BER and refuses malformed BER as a malformed target", async () => {
  expect((await inspect(encapsulated(1))).ok).toBe(true);
  const malformed = await inspect(Buffer.from([0x30, 0x03, 0x05]));
  expect(malformed.ok).toBe(false);
  if (malformed.ok) throw new Error("Expected malformed target refusal");
  expect(malformed.error).toBeInstanceOf(AnalysisTargetFailureError);
  expect(malformed.error).toMatchObject({
    failure: { kind: "malformed", format: "pe-certificate-table" },
  });
});

it.each([
  {
    name: "bytes",
    content: Buffer.from([0x2a, ...Array<number>(256).fill(0)]),
    limits: { max_oid_bytes: 256 },
    ceiling: { limit: 256, unit: "bytes per OID" },
  },
  {
    name: "arc bytes",
    content: Buffer.from([0x2a, 0x81, ...Array<number>(31).fill(0x80), 0]),
    limits: { max_oid_arc_bytes: 32 },
    ceiling: { limit: 32, unit: "bytes per base-128 arc" },
  },
])(
  "preserves the canonical OID $name allowance in a valid CMS algorithm",
  async ({ content, limits, ceiling }) => {
    const algorithm = tlv(0x06, content);
    const result = await inspect(
      Buffer.from(
        signedDataBlock({
          certificates: [LEAF_CERTIFICATE],
          signerInfos: [
            signerInfo({
              names: LEAF_CERTIFICATE,
              digestAlgorithmOid: algorithm,
            }),
          ],
          digestAlgorithmOid: algorithm,
        }),
      ),
    );
    expect(result.ok).toBe(false);
    if (result.ok) throw new Error("Expected OID allowance refusal");
    expect(result.error).toBeInstanceOf(AnalysisResourceConstraintError);
    if (!(result.error instanceof AnalysisResourceConstraintError))
      throw result.error;
    expect(result.error.reportedLimits).toEqual(limits);
    expect(result.error.retryable).toBe(false);
    expect(result.error.fixedAllowance?.name).toContain("OBJECT IDENTIFIER");
    expect(result.error.fixedAllowance).toMatchObject(ceiling);
  },
);
