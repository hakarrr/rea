/**
 * Hand-authored CMS signed-data wrapping a provisioning profile payload,
 * independent of the production decoder. Mirrors the shape `openssl cms
 * -sign -nodetach -binary -outform DER` writes for the issue fixture.
 */

const concat = (...parts: Buffer[]): Buffer => Buffer.concat(parts);

const encodeLength = (length: number): Buffer => {
  if (length < 0x80) return Buffer.from([length]);
  if (length <= 0xff) return Buffer.from([0x81, length]);
  if (length <= 0xffff) {
    const bytes = Buffer.alloc(3);
    bytes[0] = 0x82;
    bytes.writeUInt16BE(length, 1);
    return bytes;
  }
  const bytes = Buffer.alloc(4);
  bytes[0] = 0x83;
  bytes.writeUIntBE(length, 1, 3);
  return bytes;
};

const tlv = (tag: number, content: Buffer): Buffer =>
  concat(Buffer.from([tag]), encodeLength(content.length), content);

const seq = (...children: Buffer[]): Buffer => tlv(0x30, concat(...children));
const set = (...children: Buffer[]): Buffer => tlv(0x31, concat(...children));
const integer = (value: number | Buffer): Buffer =>
  tlv(0x02, Buffer.isBuffer(value) ? value : Buffer.from([value]));
const encodeBase128 = (value: number): number[] => {
  if (value < 0x80) return [value];
  const stack: number[] = [];
  let remaining = value;
  while (remaining > 0) {
    stack.push(remaining & 0x7f);
    remaining >>= 7;
  }
  stack.reverse();
  return stack.map((byte, index) =>
    index === stack.length - 1 ? byte : byte | 0x80,
  );
};
const oid = (parts: readonly number[]): Buffer => {
  const encoded: number[] = [40 * parts[0]! + parts[1]!];
  for (const part of parts.slice(2)) encoded.push(...encodeBase128(part));
  return tlv(0x06, Buffer.from(encoded));
};
const utf8 = (value: string): Buffer => tlv(0x0c, Buffer.from(value, "utf8"));
const utc = (value: string): Buffer => tlv(0x17, Buffer.from(value, "ascii"));
const nul = (): Buffer => tlv(0x05, Buffer.alloc(0));
const octet = (value: Buffer): Buffer => tlv(0x04, value);
const bitString = (value: Buffer): Buffer =>
  tlv(0x03, concat(Buffer.from([0]), value));
const context = (number: number, content: Buffer): Buffer =>
  tlv(0xa0 | number, content);

const SHA256_RSA = oid([1, 2, 840, 113549, 1, 1, 11]);
const SHA256 = oid([2, 16, 840, 1, 101, 3, 4, 2, 1]);
const RSA = oid([1, 2, 840, 113549, 1, 1, 1]);
const SIGNED_DATA = oid([1, 2, 840, 113549, 1, 7, 2]);
const DATA = oid([1, 2, 840, 113549, 1, 7, 1]);
const CN = oid([2, 5, 4, 3]);
const OU = oid([2, 5, 4, 11]);

const attribute = (type: Buffer, value: Buffer): Buffer => seq(type, value);
const rdn = (...attributes: Buffer[]): Buffer => set(...attributes);

export interface ProvisioningProfileCmsFixtureOptions {
  /** The profile payload plist bytes. */
  readonly payload: Buffer;
  /** Signer certificate common name and organizational unit. */
  readonly signerCommonName?: string;
  readonly signerOrganizationalUnit?: string;
  /** Validity window, as UTCTime strings. */
  readonly notBefore?: string;
  readonly notAfter?: string;
  /** Omit the attached payload (a detached signature). */
  readonly detached?: boolean;
  /** Extra DeveloperCertificates-style DER blobs in the certificate set. */
  readonly extraCertificates?: readonly Buffer[];
}

const certificate = (
  commonName: string,
  organizationalUnit: string,
  notBefore: string,
  notAfter: string,
): Buffer => {
  const name = seq(
    rdn(attribute(CN, utf8(commonName))),
    rdn(attribute(OU, utf8(organizationalUnit))),
  );
  return seq(
    seq(
      context(0, integer(2)),
      integer(Buffer.from([0x11, 0x22, 0x33, 0x44])),
      seq(SHA256_RSA, nul()),
      name,
      seq(utc(notBefore), utc(notAfter)),
      name,
      seq(seq(RSA, nul()), bitString(Buffer.from("pubkey"))),
      context(
        3,
        seq(seq(oid([2, 5, 29, 14]), octet(Buffer.from([0x04, 0x01, 0xaa])))),
      ),
    ),
    seq(SHA256_RSA, nul()),
    bitString(Buffer.from("signature")),
  );
};

/** A CMS signed-data ContentInfo with the payload attached. */
export const buildProvisioningProfileCms = (
  options: ProvisioningProfileCmsFixtureOptions,
): Buffer => {
  const commonName = options.signerCommonName ?? "REA Fixture Signer";
  const organizationalUnit =
    options.signerOrganizationalUnit ?? "REA Fixture Unit";
  const notBefore = options.notBefore ?? "250101000000Z";
  const notAfter = options.notAfter ?? "300101000000Z";
  const signerCertificate = certificate(
    commonName,
    organizationalUnit,
    notBefore,
    notAfter,
  );
  const signerName = seq(
    rdn(attribute(CN, utf8(commonName))),
    rdn(attribute(OU, utf8(organizationalUnit))),
  );
  const signer = seq(
    integer(1),
    seq(signerName, integer(Buffer.from([0x11, 0x22, 0x33, 0x44]))),
    seq(SHA256, nul()),
    seq(SHA256_RSA, nul()),
    octet(Buffer.from("sig")),
  );
  const signedData = seq(
    integer(1),
    set(seq(SHA256, nul())),
    seq(
      DATA,
      ...(options.detached === true
        ? []
        : [context(0, octet(options.payload))]),
    ),
    context(0, concat(signerCertificate, ...(options.extraCertificates ?? []))),
    set(signer),
  );
  return seq(SIGNED_DATA, context(0, signedData));
};
