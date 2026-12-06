/**
 * CRC-32C (Castagnoli, reflected polynomial 0x82f63b78) as LevelDB stamps it
 * on WAL frames and table block trailers, plus the mask LevelDB applies so a
 * stored checksum never collides with its own constant bytes
 * (leveldb util/crc32c.h: kMaskDelta).
 */
const table = (() => {
  const entries = new Uint32Array(256);
  for (let index = 0; index < 256; index += 1) {
    let value = index;
    for (let bit = 0; bit < 8; bit += 1)
      value = (value & 1) !== 0 ? 0x82f63b78 ^ (value >>> 1) : value >>> 1;
    entries[index] = value >>> 0;
  }
  return entries;
})();

const MASK_DELTA = 0xa282ead8;

/** Incremental CRC-32C over counted bytes. */
export class Crc32c {
  #crc = 0xffffffff;

  write(chunk: Uint8Array): void {
    for (const byte of chunk)
      this.#crc = (table[(this.#crc ^ byte) & 0xff]! ^ (this.#crc >>> 8)) >>> 0;
  }

  digest(): number {
    return (this.#crc ^ 0xffffffff) >>> 0;
  }
}

/** CRC-32C of one byte sequence. */
export const crc32c = (bytes: Uint8Array): number => {
  const crc = new Crc32c();
  crc.write(bytes);
  return crc.digest();
};

/** The value LevelDB stores for a checksum (leveldb util/crc32c.h Mask). */
export const maskCrc32c = (crc: number): number =>
  ((((crc >>> 15) | (crc << 17)) >>> 0) + MASK_DELTA) >>> 0;

/** The checksum a stored masked value covers (leveldb util/crc32c.h Unmask). */
export const unmaskCrc32c = (masked: number): number => {
  const rotated = (masked - MASK_DELTA) >>> 0;
  return ((rotated >>> 17) | (rotated << 15)) >>> 0;
};
