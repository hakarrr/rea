import { err, ok, type Result } from "../result.js";
import type { RegionDecodeFailure } from "../firmware/regionDecoder.js";

/**
 * Snappy raw block decompression (format.md section 2), the only compression
 * LevelDB table blocks use besides none. Output is bounded by the caller's
 * allowance; the encoded input is already a bounded block.
 */

const malformed = (message: string): RegionDecodeFailure => ({
  kind: "malformed",
  message,
});

/** Decompress one Snappy block, refusing output past `maximumBytes`. */
export const decompressSnappy = (
  input: Uint8Array,
  maximumBytes: number,
): Result<Buffer, RegionDecodeFailure> => {
  let position = 0;
  // Preamble: the uncompressed length as a varint32.
  let expected = 0;
  let shift = 0;
  for (;;) {
    if (position >= input.length)
      return err(malformed("Snappy block ends inside its length preamble."));
    const byte = input[position]!;
    position += 1;
    expected |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
    if (shift >= 32)
      return err(malformed("Snappy length preamble is not a varint32."));
  }
  expected = expected >>> 0;
  if (expected > maximumBytes)
    return err(
      malformed(
        `Snappy block declares ${String(expected)} decoded bytes, past the ${String(maximumBytes)} allowance.`,
      ),
    );
  const output = Buffer.alloc(expected);
  let written = 0;
  while (position < input.length) {
    const tag = input[position]!;
    position += 1;
    const kind = tag & 0x03;
    if (kind === 0) {
      let length = tag >> 2;
      if (length >= 60) {
        const extra = length - 59;
        if (position + extra > input.length)
          return err(malformed("Snappy literal ends inside its length."));
        length = 0;
        for (let index = 0; index < extra; index += 1)
          length |= input[position + index]! << (8 * index);
        position += extra;
        length = length >>> 0;
      }
      length += 1;
      if (position + length > input.length)
        return err(malformed("Snappy literal runs past the block's end."));
      if (written + length > expected)
        return err(malformed("Snappy block decodes past its declared length."));
      output.set(input.subarray(position, position + length), written);
      position += length;
      written += length;
      continue;
    }
    let length: number;
    let offset: number;
    if (kind === 1) {
      length = ((tag >> 2) & 0x07) + 4;
      if (position >= input.length)
        return err(malformed("Snappy copy ends inside its offset."));
      offset = ((tag >> 5) << 8) | input[position]!;
      position += 1;
    } else {
      const offsetBytes = kind === 2 ? 2 : 4;
      length = (tag >> 2) + 1;
      if (position + offsetBytes > input.length)
        return err(malformed("Snappy copy ends inside its offset."));
      offset = 0;
      for (let index = 0; index < offsetBytes; index += 1)
        offset |= input[position + index]! << (8 * index);
      position += offsetBytes;
      offset = offset >>> 0;
    }
    if (offset === 0 || offset > written)
      return err(malformed("Snappy copy reaches before the decoded output."));
    if (written + length > expected)
      return err(malformed("Snappy block decodes past its declared length."));
    for (let index = 0; index < length; index += 1) {
      output[written] = output[written - offset]!;
      written += 1;
    }
  }
  if (written !== expected)
    return err(
      malformed(
        `Snappy block decoded ${String(written)} of ${String(expected)} declared bytes.`,
      ),
    );
  return ok(output);
};
