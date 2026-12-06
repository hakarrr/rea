/** Identity of REA's in-process APK signature reader (no external engine, no device). */
export const APK_SIGNATURE_PROVIDER_IDENTITY = {
  id: "apk-signature",
  name: "REA APK signature reader",
  version: null,
} as const;

import {
  DEFAULT_APK_SIGNATURE_INPUT_BYTES,
  DEFAULT_APK_SIGNATURE_OUTPUT_BYTES,
} from "../domain/apkSignature/apkSignatureBudgets.js";

export const APK_SIGNATURE_LIMITS = {
  /** Pending requests retain no APK bytes; process-wide scans are serialized. */
  waitingScans: 8,
  /** Default whole-APK bounded read; `max_input_bytes` overrides it per call. */
  inputBytes: DEFAULT_APK_SIGNATURE_INPUT_BYTES,
  /**
   * One v1 signature block (PKCS#7) after inflation. Real blocks hold a
   * certificate or a short chain (a few KiB); this bounds each inflation.
   */
  v1BlockBytes: 1024 * 1024,
  /** Default inline result ceiling, projected before materialising and re-checked exactly; `max_output_bytes` overrides it per call. */
  outputBytes: DEFAULT_APK_SIGNATURE_OUTPUT_BYTES,
} as const;
