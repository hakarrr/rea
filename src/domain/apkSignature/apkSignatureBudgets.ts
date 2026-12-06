import {
  parameterBudgetLimitFor,
  type ParameterBudget,
} from "../parameterBudget.js";

/**
 * Default whole-APK bounded read; the content digest needs the whole file.
 * Above Play's 200 MB APK ceiling with headroom for sideloaded/system APKs.
 */
export const DEFAULT_APK_SIGNATURE_INPUT_BYTES = 512 * 1024 * 1024;
/** Default inline result ceiling; refused, not truncated. */
export const DEFAULT_APK_SIGNATURE_OUTPUT_BYTES = 8 * 1024 * 1024;

/** The per-call budgets of `inspect_apk_signature`. */
export const APK_SIGNATURE_BUDGETS = {
  max_input_bytes: {
    minimum: 1024,
    maximum: 2 * 1024 * 1024 * 1024,
    default_value: DEFAULT_APK_SIGNATURE_INPUT_BYTES,
    unit: "bytes",
  },
  max_output_bytes: {
    minimum: 1024,
    maximum: 64 * 1024 * 1024,
    default_value: DEFAULT_APK_SIGNATURE_OUTPUT_BYTES,
    unit: "bytes",
  },
} as const satisfies Record<string, ParameterBudget>;
export type ApkSignatureBudget = keyof typeof APK_SIGNATURE_BUDGETS;

/** The per-call budget that stopped an APK signature inspection. */
export const apkSignatureBudgetLimit = parameterBudgetLimitFor(
  APK_SIGNATURE_BUDGETS,
);
