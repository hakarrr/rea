import {
  parameterBudgetLimitFor,
  type ParameterBudget,
} from "../parameterBudget.js";

// Authenticode signatures with full chains and countersignatures decode to a
// few thousand nodes; the budget bounds sibling fan-out, which depth does not.
export const DEFAULT_PE_CERTIFICATE_ASN1_VALUES = 16_384;
// One PKCS#7 payload shares this ceiling. Real issuer and subject names are
// far smaller; the cap stops one wide string from occupying the file budget.
export const DEFAULT_PE_CERTIFICATE_DECODED_TEXT_BYTES = 65_536;

/** The per-payload decoder budgets of `inspect_pe_certificates`. */
export const PE_CERTIFICATE_BUDGETS = {
  max_asn1_values: {
    minimum: 64,
    maximum: 1_048_576,
    default_value: DEFAULT_PE_CERTIFICATE_ASN1_VALUES,
    unit: "count",
  },
  max_decoded_text_bytes: {
    minimum: 64,
    maximum: 16 * 1024 * 1024,
    default_value: DEFAULT_PE_CERTIFICATE_DECODED_TEXT_BYTES,
    unit: "bytes",
  },
} as const satisfies Record<string, ParameterBudget>;
export type PeCertificateBudget = keyof typeof PE_CERTIFICATE_BUDGETS;

/** The per-call budget that stopped a PE certificate inspection. */
export const peCertificateBudgetLimit = parameterBudgetLimitFor(
  PE_CERTIFICATE_BUDGETS,
);
