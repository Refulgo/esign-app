// Frontend shapes of the validation results Go sends (internal/validate),
// with string fields narrowed to their known values.
import type * as V from "../bindings/github.com/Refulgo/esign-app/internal/validate/models";
import type { Source } from "../bindings/github.com/Refulgo/esign-app/internal/trust/models";
import type { Change } from "../bindings/github.com/Refulgo/esign-app/internal/changes/models";
import type { Result as Revocation } from "../bindings/github.com/Refulgo/esign-app/internal/revocation/models";

import type { Revision } from "../bindings/github.com/Refulgo/esign-app/internal/pdfsig/models";

export type { Change, Revision, Revocation };

export type SignatureStatus = "valid" | "unknown" | "invalid";

/**
 * Overall document state. "unchecked": signature fields were found but not
 * validated (verify-on-open is off); "checking": validation is running;
 * "locked": the document waits for its password.
 */
export type DocumentStatus = SignatureStatus | "unsigned" | "unchecked" | "checking" | "locked";

export type CheckState = "pass" | "warn" | "fail" | "info" | "na";

export type Check = Omit<V.Check, "state"> & { state: CheckState };

export type Certificate = Omit<V.Cert, "role" | "keyUsage"> & {
  role: "root" | "intermediate" | "leaf";
  keyUsage: string[];
};

export type TrustSource = Source & { kind: "eutl" | "manual" };

export type Signature = Omit<V.Signature, "status" | "checks" | "chain" | "trust" | "signedAtSource" | "changes" | "validationTimeSource"> & {
  /** Field names are unique in a document and identify signatures. */
  status: SignatureStatus;
  signedAtSource: "timestamp" | "signer-clock" | "";
  trust: TrustSource | null;
  checks: Check[];
  /** Ordered root → leaf. */
  chain: Certificate[];
  changes: Change[];
  validationTimeSource: "timestamp" | "signing-time" | "current";
};
