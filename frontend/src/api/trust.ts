import { useEffect, useState } from "react";
import { Events } from "@wailsio/runtime";
import * as TrustService from "../../bindings/github.com/Refulgo/esign-app/internal/services/trustservice";
import type { TrustStatus } from "../../bindings/github.com/Refulgo/esign-app/internal/services/models";
import type { ManualCert } from "../../bindings/github.com/Refulgo/esign-app/internal/trust/models";
import { TrustUpdated } from "../../bindings/events";

export type { TrustStatus, ManualCert };

export const trust = {
  refreshEU: () => TrustService.RefreshEU(),
  importCertificate: () => TrustService.ImportCertificate(),
  trustCertificate: (docId: string, sha256: string) => TrustService.TrustCertificate(docId, sha256),
  removeManual: (sha256: string) => TrustService.RemoveManual(sha256),
};

/** Trust status (with the manual certificates), kept current by trust:updated. */
export function useTrust(): TrustStatus | null {
  const [status, setStatus] = useState<TrustStatus | null>(null);
  useEffect(() => {
    TrustService.Status().then(setStatus, () => {});
    return Events.On(TrustUpdated, (e) => setStatus(e.data));
  }, []);
  return status;
}
