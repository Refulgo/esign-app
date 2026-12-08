// Per-document validation state, fed by Go's validation:changed events (each
// carries the document's whole state). One global subscription keeps results
// for every document, including tabs that mount after validation started;
// Results() catches up on what happened before this window listened.
import { useEffect, useSyncExternalStore } from "react";
import { Events } from "@wailsio/runtime";
import * as ValidationService from "../../bindings/github.com/Refulgo/esign-app/internal/services/validationservice";
import type { DocValidation, EmptyField, EncryptionInfo, XFAInfo } from "../../bindings/github.com/Refulgo/esign-app/internal/services/models";
import { ValidationChanged } from "../../bindings/events";
import type { Change, DocumentStatus, Revision, Signature } from "../types";

export type { EmptyField, EncryptionInfo, XFAInfo };

export interface ValidationState {
  rev: number;
  done: boolean;
  /** From Go: checking, unchecked, unsigned, locked, valid, unknown or invalid. */
  status: DocumentStatus;
  error: string;
  signatures: Signature[];
  /** The validation profile the signatures were checked with: "" (standard), "lenient" or "eidas-strict". */
  profile: string;
  /** Version of the display copy (/doc/{id}?view=…), 0 for the original file. */
  view: number;
  /** Signed fields, known before validation. */
  signedCount: number;
  /** Signature fields nobody has signed yet. */
  emptyFields: EmptyField[];
  /** The file's revisions, oldest first (Go's pdfsig.History); a change's `revision` is a `number` among them. */
  revisions: Revision[];
  /** Validation data may be added to the signatures (none allows no later change). */
  canAddValidationData: boolean;
  /** When a document timestamp should be added at the latest to keep the long-term signatures verifiable (may have passed). */
  renewBy: string | null;
  /** Why annotations may not be added, changed or deleted (signatures, permissions); empty when they may. */
  notAnnotatable: string;
  /** Why the document's form may not be filled in (an XFA form, a certification allowing no change, permissions); empty when it may. */
  notFillable: string;
  /** Why form fields may not be added or removed (signed, an XFA form, permissions); empty when they may. */
  notDesignable: string;
  /** Why the document may not be signed (an XFA form it cannot show); empty when it may. */
  notSignable: string;
  /** Why the pages may not be organized or split (signed, XFA, permissions); empty when they may. */
  notEditable: string;
  /** Why text may not be recognized (signed, XFA, permissions); empty when it may. */
  notRecognizable: string;
  /** Why the document may not be printed (permissions); empty when it may. */
  notPrintable: string;
  /** Why the document may not be protected with a password (signed, an XFA form); empty when it may. */
  notProtectable: string;
  /** Why a copy without the signatures may not be saved (none, an XFA form, permissions); empty when it may. */
  notUnsignable: string;
  /** The document's dynamic XFA form (signed only in its own signature fields), or null. */
  xfa: XFAInfo | null;
  /** The document's encryption (passwords and permissions), or null. */
  encryption: EncryptionInfo | null;
  /** Changes after the last signature, which no signature covers (allowed ones). */
  unsignedChanges: Change[];
}

/** The file revision a signature made, when the file changed after it (so it can be compared with the current one). */
export const comparableRevision = (sig: Signature, revisions: Revision[]) => {
  const i = revisions.findIndex((r) => r.signature === sig.fieldName);
  return i >= 0 && i < revisions.length - 1 ? revisions[i] : undefined;
};

/** The name of revision `n` of the file ("Rev. 2", "Update after Rev. 1", …), as Go labels it. */
export const revisionLabel = (revisions: Revision[], n: number) => revisions.find((r) => r.number === n)?.label ?? `Revision ${n}`;

const states = new Map<string, ValidationState>();
const listeners = new Set<() => void>();
const requested = new Set<string>();

/** Keeps the newest state per document, whichever way it arrived. */
function receive(v: DocValidation) {
  const cur = states.get(v.docId);
  if (cur && cur.rev >= v.rev) return;
  states.set(v.docId, {
    rev: v.rev,
    done: v.done,
    status: v.status as DocumentStatus,
    error: v.error,
    profile: v.profile,
    view: v.view,
    signedCount: v.signedCount,
    emptyFields: v.emptyFields ?? [],
    revisions: v.revisions ?? [],
    canAddValidationData: v.canAddValidationData,
    renewBy: v.renewBy ?? null,
    notAnnotatable: v.notAnnotatable,
    notFillable: v.notFillable,
    notDesignable: v.notDesignable,
    notSignable: v.notSignable,
    notEditable: v.notEditable,
    notRecognizable: v.notRecognizable,
    notPrintable: v.notPrintable,
    notProtectable: v.notProtectable,
    notUnsignable: v.notUnsignable,
    xfa: v.xfa ?? null,
    encryption: v.encryption ?? null,
    unsignedChanges: v.unsignedChanges ?? [],
    signatures: (v.signatures ?? []).map(
      (s) =>
        ({
          ...s,
          checks: s.checks ?? [],
          changes: s.changes ?? [],
          chain: (s.chain ?? []).map((c) => ({ ...c, keyUsage: c.keyUsage ?? [] })),
        }) as Signature,
    ),
  });
  listeners.forEach((l) => l());
}

Events.On(ValidationChanged, (e) => receive(e.data));

function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}

/** The latest validation of a document, or undefined if never validated. */
export function useValidation(id: string): ValidationState | undefined {
  useEffect(() => {
    if (requested.has(id)) return;
    requested.add(id);
    ValidationService.Results(id).then((r) => r && receive(r), () => {});
  }, [id]);
  return useSyncExternalStore(subscribe, () => states.get(id));
}

/** Whether Go opened an encrypted document with the passwords it keeps for it (outside React). */
export const openedByGo = (id: string) => {
  const e = states.get(id)?.encryption;
  return !!e && !e.locked;
};

/** openedByGo, re-rendering only when it changes. */
export function useOpenedByGo(id: string): boolean {
  return useSyncExternalStore(subscribe, () => openedByGo(id));
}

export const validation = {
  validate: (id: string) => ValidationService.Validate(id),
  /** Saves a verification report of the latest results; false when the user cancelled. */
  exportReport: (id: string, format: "pdf" | "json") => ValidationService.ExportReport(id, format),
  /** Drops a closed document's state. */
  forget: (id: string) => {
    requested.delete(id);
    states.delete(id);
    listeners.forEach((l) => l());
  },
};
