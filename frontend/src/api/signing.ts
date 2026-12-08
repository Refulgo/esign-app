import { Events } from "@wailsio/runtime";
import * as SigningService from "../../bindings/github.com/Refulgo/esign-app/internal/services/signingservice";
import type { BatchItem, BatchRequest, BatchResult, IdentityInfo, LTVResult, SignRequest, SignResult } from "../../bindings/github.com/Refulgo/esign-app/internal/services/models";
import type { Box as SignatureBox, Placement as AutoPlacement } from "../../bindings/github.com/Refulgo/esign-app/internal/sign/models";
import { SigningProgress } from "../../bindings/events";

export type { AutoPlacement, BatchItem, BatchRequest, BatchResult, IdentityInfo, LTVResult, SignatureBox, SignRequest, SignResult };

/** Where a signature goes: an empty signature field, or a new box on a page (PDF user space). */
/** rotate is the page's /Rotate, when known, so previews show the box as the reader sees it. */
export type SignTarget = ({ field: string; page: number | null; rect?: number[] } | { page: number; rect: number[] }) & { rotate?: number };

export type SigningStep = "signing" | "validation-data" | "timestamp" | "saving";

export const signing = {
  /** The identities, and the sources that could not be read. */
  identities: async () => {
    const r = await SigningService.ListIdentities();
    return { identities: r.identities ?? [], warnings: r.warnings ?? [] };
  },
  /** Adds a .p12/.pfx file the user picks; null when cancelled. */
  importP12: () => SigningService.ImportP12(),
  forget: (id: string) => SigningService.ForgetIdentity(id),
  /** The identity id of an added .p12 file (Go's p12.ID). */
  p12Id: (path: string) => "p12:" + path,
  setTSAPassword: (username: string, password: string) => SigningService.SetTSAPassword(username, password),
  hasTSAPassword: () => SigningService.HasTSAPassword(),
  chooseOutput: (docId: string) => SigningService.ChooseOutput(docId),
  sign: (req: SignRequest, secret: string) => SigningService.Sign(req, secret),
  /** Saves a copy with empty signature boxes for others; failures come back in the result's error. */
  /** Adds empty signature fields for others to the document's unsaved state (saved with ⌘S or Save As); an error, or null. */
  addBoxes: (docId: string, boxes: SignatureBox[]) => SigningService.AddBoxes({ docId, boxes }),
  /** Validation data for every signature, written to a new copy: pick it, then add (failures come back in the result's error). */
  chooseLTVOutput: (docId: string) => SigningService.ChooseLTVOutput(docId),
  /** timestamp also adds a document timestamp (PAdES-LTA) from the server in Settings. */
  addValidationData: (docId: string, outPath: string, timestamp: boolean) => SigningService.AddValidationData({ docId, outPath, timestamp }),
  /** Several documents: pick them, a folder for the copies, then sign (or cancel after the current one). */
  chooseDocuments: async () => (await SigningService.ChooseDocuments()) ?? [],
  chooseFolder: () => SigningService.ChooseFolder(),
  signBatch: (req: BatchRequest, secret: string) => SigningService.SignBatch(req, secret),
  cancelBatch: () => SigningService.CancelBatch(),
};

export interface Progress {
  step: SigningStep;
  /** 1-based position and count when signing several documents (0 otherwise). */
  index: number;
  total: number;
}

/** Progress of the signature being made. Returns an unsubscribe function. */
export function onSigningProgress(cb: (p: Progress) => void): () => void {
  return Events.On(SigningProgress, (e) => cb({ step: e.data.step as SigningStep, index: e.data.index ?? 0, total: e.data.total ?? 0 }));
}
