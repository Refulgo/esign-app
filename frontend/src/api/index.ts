// The only module screens use to talk to Go: wraps the generated bindings and
// Wails events, and converts between frontend and binding shapes.
import { useCallback, useEffect, useState } from "react";
import { Events } from "@wailsio/runtime";
import * as DocumentService from "../../bindings/github.com/Refulgo/esign-app/internal/services/documentservice";
import * as SettingsService from "../../bindings/github.com/Refulgo/esign-app/internal/services/settingsservice";
import type { DiskChange, DefaultViewer, OpenRequest, ProtectRequest, SketchResult, UnsignRequest, About } from "../../bindings/github.com/Refulgo/esign-app/internal/services/models";
import type { Meta } from "../../bindings/github.com/Refulgo/esign-app/internal/docs/models";
import type { RecentFile, Settings } from "../../bindings/github.com/Refulgo/esign-app/internal/appstate/models";
import type { Drawing as HandSignature } from "../../bindings/github.com/Refulgo/esign-app/internal/pdfwrite/models";
import { DocOpenRequest, MenuCommand, SketchReceived } from "../../bindings/events";
import { rectOf } from "./rect";
import { passwords } from "./passwords";

export type DocumentMeta = Meta;
export type { DiskChange, DefaultViewer, OpenRequest, ProtectRequest, SketchResult, UnsignRequest, About };
export type { Perms } from "../../bindings/github.com/Refulgo/esign-app/internal/pdfcrypt/models";
export type { RecentFile, Settings, HandSignature };

export const documents = {
  openDialog: () => DocumentService.OpenDialog(),
  open: (path: string) => DocumentService.Open(path),
  close: (id: string) => DocumentService.Close(id),
  /** Saves a copy where the user picks; with unsaved changes, Save As: the result's doc is the document, now standing for the new file. */
  saveCopy: (id: string) => DocumentService.SaveCopy(id),
  /** Writes the unsaved changes kept in memory into the file; false when there were none. */
  save: (id: string) => DocumentService.Save(id),
  /** Drops the unsaved changes kept in memory. */
  revert: (id: string) => DocumentService.Revert(id),
  print: (id: string) => DocumentService.Print(id),
  reveal: (id: string) => DocumentService.Reveal(id),
  /** Shows the share menu for the document's file below the button el (refused with unsaved changes). */
  share: (id: string, el: Element) => DocumentService.Share(id, rectOf(el)),
  /** Starts a Mail message with the document's file attached. */
  email: (id: string) => DocumentService.Email(id),
  /** Shows a file Refulgo eSign wrote (a split part, a batch's signed copy) in Finder. */
  revealFile: (path: string) => DocumentService.RevealFile(path),
  /** Shows the share menu for a file Refulgo eSign wrote, below the button el. */
  shareFile: (path: string, el: Element) => DocumentService.ShareFile(path, rectOf(el)),
  /** Starts a Mail message with a file Refulgo eSign wrote attached. */
  emailFile: (path: string) => DocumentService.EmailFile(path),
  saveAttachment: (name: string, data: Uint8Array) => DocumentService.SaveAttachment(name, toBase64(data)),
  takePendingOpens: async () => (await DocumentService.TakePendingOpens()) ?? [],
  /** The documents among ids whose file another app changed, moved or deleted since it was opened or saved here. */
  checkDisk: async (ids: string[]) => (await DocumentService.CheckDisk(ids)) ?? [],
  /** Shows the file as it is now, dropping the unsaved changes. */
  reloadFromDisk: (id: string) => DocumentService.ReloadFromDisk(id),
  /** Writes the document as shown here over its file. */
  keepOpened: (id: string) => DocumentService.KeepOpened(id),
  /** Gives Go an encrypted document's open or permissions password; remembered for PDF.js when it opens it. */
  unlock: async (id: string, password: string) => {
    const res = await DocumentService.Unlock(id, password);
    if (res.ok) passwords.remember(password, id);
    return res;
  },
  /** Asks where to save the protected copy (or, with remove, the copy without protection); "" when cancelled. */
  chooseProtectOutput: (id: string, remove: boolean) => DocumentService.ChooseProtectOutput(id, remove),
  /** Writes a copy with new protection (or none) and opens it. */
  protect: (req: ProtectRequest) => {
    passwords.remember(req.permissionsPassword);
    passwords.remember(req.openPassword);
    return DocumentService.Protect(req);
  },
  /** Asks where to save the copy without signatures; "" when cancelled. */
  chooseUnsignOutput: (id: string) => DocumentService.ChooseUnsignOutput(id),
  /** Writes a copy with the signatures drawn into the pages and removed, and opens it. */
  unsign: (req: UnsignRequest) => DocumentService.Unsign(req),
};

const settingsListeners = new Set<(s: Settings) => void>();
/** The settings as last read or saved here, shared by every useSetting; null until read. */
let currentSettings: Settings | null = null;
let settingsLoad: Promise<unknown> | null = null;
const publishSettings = (s: Settings) => {
  currentSettings = s;
  settingsListeners.forEach((l) => l(s));
};

/** A value derived from Settings (null until read once, by one call for every component), kept current while Settings changes. */
function useSetting<T>(select: (s: Settings) => T): T | null {
  const [value, setValue] = useState(() => (currentSettings ? select(currentSettings) : null));
  useEffect(() => {
    const l = (s: Settings) => setValue(select(s));
    settingsListeners.add(l);
    if (currentSettings) l(currentSettings);
    else settingsLoad ??= SettingsService.Get().then(publishSettings, () => (settingsLoad = null));
    return () => {
      settingsListeners.delete(l);
    };
  }, []);
  return value;
}

/** Whether a timestamp server is set in Settings (null until known). */
export const useTsaConfigured = () => useSetting((s) => s.tsaUrl !== "");

/** The notice that a document has form fields to fill in: shown until closed once, in any tab; dismiss hides it for good (kept in Settings). */
export function useFormsHint(): [boolean, () => void] {
  const shown = useSetting((s) => !s.formsHintDismissed) ?? false;
  const dismiss = useCallback(() => {
    if (currentSettings) publishSettings({ ...currentSettings, formsHintDismissed: true });
    SettingsService.DismissFormsHint().catch(() => {});
  }, []);
  return [shown, dismiss];
}

export const settings = {
  get: () => SettingsService.Get(),
  /** The app's version, the license of its source code and where the code is ("" when not set). */
  about: () => SettingsService.About(),
  update: async (s: Settings) => {
    await SettingsService.Update(s);
    publishSettings(s);
  },
  recent: async () => (await SettingsService.Recent()) ?? [],
  clearRecent: () => SettingsService.ClearRecent(),
  /** The saved handwritten signature, or null. */
  signature: () => SettingsService.Signature(),
  setSignature: (sig: HandSignature | null) => SettingsService.SetSignature(sig),
  /** The saved handwritten initials, or null. */
  initials: () => SettingsService.Initials(),
  setInitials: (sig: HandSignature | null) => SettingsService.SetInitials(sig),
  /** Shows the Continuity Camera menu below the button el, to draw the signature or initials on an iPhone or iPad; the drawing comes through onSketch. */
  sketchFromDevice: (kind: "signature" | "initials", pad: { w: number; h: number }, el: Element) => SettingsService.SketchFromDevice(kind, pad.w, pad.h, rectOf(el)),
  saveThumbnail: async (path: string, png: Blob) =>
    SettingsService.SaveThumbnail(path, toBase64(new Uint8Array(await png.arrayBuffer()))),
  /** Which app opens PDF documents. */
  defaultViewer: () => SettingsService.DefaultViewer(),
  /** Makes Refulgo eSign open PDF documents (macOS asks to confirm). */
  makeDefaultViewer: () => SettingsService.MakeDefaultViewer(),
  /** Makes Preview open PDF documents again. */
  restorePreview: () => SettingsService.RestorePreview(),
  /** Removes everything the app keeps on disk, then quits. */
  eraseAllDataAndQuit: () => SettingsService.EraseAllDataAndQuit(),
};

export { annotations, onQuitBlocked, type Annot, type Draft as AnnotationDraft, type Edit as AnnotationEdit, type New as NewAnnotation } from "./annotations";
export { comparableRevision, revisionLabel, useValidation, validation, type EmptyField, type EncryptionInfo, type ValidationState } from "./validation";
export { passwords } from "./passwords";
export { updates, useUpdate, type UpdateStatus, type Release } from "./update";
export { signingHistory, useSigningHistory, type HistoryEntry } from "./history";
export { trust, useTrust, type TrustStatus, type ManualCert } from "./trust";
export { signing, onSigningProgress, type BatchItem, type AutoPlacement, type BatchResult, type Progress, type SignatureBox, type IdentityInfo, type LTVResult, type SignTarget, type SigningStep, type SignResult } from "./signing";

export { useDocState, useUnsaved, docState, forgetDocState, type DocState } from "./docstate";
export { forms, type FormDesign, type FormField, type FormOption, type FormWidget, type NewFormField } from "./forms";
export { pageTools, ocr, onOcrProgress, compression, onCompressProgress, type PageItem, type PageRange, type PagesResult, type SplitResult, type OCRResult, type CompressResult, type CompressMethods } from "./pages";

export const thumbUrl = (r: RecentFile) => `/thumb/${r.thumbKey}.png`;

/** Files dropped on the window, opened from Finder or its Services menu, with what to do with them. Returns an unsubscribe function. */
export function onOpenRequest(cb: (req: OpenRequest) => void): () => void {
  return Events.On(DocOpenRequest, (e) => cb(e.data));
}

/** Drawings traced from a sketch made on an iPhone or iPad (settings.sketchFromDevice). Returns an unsubscribe function. */
export function onSketch(cb: (res: SketchResult) => void): () => void {
  return Events.On(SketchReceived, (e) => cb(e.data));
}

export type MenuCommandName = "open" | "close-tab" | "save-copy" | "print" | "sign-several" | "export-report" | "add-ltv" | "organize" | "merge" | "split" | "ocr" | "save" | "protect" | "compress" | "check-updates" | "unsign" | "licenses";

/** Commands from the macOS menu bar. Returns an unsubscribe function. */
export function onMenuCommand(cb: (cmd: MenuCommandName) => void): () => void {
  return Events.On(MenuCommand, (e) => cb(e.data as MenuCommandName));
}

// Go []byte travels as base64 in JSON.
function toBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
