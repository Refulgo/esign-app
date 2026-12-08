import { Events } from "@wailsio/runtime";
import { AppQuitBlocked } from "../../bindings/events";
import * as AnnotationService from "../../bindings/github.com/Refulgo/esign-app/internal/services/annotationservice";
import type { Annot, Draft, Edit, New } from "../../bindings/github.com/Refulgo/esign-app/internal/annots/models";

export type { Annot, Draft, Edit, New };

/** Changes to a document's annotations, made in Go as one incremental update (a new copy). */
export const annotations = {
  list: async (docId: string) => (await AnnotationService.List(docId)) ?? [],
  /** Shows the draft over the document at /doc/{id}?draft={version}; returns the version (0 for none). */
  preview: (docId: string, draft: Draft) => AnnotationService.Preview(docId, draft),
  discard: (docId: string) => AnnotationService.Discard(docId),
  /** Where to save the annotated copy; "" when cancelled. */
  chooseOutput: (docId: string) => AnnotationService.ChooseOutput(docId),
  /** Makes the draft part of an unsigned document's unsaved state (saved into the file with ⌘S). */
  commit: (docId: string, draft: Draft) => AnnotationService.Commit(docId, draft),
  /** Saves the copy and opens it; failures come back in the result's error. */
  save: (docId: string, draft: Draft, outPath: string) => AnnotationService.Save({ docId, draft, outPath }),
  /** Records the document's unsaved changes (0 when none) in Go, which asks before quitting and forgets them when the document closes. */
  setUnsaved: (docId: string, changes: number) => AnnotationService.SetUnsaved(docId, changes).catch(() => {}),
  /** The document's unsaved changes, as Go knows them. */
  unsaved: (docId: string) => AnnotationService.Unsaved(docId),
  /** Quits, dropping every unsaved change. */
  quitDiscarding: () => AnnotationService.QuitDiscarding(),
};

/** Quitting was held back because of unsaved annotation changes (their count). Returns an unsubscribe function. */
export function onQuitBlocked(cb: (changes: number) => void): () => void {
  return Events.On(AppQuitBlocked, (e) => cb(e.data));
}
