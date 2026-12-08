// Each open document's unsaved state, fed by Go's doc:edited events: the
// version of the state kept in memory (served at /doc/{id}?edit=N) and the
// saves made in place, which the viewer loads the document by.
import { useEffect, useSyncExternalStore } from "react";
import { Events } from "@wailsio/runtime";
import * as DocumentService from "../../bindings/github.com/Refulgo/esign-app/internal/services/documentservice";
import type { DocState as GoDocState } from "../../bindings/github.com/Refulgo/esign-app/internal/services/models";
import { DocEdited } from "../../bindings/events";

/**
 * edit: version of the unsaved state kept in memory, 0 for none (the file);
 * gen: saves made in place since the document was opened; changes: those
 * made in memory and not saved yet; unsaved: those and annotations not
 * added to the document yet.
 */
export type DocState = Omit<GoDocState, "docId">;

const none: DocState = { edit: 0, gen: 0, changes: 0, unsaved: 0 };
const states = new Map<string, DocState>();
const listeners = new Set<() => void>();

function receive({ docId, ...s }: GoDocState) {
  const cur = states.get(docId);
  if (cur && cur.edit === s.edit && cur.gen === s.gen && cur.changes === s.changes && cur.unsaved === s.unsaved) return;
  states.set(docId, s);
  listeners.forEach((l) => l());
}

Events.On(DocEdited, (e) => receive(e.data));

/** The document's state now (for code outside React). */
export const docState = (id: string): DocState => states.get(id) ?? none;

function subscribe(l: () => void) {
  listeners.add(l);
  return () => {
    listeners.delete(l);
  };
}

/** The document's state, kept current. */
export function useDocState(id: string): DocState {
  useEffect(() => {
    if (!states.has(id)) DocumentService.DocState(id).then(receive, () => {});
  }, [id]);
  return useSyncExternalStore(subscribe, () => states.get(id) ?? none);
}

/** Whether the document has unsaved changes: kept in memory, or annotations not added yet. */
export const useUnsaved = (id: string) => useDocState(id).unsaved > 0;

/** Forgets a closed document. */
export function forgetDocState(id: string) {
  states.delete(id);
}
