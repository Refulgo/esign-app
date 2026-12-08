import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { annotations, useDocState, type Annot, type AnnotationDraft, type AnnotationEdit, type DocumentMeta, type NewAnnotation } from "../api";
import { errorMessage } from "../format";
import type { Annotate, AnnotTool, PendingAnnot } from "../components/AnnotateLayer";
import { annotationColors, type CommentItem } from "../components/panels/CommentsPanel";

const subtypeOf: Record<string, string> = { highlight: "Highlight", note: "Text", ink: "Ink" };

/**
 * A document's annotations and the unsaved changes to them (the draft): new
 * ones are drawn over the pages by AnnotateLayer; edits and deletions of
 * saved ones are shown through the draft copy Go serves (`draftVersion`,
 * for usePdf).
 */
export function useAnnotations(docId: string, load: boolean, active: boolean, canAnnotate: boolean, signed: boolean, onError: (message: string) => void) {
  const [existing, setExisting] = useState<Annot[] | null>(null);
  const [pending, setPending] = useState<PendingAnnot[]>([]);
  const [edits, setEdits] = useState<Record<string, AnnotationEdit>>({});
  const [deleted, setDeleted] = useState<string[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [tool, setTool] = useState<AnnotTool>("highlight");
  const [color, setColor] = useState<number[]>(annotationColors[0].value);
  const [draftVersion, setDraftVersion] = useState(0);
  const errors = useRef(onError);
  errors.current = onError;

  // The document changed (an edit kept in memory, a save): read its
  // annotations again.
  const { edit, gen } = useDocState(docId);
  const base = useRef({ edit, gen });
  useEffect(() => {
    if (base.current.edit === edit && base.current.gen === gen) return;
    base.current = { edit, gen };
    setExisting(null);
  }, [edit, gen]);

  useEffect(() => {
    if (load && existing === null) annotations.list(docId).then(setExisting, (e) => errors.current(errorMessage(e)));
  }, [load, existing, docId]);

  // The draft Go shows: saved annotations deleted or recoloured (text
  // changes do not change how they look, so they wait for the save).
  const shown = useMemo(() => {
    const recoloured = Object.values(edits)
      .filter((e) => e.color)
      .map((e) => ({ id: e.id, contents: null, color: e.color }));
    return JSON.stringify({ add: [], edit: recoloured, delete: deleted });
  }, [edits, deleted]);
  // Each preview rewrites the update in Go and reloads the document, so
  // quick changes (clicking through colours) are shown once they settle;
  // nothing is asked while there never was a draft.
  const previewed = useRef(false);
  useEffect(() => {
    const d = JSON.parse(shown) as AnnotationDraft;
    const empty = !d.edit?.length && !d.delete?.length;
    if (empty && !previewed.current) return;
    previewed.current = !empty;
    let live = true;
    const timer = setTimeout(
      () =>
        annotations.preview(docId, d).then(
          (v) => live && setDraftVersion(v),
          (e) => errors.current(errorMessage(e)),
        ),
      empty ? 0 : 300,
    );
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [shown, docId]);

  const nextId = useRef(0);
  const add = useCallback((a: NewAnnotation) => {
    const id = `new:${++nextId.current}`;
    setPending((ps) => [...ps, { ...a, id }]);
    if (a.kind === "note") setSelected(id);
  }, []);

  /** Changes an annotation's text or colour: a new one directly, a saved one as an edit. */
  const patch = useCallback((id: string, change: { contents: string } | { color: number[] }) => {
    if (id.startsWith("new:")) setPending((ps) => ps.map((p) => (p.id === id ? { ...p, ...change } : p)));
    else setEdits((es) => ({ ...es, [id]: { ...(es[id] ?? { id, contents: null, color: null }), ...change } }));
  }, []);
  const setContents = useCallback((id: string, contents: string) => patch(id, { contents }), [patch]);
  const recolour = useCallback((id: string, color: number[]) => patch(id, { color }), [patch]);
  const remove = useCallback((id: string) => {
    if (id.startsWith("new:")) setPending((ps) => ps.filter((p) => p.id !== id));
    else {
      setDeleted((ds) => [...ds, id]);
      setEdits(({ [id]: _, ...rest }) => rest);
    }
    setSelected((s) => (s === id ? null : s));
  }, []);

  const draft: AnnotationDraft = useMemo(
    () => ({ add: pending.map(({ id: _, ...n }) => n), edit: Object.values(edits), delete: deleted }),
    [pending, edits, deleted],
  );
  const changes = pending.length + Object.keys(edits).length + deleted.length;
  useEffect(() => {
    annotations.setUnsaved(docId, changes);
  }, [docId, changes]);

  const reset = () => {
    setPending([]);
    setEdits({});
    setDeleted([]);
    setSelected(null);
  };
  const discard = () => {
    reset();
    annotations.discard(docId).catch(() => {});
  };
  /** Makes the draft part of the document's unsaved state (unsigned documents; ⌘S saves it); false when it failed. */
  /**
   * Adds the draft to an unsigned document's unsaved state; false when that
   * failed (reported). A signed document's draft stays a draft: it is saved
   * as a copy of its own (save).
   */
  const commit = async (): Promise<boolean> => {
    if (changes === 0 || signed) return true;
    try {
      await annotations.commit(docId, draft);
      reset();
      return true;
    } catch (e) {
      errors.current(errorMessage(e));
      return false;
    }
  };
  /** Saves the copy (asking where) and returns it; null when cancelled or failed. */
  const save = async (): Promise<DocumentMeta | null> => {
    try {
      const out = await annotations.chooseOutput(docId);
      if (!out) return null;
      const res = await annotations.save(docId, draft, out);
      if (res.error) {
        errors.current(res.error.message);
        return null;
      }
      reset();
      return res.doc ?? null;
    } catch (e) {
      errors.current(errorMessage(e));
      return null;
    }
  };

  // Deleting an annotation deletes its replies (Go's annots.Apply): they go
  // from the list with it.
  const gone = useMemo(() => {
    const replies = new Map<string, string[]>();
    for (const a of existing ?? []) if (a.replyTo) replies.set(a.replyTo, [...(replies.get(a.replyTo) ?? []), a.id]);
    const out = new Set<string>();
    const todo = [...deleted];
    for (let id = todo.pop(); id !== undefined; id = todo.pop()) {
      if (out.has(id)) continue;
      out.add(id);
      todo.push(...(replies.get(id) ?? []));
    }
    return out;
  }, [existing, deleted]);
  const visible = useMemo(() => (existing ?? []).filter((a) => a.editable && !gone.has(a.id)), [existing, gone]);
  const items = useMemo<CommentItem[]>(() => {
    const saved = (existing ?? [])
      .filter((a) => !gone.has(a.id))
      .map((a): CommentItem => {
        const e = edits[a.id];
        return {
          id: a.id,
          page: a.page,
          subtype: a.subtype,
          contents: e?.contents ?? a.contents,
          author: a.author,
          modified: a.modified,
          color: e?.color ?? a.color,
          deletable: a.editable && canAnnotate,
          textEditable: a.textEditable && canAnnotate,
          restyle: a.restyle,
          pending: false,
          edited: !!e,
        };
      });
    const fresh = pending.map(
      (p): CommentItem => ({
        id: p.id,
        page: p.page,
        subtype: subtypeOf[p.kind] ?? p.kind,
        contents: p.contents,
        author: "",
        modified: null,
        color: p.color,
        deletable: canAnnotate,
        textEditable: canAnnotate,
        restyle: true,
        pending: true,
        edited: false,
      }),
    );
    return [...saved, ...fresh].sort((a, b) => a.page - b.page);
  }, [existing, pending, edits, gone, canAnnotate]);

  // Only what changes rarely: the pages get their own annotations and
  // selection, so a new annotation re-renders its page only.
  const annotate = useMemo<Annotate>(() => ({ active, tool, color, onAdd: add, onSelect: setSelected }), [active, tool, color, add]);

  return {
    loading: existing === null,
    items,
    changes,
    draftVersion,
    selected,
    setSelected,
    tool,
    setTool,
    color,
    setColor,
    setContents,
    recolour,
    remove,
    discard,
    save,
    commit,
    annotate,
    pending,
    /** Saved annotations that can be selected (not deleted). */
    existing: visible,
  };
}
