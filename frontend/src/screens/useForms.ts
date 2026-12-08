import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { forms, useDocState, type FormField } from "../api";
import { errorMessage } from "../format";

/** Whether a field holds no value: no text, no option, box unchecked, no radio button chosen. */
export const emptyValue = (f: FormField, value: string) => value === "" || ((f.kind === "checkbox" || f.kind === "radio") && value === "Off");

/** Whether a field is required, can be filled in and is still empty. */
export const missingValue = (f: FormField, value: string) => f.required && !f.readOnly && !f.locked && emptyValue(f, value);

/** A widget of a fillable field: where FormLayer puts its control. */
export interface FormSpot {
  key: string;
  field: FormField;
  page: number;
  rect: number[];
  /** A check box's or radio button's on state. */
  on: string;
  /** Hidden by the document: outlined in form editing, never filled in here. */
  hidden: boolean;
}

export interface Forms {
  /** The widgets shown, each with a control. */
  spots: FormSpot[];
  /** Every widget on a page, hidden ones included (form editing). */
  allSpots: FormSpot[];
  /** The value shown for a field: what was typed or picked, else Go's. */
  valueOf: (f: FormField) => string;
  /** Whether a field's shown value is not in the document yet. */
  pendingFor: (f: FormField) => boolean;
  /** Records a typed value (not filled in until `commit`). */
  type: (name: string, value: string) => void;
  /** Fills a field in with value (or what was typed for it). */
  commit: (name: string, value?: string) => void;
  /** Whether fields are tinted ("Highlight fields"); true unless turned off. */
  highlight?: boolean;
}

const noFields: FormField[] = [];

/**
 * A document's fillable form fields, and the values typed or picked into
 * them: each is filled in (Go: FormService.Fill, part of the document's
 * unsaved state) when its control loses focus, or at once for boxes and
 * lists. `settle` fills in what is still being typed and waits for every
 * fill, before the document is saved or signed.
 */
export function useForms(docId: string, enabled: boolean, onError: (message: string) => void) {
  // The fields as read, and the document state (edit:gen) they were read at.
  const [read, setRead] = useState<{ fields: FormField[]; at: string }>({ fields: noFields, at: "" });
  const fields = read.fields;
  const [local, setLocal] = useState<Record<string, string>>({});
  const errors = useRef(onError);
  errors.current = onError;
  // Fills wait for the one in flight and go together.
  const queue = useRef<Record<string, string>>({});
  const running = useRef<Promise<void> | null>(null);
  const localRef = useRef(local);
  localRef.current = local;
  // The value last sent for each field, and the document state when its
  // fill finished (null while in flight): until the fields are read again
  // after it, Go's value in them may be older than the document's.
  const sent = useRef(new Map<string, { value: string; at: string | null }>());

  // Read again whenever the document changes (a fill, an edit, a save).
  const { edit, gen } = useDocState(docId);
  const at = `${edit}:${gen}`;
  const atRef = useRef(at);
  atRef.current = at;
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    forms.fields(docId).then(
      (fs) => live && setRead({ fields: fs.length ? fs : noFields, at }),
      () => live && setRead({ fields: noFields, at }),
    );
    return () => {
      live = false;
    };
  }, [docId, at, enabled]);

  // A typed value the document now has is no longer kept here.
  useEffect(() => {
    for (const [name, s] of sent.current) {
      const f = fields.find((x) => x.name === name);
      if (f?.value === s.value || (s.at !== null && s.at !== read.at)) sent.current.delete(name);
    }
    setLocal((l) => {
      const next = { ...l };
      let changed = false;
      for (const f of fields) {
        if (f.name in next && next[f.name] === f.value && sent.current.get(f.name)?.at !== null) {
          delete next[f.name];
          changed = true;
        }
      }
      return changed ? next : l;
    });
  }, [fields, read.at]);

  const flush = useCallback((): Promise<void> => {
    if (running.current) return running.current;
    const run = (async () => {
      while (Object.keys(queue.current).length > 0) {
        const values = queue.current;
        queue.current = {};
        try {
          await forms.fill(docId, values);
          for (const [k, v] of Object.entries(values)) {
            const s = sent.current.get(k);
            if (s?.value === v) s.at = atRef.current;
          }
        } catch (e) {
          errors.current(errorMessage(e));
          for (const k of Object.keys(values)) sent.current.delete(k);
          // What could not be filled in is shown as the document has it.
          setLocal((l) => {
            const next = { ...l };
            for (const k of Object.keys(values)) delete next[k];
            return next;
          });
        }
      }
    })();
    running.current = run.finally(() => (running.current = null));
    return running.current;
  }, [docId]);

  // localRef is ahead of the state until it renders: a value typed or
  // picked is committed right after (Escape, then blur).
  const type = useCallback((name: string, value: string) => {
    localRef.current = { ...localRef.current, [name]: value };
    setLocal((l) => ({ ...l, [name]: value }));
  }, []);
  const commit = useCallback(
    (name: string, value?: string) => {
      const v = value ?? localRef.current[name];
      if (v === undefined) return;
      if (value !== undefined) type(name, value);
      const f = fields.find((x) => x.name === name);
      // Compared with what the document has: the value sent last, else Go's.
      if (f && (sent.current.get(name)?.value ?? f.value) === v) return;
      sent.current.set(name, { value: v, at: null });
      queue.current[name] = v;
      void flush();
    },
    [fields, flush, type],
  );

  /** Forgets what was typed and not filled in yet (the document was reloaded). */
  const reset = useCallback(() => {
    queue.current = {};
    sent.current.clear();
    localRef.current = {};
    setLocal({});
  }, []);

  /** Fills in what is still being typed, and waits for every fill. */
  const settle = useCallback(async () => {
    for (const name of Object.keys(localRef.current)) commit(name);
    await flush();
  }, [commit, flush]);

  const [allSpots, spots] = useMemo(() => {
    const all = fields.flatMap((field) =>
      (field.widgets ?? [])
        .map((w, i) => ({ key: `${field.name}#${i}`, field, page: w.page, rect: w.rect, on: w.on ?? "", hidden: !!w.hidden }))
        .filter((s) => s.page > 0 && s.rect[2] - s.rect[0] >= 1 && s.rect[3] - s.rect[1] >= 1),
    );
    return [all, all.filter((s) => !s.hidden)];
  }, [fields]);

  const state = useMemo<Forms>(
    () => ({
      spots,
      allSpots,
      valueOf: (f) => local[f.name] ?? f.value,
      pendingFor: (f) => f.name in local && local[f.name] !== f.value,
      type,
      commit,
    }),
    [spots, allSpots, local, type, commit],
  );

  return { forms: state, fields, reset, settle };
}
