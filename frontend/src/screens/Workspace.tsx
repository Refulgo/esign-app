import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { DocumentStatus, Signature } from "../types";
import { documents, forms as formApi, ocr, useFormsHint, onMenuCommand, useDocState, type MenuCommandName, settings, signing, useValidation, validation, type SignatureBox, type DocumentMeta, type SignTarget, type NewFormField } from "../api";
import { firstPagePng, rotated, usePageSizes, usePdf, type Attachment, type PDFDocumentProxy } from "../pdf/pdf";
import { errorMessage } from "../format";
import { EmptyState, Rail, RailButton } from "../components/Rail";
import { DocToolbar, type Tool } from "../components/DocToolbar";
import { PageView, type FormDesign, type PageViewHandle, type Placement, type PlacementBox, type SignatureMark } from "../components/PageView";
import { MAX_ZOOM, MIN_ZOOM, clampZoom, zoomIn as nextZoomIn, zoomOut as nextZoomOut } from "../components/zoom";
import { Button, IconButton, cx } from "../components/ui/Button";
import { SegmentedControl, Switch } from "../components/ui/controls";
import { SignDialog } from "../components/SignDialog";
import { BoxOptions, boxSpec, defaultBoxSettings, type BoxSettings } from "../components/BoxOptions";
import { dialogOpen, isTextField, typingIn, useEscape } from "../components/ui/Dialog";
import { LeftPanel, type LeftTab } from "../components/panels/LeftPanel";
import { SignaturesPanel } from "../components/panels/SignaturesPanel";
import { PlacementPanel } from "../components/panels/PlacementPanel";
import { InfoPanel } from "../components/panels/InfoPanel";
import { SignatureDetails } from "../components/SignatureDetails";
import { AddLtvDialog } from "../components/AddLtvDialog";
import { ExportReportDialog } from "../components/ExportReportDialog";
import { CompareView } from "./CompareView";
import { OrganizeView } from "./OrganizeView";
import { SplitDialog } from "../components/SplitDialog";
import { OcrDialog } from "../components/OcrDialog";
import { ProtectDialog } from "../components/ProtectDialog";
import { CompressDialog } from "../components/CompressDialog";
import { UnsignDialog } from "../components/UnsignDialog";
import { PasswordInput } from "../components/ui/PasswordInput";
import { useAnnotations } from "./useAnnotations";
import { missingValue, useForms } from "./useForms";
import { RELOADED_EVENT } from "../components/DiskChangeDialog";
import { NewFieldDialog, fieldKinds, type FieldBox, type FieldKind } from "../components/FormDesign";
import { CommentsPanel, Swatches } from "../components/panels/CommentsPanel";
import type { AnnotTool } from "../components/AnnotateLayer";
import { AlertTriangle, Highlighter, Info, LayoutGrid, ListTree, Lock, MessageSquare, Paperclip, ScanText, Search, ShieldCheck, X } from "../components/ui/icons";


type RightTab = "signatures" | "comments" | "info";

/** What a tab was opened for: signing or checking its signatures (one object per request). */
export interface TabIntent {
  kind: "sign" | "verify";
}

interface Props {
  meta: DocumentMeta;
  intent?: TabIntent;
  /** This is the tab shown (every open tab stays mounted). */
  active: boolean;
  onError: (message: string) => void;
  /** A document was opened from here (a signed copy). */
  onOpened: (meta: DocumentMeta) => void;
  /** The document now stands for another file (Save As). */
  onMoved: (meta: DocumentMeta) => void;
}

export function Workspace({ meta, active, intent, onError, onOpened, onMoved }: Props) {
  const v = useValidation(meta.id);
  const alreadySigned = (v?.signatures.length || v?.signedCount || 0) > 0;
  const [right, setRight] = useState<RightTab | null>(null);
  const [annotating, setAnnotating] = useState(false);
  const canAnnotate = !v?.notAnnotatable;
  const notes = useAnnotations(meta.id, annotating || right === "comments", annotating && canAnnotate, canAnnotate, alreadySigned, onError);
  // Show the draft while saved annotations are being changed, else the
  // display copy once validation made one (legacy appearances).
  const { pdf, error, locked } = usePdf(meta.id, v?.view ?? 0, 0, notes.draftVersion);
  // A document with an open password asks for it (PasswordPrompt), unless
  // Go keeps it for the document's protection (a copy made here).
  const goLocked = v?.status === "locked";
  const sizes = usePageSizes(pdf);
  // The form's fields, filled in over the pages where the signatures allow it.
  const form = useForms(meta.id, !!pdf && !v?.notFillable, onError);
  const canFill = !v?.notFillable && form.forms.spots.length > 0;
  // Form fields are tinted unless turned off; a banner says the document
  // has some, until it is closed once (kept in Settings, for every document).
  const [highlightFields, setHighlightFields] = useState(true);
  const [formsHint, dismissFormsHint] = useFormsHint();
  // Reloaded from disk (another app changed the file): what was kept
  // unsaved here is dropped.
  const dropUnsaved = useRef(() => {});
  dropUnsaved.current = () => {
    notes.discard();
    form.reset();
  };
  useEffect(() => {
    const on = (e: Event) => (e as CustomEvent<string>).detail === meta.id && dropUnsaved.current();
    window.addEventListener(RELOADED_EVENT, on);
    return () => window.removeEventListener(RELOADED_EVENT, on);
  }, [meta.id]);
  // Form editing: adding fields (drawn as boxes) and removing them.
  const [designing, setDesigning] = useState(false);
  const [fieldKind, setFieldKind] = useState<FieldKind>("text");
  const [fieldBox, setFieldBox] = useState<FieldBox | null>(null);
  // The thumbnail comes from the first load; swapping in the display copy
  // (see usePdf) does not change it.
  const firstRef = useRef<PDFDocumentProxy | undefined>(undefined);
  if (pdf && !firstRef.current) firstRef.current = pdf;
  const firstPdf = firstRef.current;
  const view = useRef<PageViewHandle>(null);

  const [left, setLeft] = useState<LeftTab | null>(null);
  const [page, setPage] = useState(1);
  const [zoom, setZoom] = useState(1);
  const [rotation, setRotation] = useState(0);
  const [tool, setTool] = useState<Tool>("select");
  const [query, setQuery] = useState("");
  const [detailsId, setDetailsId] = useState<string | null>(null);
  const [placing, setPlacing] = useState(false);
  const [placeMode, setPlaceMode] = useState<Placement["mode"]>("me");
  const [boxes, setBoxes] = useState<PlacementBox[]>([]); // for other signers
  // Each box for another signer's options, by box id; the one whose options
  // are open; the signer whose initials the "otherInitials" tool places.
  const [boxSettings, setBoxSettings] = useState<Record<string, BoxSettings>>({});
  const [editingBox, setEditingBox] = useState<string | null>(null);
  const [ownerBox, setOwnerBox] = useState<string | null>(null);
  const [signTarget, setSignTarget] = useState<SignTarget | null>(null);
  // A document-wide view or dialog over the workspace.
  const [overlay, setOverlay] = useState<
    | { kind: "compare"; revision: number }
    | { kind: "add-ltv"; renew?: boolean }
    | { kind: "export-report" }
    | { kind: "organize" }
    | { kind: "split" }
    | { kind: "ocr" }
    | { kind: "protect" }
    | { kind: "compress" }
    | { kind: "unsign" }
    | null
  >(null);
  // Why the pages may not be organized or split, text recognized, fields
  // added or removed, the document printed: Go's reasons.
  const notEditable = v?.notEditable || null;
  const notRecognizable = v?.notRecognizable || null;
  const notDesignable = v?.notDesignable || null;
  const notPrintable = v?.notPrintable || null;
  const notAnnotatable = v?.notAnnotatable || null;

  const status: DocumentStatus = v?.status ?? "checking";
  // The document's permissions forbid copying its text (without its
  // permissions password).
  const noCopy = !!v?.encryption && !v.encryption.owner && !v.encryption.locked && !v.encryption.perms.copy;
  // Trying to copy (⌘C, Edit › Copy) says why nothing was copied; what is
  // typed in a field and text selected outside the pages (the panels)
  // still copy.
  useEffect(() => {
    if (!active || !noCopy) return;
    let last = 0;
    const elsewhere = () => {
      if (isTextField(document.activeElement)) return true;
      const sel = window.getSelection();
      const node = sel && !sel.isCollapsed ? sel.anchorNode : null;
      const at = node instanceof Element ? node : node?.parentElement;
      return !!at && !at.closest(".textLayer");
    };
    const refuse = (e: Event) => {
      if (elsewhere()) return;
      e.preventDefault();
      // ⌘C may come as a key and then as a copy event: one notice.
      if (Date.now() - last < 1000) return;
      last = Date.now();
      onError("The document's permissions don't allow copying its text. Enter its permissions password to copy it.");
    };
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "c") refuse(e);
    };
    document.addEventListener("copy", refuse);
    document.addEventListener("cut", refuse);
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("copy", refuse);
      document.removeEventListener("cut", refuse);
      window.removeEventListener("keydown", onKey);
    };
  }, [active, noCopy, onError]);

  const closeOverlay = useCallback(() => setOverlay(null), []);
  const compare = useCallback((revision: number) => setOverlay({ kind: "compare", revision }), []);
  // File menu commands for the shown tab (handled by `command`, below).
  const command = useRef<(cmd: MenuCommandName) => void>(() => {});
  useEffect(() => {
    if (!active) return;
    return onMenuCommand((cmd) => command.current(cmd));
  }, [active]);

  // A document whose every page lacks text is likely scanned: offer text
  // recognition.
  const [scanned, setScanned] = useState(false);
  useEffect(() => {
    if (!pdf || !v || notRecognizable || v.status === "checking") return;
    let live = true;
    Promise.all([ocr.available(), ocr.pagesWithoutText(meta.id)]).then(
      ([ok, pages]) => live && setScanned(ok && pages.length > 0 && pages.length === pdf.numPages),
      () => {},
    );
    return () => {
      live = false;
    };
  }, [pdf, meta.id, notRecognizable, v?.status]);
  const [scanDismissed, setScanDismissed] = useState(false);
  const [xfaDismissed, setXfaDismissed] = useState(false);

  useEffect(() => {
    // Refresh the recent-files thumbnail.
    if (firstPdf) firstPagePng(firstPdf).then((png) => png && settings.saveThumbnail(meta.path, png)).catch(() => {});
  }, [firstPdf, meta.path]);

  const goTo = useCallback(
    (p: number) => {
      if (!pdf) return;
      const next = Math.min(Math.max(p, 1), pdf.numPages);
      setPage(next);
      view.current?.scrollToPage(next);
    },
    [pdf],
  );

  const marks = useMemo<SignatureMark[]>(
    () =>
      (v?.signatures ?? []).flatMap((s) => [
        ...(s.page ? [{ id: s.fieldName, label: s.signerName, page: s.page, rect: s.rect, status: s.status }] : []),
        // Initials on the other pages are widgets of the same signature.
        ...(s.initials ?? []).map((w) => ({ id: s.fieldName, label: `${s.signerName}'s initials`, page: w.page, rect: w.rect, status: s.status })),
      ]),
    [v?.signatures],
  );

  const stopPlacing = useCallback(() => {
    setPlacing(false);
    setPlaceMode("me");
    setBoxes([]);
    setBoxSettings({});
    setEditingBox(null);
    setOwnerBox(null);
  }, []);
  // While placing, the right panel holds the placement tools: showing
  // another panel leaves placement mode.
  const showRight = useCallback(
    (t: RightTab) => {
      stopPlacing();
      setRight(t);
    },
    [stopPlacing],
  );
  // The other signers, in the order their boxes were placed, and how each
  // is shown ("Signer 2": you sign first). Labels are keyed on the names
  // alone, so changing a box's other options re-renders no page.
  const signers = useMemo(() => boxes.filter((b) => b.kind === "other"), [boxes]);
  const names = JSON.stringify(signers.map((b) => [b.id, boxSettings[b.id]?.name.trim() ?? ""]));
  const labels = useMemo(() => new Map<string, string>((JSON.parse(names) as [string, string][]).map(([id, name], i) => [id, name || `Signer ${i + 2}`])), [names]);
  const signerLabel = (id: string) => labels.get(id) ?? "";
  const initialsOf = (id: string) => boxes.filter((b) => b.kind === "otherInitials" && b.owner === id);
  // Whose initials the "otherInitials" tool places: the one chosen, else
  // the last signer placed.
  const owner = ownerBox && labels.has(ownerBox) ? ownerBox : (signers[signers.length - 1]?.id ?? null);
  // The tool in effect: "Their initials" falls back to "Box for another
  // signer" once no signer's box is left.
  const mode = placeMode === "otherInitials" && !owner ? "other" : placeMode;
  // "me": the box or field to sign opens the dialog (placement stays, so
  // cancelling it returns here); "other": the box joins the others' boxes;
  // "initials": the box replaces that page's initials box; "otherInitials":
  // that page's initials box of the signer chosen.
  const nextBox = useRef(0);
  const onPlace = useCallback(
    (t: SignTarget) => {
      if (mode === "me" || "field" in t) return setSignTarget(t);
      // "otherInitials" is the mode only while there is an owner.
      const id = String(++nextBox.current);
      const box: PlacementBox = { kind: mode, id, page: t.page, rect: t.rect, owner: mode === "otherInitials" ? (owner ?? undefined) : undefined };
      const replaces = (b: PlacementBox) =>
        b.page === t.page && ((mode === "initials" && b.kind === "initials") || (mode === "otherInitials" && b.kind === "otherInitials" && b.owner === owner));
      setBoxes((bs) => [...bs.filter((b) => !replaces(b)), box]);
      if (mode === "other") setOwnerBox(id);
    },
    [mode, owner],
  );
  // A signer's box takes their initials boxes with it.
  const onRemoveBox = useCallback((id: string) => setBoxes((bs) => bs.filter((b) => b.id !== id && b.owner !== id)), []);
  // Keyed on content: every validation event delivers new arrays, and a new
  // placement re-renders every page.
  const emptyFields = JSON.stringify((v?.emptyFields ?? []).filter((f) => f.page).map((f) => ({ name: f.name, label: f.label, page: f.page!, rect: f.rect })));
  const fields = useMemo(() => JSON.parse(emptyFields), [emptyFields]);
  // An XFA form is signed only in its own signature fields: no boxes, no
  // initials.
  const xfa = !!v?.xfa;
  const unsignable = v?.notSignable || null;
  const shownBoxes = useMemo(
    () =>
      boxes.map((b) =>
        b.kind === "other" ? { ...b, label: labels.get(b.id) } : b.kind === "otherInitials" ? { ...b, label: `Initials · ${labels.get(b.owner!)}` } : b,
      ),
    [boxes, labels],
  );
  const placement = useMemo<Placement | null>(
    () => (placing ? { mode: xfa ? "me" : mode, fieldsOnly: xfa, fields, boxes: xfa ? [] : shownBoxes, onPlace, onRemoveBox, onEditBox: setEditingBox } : null),
    [placing, mode, xfa, fields, shownBoxes, onPlace, onRemoveBox],
  );
  // The placed boxes, split: empty fields for others (with their initials
  // boxes and options), and your initials boxes.
  const at = ({ page, rect }: PlacementBox) => ({ page, rect });
  const boxSpecs = useMemo(
    () => signers.map((b): SignatureBox => boxSpec(b.page, b.rect, boxSettings[b.id] ?? defaultBoxSettings, initialsOf(b.id).map(at))),
    [boxes, signers, boxSettings],
  );
  // The other signers as the placement panel lists them.
  const signerItems = useMemo(
    () => signers.map((b) => ({ id: b.id, label: labels.get(b.id) ?? "", page: b.page, initialsPages: boxes.filter((o) => o.owner === b.id).length })),
    [signers, labels, boxes],
  );
  const initialsSpecs = useMemo(() => boxes.filter((b) => b.kind === "initials").map(at), [boxes]);

  // Before any change of the document: what is typed is filled in, and an
  // unsigned document's annotation draft joins its unsaved state (false
  // when that failed).
  const settleChanges = async () => {
    await form.settle();
    return notes.commit();
  };

  // Unsaved annotations of an unsigned document join its unsaved state
  // before a signature (the signed copy has them), page tools or text
  // recognition change it.
  const commitNotes = useRef(notes.commit);
  commitNotes.current = notes.commit;
  const settleForm = form.settle;
  const startPlacing = useCallback(async () => {
    if (unsignable) return onError(unsignable); // ⌘E on a document that can't be signed
    await settleForm();
    if (!(await commitNotes.current())) return;
    setAnnotating(false);
    setDesigning(false);
    setPlacing(true);
  }, [unsignable, settleForm, onError]);
  // Any open dialog (signing, Settings, details…) takes Escape.
  useEscape(stopPlacing, placing && active && !overlay);
  // What the tab was opened for (Finder's Services menu), once per request
  // and once the document's signatures are known.
  const handledIntent = useRef<TabIntent>();
  useEffect(() => {
    if (!intent || intent === handledIntent.current || !v) return;
    handledIntent.current = intent;
    if (intent.kind === "sign" && !unsignable) startPlacing();
    else showRight("signatures");
  }, [intent, v, unsignable, startPlacing, showRight]);
  // Keyboard: ⌘E starts placing and focuses the placement tools, where Tab
  // and Shift+Tab move between them and Enter picks one; Tab from elsewhere
  // while placing (after a drag on the page) returns to them (not while
  // typing). ⌘B shows or hides the Signatures panel. Not with a dialog open.
  const [focusTools, setFocusTools] = useState(0);
  const placingNow = useRef(placing);
  placingNow.current = placing;
  const toggleRight = (t: RightTab) => (placing || right !== t ? showRight(t) : setRight(null));
  const toggleRightNow = useRef(toggleRight);
  toggleRightNow.current = toggleRight;
  useEffect(() => {
    if (!active || overlay || !pdf) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || dialogOpen() || e.ctrlKey || e.altKey) return;
      const key = e.key.toLowerCase();
      const command = e.metaKey && !e.shiftKey;
      if (command && key === "b") {
        e.preventDefault();
        if (!e.repeat) toggleRightNow.current("signatures");
        return;
      }
      const start = command && key === "e";
      const tab = placingNow.current && e.key === "Tab" && !e.metaKey && !typingIn(e);
      if (!start && !tab) return;
      e.preventDefault();
      if (e.repeat) return;
      if (start && !placingNow.current) startPlacing();
      setFocusTools((n) => n + 1);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [active, overlay, pdf, startPlacing]);
  const stopAnnotating = useCallback(() => setAnnotating(false), []);
  useEscape(stopAnnotating, annotating && active && !overlay && !placing);
  const startAnnotating = () => {
    stopPlacing();
    setDesigning(false);
    setAnnotating(true);
    setRight("comments");
  };
  // Delete removes the selected annotation (not while typing), when the
  // Comments panel would offer to.
  const deletable = !!notes.items.find((i) => i.id === notes.selected)?.deletable;
  useEffect(() => {
    if (!annotating || !active || !deletable) return;
    const onKey = (e: KeyboardEvent) => {
      if ((e.key === "Delete" || e.key === "Backspace") && !typingIn(e)) {
        e.preventDefault();
        notes.remove(notes.selected!);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [annotating, active, notes.selected, notes.remove, deletable]);
  const docState = useDocState(meta.id);
  // ⌘S: an unsigned document's changes (annotations, pages, recognized
  // text, form values) are written into its file; a signed one's
  // annotations are saved as a new copy, which keeps its signatures as they
  // are, and its form values (a change its signatures allow) into its file.
  // Before either save: what is typed is filled in; a signed document's
  // annotation changes are saved as a new copy (false: nothing else to do),
  // an unsigned one's join its unsaved state.
  const prepareSave = async () => {
    await form.settle();
    if (placing && boxSpecs.length > 0 && !(await addBoxes())) return false;
    if (alreadySigned && notes.changes > 0) {
      const doc = await notes.save();
      if (doc) {
        setAnnotating(false);
        onOpened(doc);
      }
      return false;
    }
    return notes.commit();
  };
  const saveDocument = async () => {
    if (!(await prepareSave())) return;
    try {
      await documents.save(meta.id);
    } catch (e) {
      onError(errorMessage(e));
    }
  };
  // ⇧⌘S: a copy of the file, or, with unsaved changes, Save As: they are
  // written to the new file, which the tab shows from then on.
  const saveCopy = async () => {
    if (!(await prepareSave())) return;
    try {
      const res = await documents.saveCopy(meta.id);
      if (res.doc) onMoved(res.doc);
    } catch (e) {
      onError(errorMessage(e));
    }
  };
  const startDesigning = async () => {
    if (notDesignable) return onError(notDesignable);
    if (!(await settleChanges())) return;
    stopPlacing();
    setAnnotating(false);
    setDesigning(true);
  };
  const stopDesigning = useCallback(() => {
    setDesigning(false);
    setFieldBox(null);
  }, []);
  useEscape(stopDesigning, designing && active && !overlay && !fieldBox);
  const changeForm = useCallback(
    (add: NewFormField[], remove: string[]) => formApi.change(meta.id, { add, remove }).catch((e) => onError(errorMessage(e))),
    [meta.id, onError],
  );
  const design = useMemo<FormDesign | null>(
    () => (designing ? { kind: fieldKind, spots: form.forms.allSpots, onBox: setFieldBox, onRemove: (name) => changeForm([], [name]) } : null),
    [designing, fieldKind, form.forms.allSpots, changeForm],
  );
  // Required fields still empty, named before signing.
  const missingRequired = useMemo(
    () =>
      canFill
        ? form.fields
            .flatMap((f) => {
              // Fields without a control (hidden) are not asked for.
              const spot = form.forms.spots.find((s) => s.field === f);
              return spot && missingValue(f, form.forms.valueOf(f)) ? [{ label: f.label, page: spot.page }] : [];
            })
        : [],
    [canFill, form.fields, form.forms],
  );
  const formLayer = useMemo(() => (canFill ? { ...form.forms, highlight: highlightFields } : null), [canFill, form.forms, highlightFields]);
  // One banner at a time, none while in a mode.
  const quiet = !annotating && !placing && !designing;
  // A dynamic XFA form's scripts (calculations, checks, buttons) never run.
  const xfaBanner = !!v?.xfa && !xfaDismissed && quiet;
  const scanBanner = scanned && !scanDismissed && !xfaBanner && quiet;
  const formsBanner = canFill && formsHint && !scanBanner && !xfaBanner && quiet;
  const radioGroups = useMemo(() => form.fields.filter((f) => f.kind === "radio").map((f) => f.name), [form.fields]);
  const fieldNames = useMemo(() => [...form.fields.map((f) => f.name), ...(v?.emptyFields ?? []).map((f) => f.name), ...(v?.signatures ?? []).map((s) => s.fieldName)], [form.fields, v?.emptyFields, v?.signatures]);
  const revert = () => {
    notes.discard();
    form.reset();
    documents.revert(meta.id).catch((e) => onError(errorMessage(e)));
  };
  const openPageTool = async (kind: "organize" | "split" | "ocr") => {
    const refused = kind === "ocr" ? notRecognizable : notEditable;
    if (refused) return onError(refused);
    if (!pdf) return;
    if (!(await settleChanges())) return;
    stopPlacing();
    setAnnotating(false);
    stopDesigning();
    setOverlay({ kind });
  };
  // A copy written anew (protected, smaller, without the signatures), once
  // what is typed and drawn is settled; refused with Go's reason.
  const openCopy = async (refusal: string | null, kind: "protect" | "compress" | "unsign") => {
    if (refusal) return onError(refusal);
    if (goLocked) return;
    if (!(await settleChanges())) return;
    setOverlay({ kind });
  };
  // Why the document may not be protected (signed, an XFA form): Go's reason.
  const unprotectable = v?.notProtectable || null;
  const openProtect = () => openCopy(unprotectable, "protect");
  // A smaller copy is a rewrite, refused as organizing is (signed, XFA,
  // permissions).
  const openCompress = () => openCopy(notEditable, "compress");
  // A copy without the signatures (none, an XFA form, permissions).
  const openUnsign = () => openCopy(v?.notUnsignable || null, "unsign");
  command.current = (cmd) => {
    if (cmd === "protect") openProtect();
    else if (cmd === "unsign") openUnsign();
    else if (cmd === "compress") openCompress();
    else if (cmd === "add-ltv" || cmd === "export-report") setOverlay({ kind: cmd });
    else if (cmd === "organize" || cmd === "split" || cmd === "ocr") openPageTool(cmd);
    else if (cmd === "save") saveDocument();
    else if (cmd === "save-copy") saveCopy();
  };

  // The boxes placed for others (with their initials) join the document's
  // unsaved state, without a signature: ⌘S writes them into the file, ⇧⌘S
  // into another; changes are settled first, as before any change of the
  // document. False when they could not be added.
  const addBoxes = async () => {
    if (!(await settleChanges())) return false;
    try {
      const err = await signing.addBoxes(meta.id, boxSpecs);
      if (err) {
        onError(err.message);
        return false;
      }
      stopPlacing();
      return true;
    } catch (e) {
      onError(errorMessage(e));
      return false;
    }
  };

  // Keep showing the open signature while a revalidation replaces the list.
  const lastDetails = useRef<Signature | null>(null);
  const found = detailsId ? (v?.signatures.find((s) => s.fieldName === detailsId) ?? null) : null;
  if (found) lastDetails.current = found;
  const details = detailsId ? (found ?? lastDetails.current) : null;

  const fitWidth = () => {
    if (!sizes.length || !view.current) return;
    const widest = Math.max(...sizes.map((s) => rotated(s, rotation).width));
    setZoom(clampZoom(view.current.contentWidth() / widest));
  };

  const zoomIn = () => setZoom(nextZoomIn);
  const zoomOut = () => setZoom(nextZoomOut);

  const run = (p: Promise<unknown>) => p.catch((e) => onError(errorMessage(e)));
  const saveAttachment = (a: Attachment) => run(documents.saveAttachment(a.name, a.content));
  const verify = () => run(validation.validate(meta.id));

  const shownRight = placing ? null : right;
  const toggleLeft = (t: LeftTab) => setLeft((cur) => (cur === t ? null : t));

  return (
    <div className="relative flex h-full">
      <Rail>
        <RailButton label="Pages" active={left === "pages"} onClick={() => toggleLeft("pages")}>
          <LayoutGrid />
        </RailButton>
        <RailButton label="Search" active={left === "search"} onClick={() => toggleLeft("search")}>
          <Search />
        </RailButton>
        <RailButton label="Outline" active={left === "outline"} onClick={() => toggleLeft("outline")}>
          <ListTree />
        </RailButton>
        <RailButton label="Attachments" active={left === "attachments"} onClick={() => toggleLeft("attachments")}>
          <Paperclip />
        </RailButton>
      </Rail>

      <div className="flex min-w-0 flex-1 overflow-hidden rounded-t-2xl border border-b-0 border-line bg-bg">
        {error ? (
          <OpenError message={error} />
        ) : locked && !pdf ? (
          <PasswordPrompt docId={meta.id} name={meta.name} />
        ) : !pdf ? (
          <div className="flex flex-1 items-center justify-center text-fg-muted">Opening…</div>
        ) : (
          <>
            {left && (
              <LeftPanel
                tab={left}
                pdf={pdf}
                sizes={sizes}
                page={page}
                onGoTo={goTo}
                query={query}
                onQuery={setQuery}
                onSaveAttachment={saveAttachment}
                onOrganize={() => openPageTool("organize")}
                organizeDisabled={notEditable}
              />
            )}

            <div
              className={cx("flex min-w-0 flex-1 flex-col", noCopy && "[&_.textLayer]:select-none")}
            >
              <DocToolbar
                status={status}
                signatureCount={v?.signatures.length || v?.signedCount || 0}
                pageCount={pdf.numPages}
                page={page}
                onPage={goTo}
                zoom={zoom}
                canZoomIn={zoom < MAX_ZOOM}
                canZoomOut={zoom > MIN_ZOOM}
                onZoomIn={zoomIn}
                onZoomOut={zoomOut}
                onZoomReset={() => setZoom(1)}
                tool={tool}
                onTool={setTool}
                onFitWidth={fitWidth}
                onRotate={() => setRotation((r) => (r + 90) % 360)}
                onPrint={() => run(documents.print(meta.id))}
                printDisabled={notPrintable}
                onShare={(el) => run(documents.share(meta.id, el))}
                designing={designing}
                onDesign={() => (designing ? stopDesigning() : startDesigning())}
                highlightFields={canFill ? highlightFields : null}
                onHighlightFields={() => setHighlightFields((h) => !h)}
                onStatusClick={() => showRight("signatures")}
                placing={placing}
                signDisabled={unsignable}
                signHidden={!!v?.encryption}
                onSign={() => (placing ? stopPlacing() : startPlacing())}
                annotating={annotating}
                onAnnotate={() => (annotating ? stopAnnotating() : startAnnotating())}
                annotateDisabled={notAnnotatable}
                designDisabled={notDesignable}
                recognizeDisabled={notRecognizable}
                onRecognize={() => openPageTool("ocr")}
              />
              {docState.changes > 0 && (
                <div className="flex items-center justify-center gap-3 border-y border-accent/30 bg-accent/8 px-3 py-1.5 text-xs">
                  <span>
                    {docState.changes} unsaved change{docState.changes === 1 ? "" : "s"} to this document, kept until you save (⌘S).
                    {alreadySigned && " No signature covers them: they show as unsigned changes after the last signature until someone signs again."}
                  </span>
                  <Button size="sm" variant="primary" onClick={saveDocument}>
                    Save
                  </Button>
                  <Button size="sm" variant="ghost" onClick={revert}>
                    Discard
                  </Button>
                </div>
              )}
              {xfaBanner && (
                <DismissibleBanner icon={<Info className="size-4 text-accent" />} onDismiss={() => setXfaDismissed(true)}>
                  <span>This is an XFA form. Its embedded scripts are disabled, so calculations, checks and buttons that rely on them do not run.</span>
                </DismissibleBanner>
              )}
              {scanBanner && (
                <DismissibleBanner icon={<ScanText className="size-4 text-accent" />} onDismiss={() => setScanDismissed(true)}>
                  <span>This document looks scanned: its text can't be searched or selected yet.</span>
                  <Button size="sm" variant="primary" onClick={() => openPageTool("ocr")}>
                    Recognize text…
                  </Button>
                </DismissibleBanner>
              )}
              {formsBanner && (
                <DismissibleBanner icon={<Highlighter className="size-4 text-accent" />} onDismiss={dismissFormsHint}>
                  <span>This document has form fields you can fill in.</span>
                  <span className="flex items-center gap-2">
                    Highlight fields
                    <Switch checked={highlightFields} onChange={setHighlightFields} label="Highlight fields" />
                  </span>
                </DismissibleBanner>
              )}
              {annotating && (
                <div className="flex flex-wrap items-center justify-center gap-x-3 gap-y-1.5 border-y border-accent/30 bg-accent/8 px-3 py-1.5 text-xs">
                  {canAnnotate ? (
                    <>
                      <SegmentedControl<AnnotTool>
                        value={notes.tool}
                        onChange={notes.setTool}
                        options={[
                          { value: "select", label: "Select" },
                          { value: "highlight", label: "Highlight" },
                          { value: "note", label: "Comment" },
                          { value: "ink", label: "Draw" },
                        ]}
                      />
                      {notes.tool !== "select" && <Swatches value={notes.color} onChange={notes.setColor} />}
                      <span>{annotateHint[notes.tool]}</span>
                    </>
                  ) : (
                    <span className="text-warning">{v?.notAnnotatable}</span>
                  )}
                  {notes.changes > 0 && (
                    <Button size="sm" variant="primary" onClick={saveDocument}>
                      {alreadySigned ? "Save annotated copy" : "Save (⌘S)"}
                    </Button>
                  )}
                  <span className="text-fg-muted">Esc leaves.</span>
                </div>
              )}
              {designing && (
                <div className="flex flex-wrap items-center justify-center gap-x-3 gap-y-1.5 border-y border-accent/30 bg-accent/8 px-3 py-1.5 text-xs">
                  <SegmentedControl<FieldKind> value={fieldKind} onChange={setFieldKind} options={fieldKinds} />
                  <span>Drag a box (or click) where the new field goes; × removes a field. Changes are saved with ⌘S.</span>
                  <span className="text-fg-muted">Esc leaves.</span>
                </div>
              )}
              <PageView
                ref={view}
                pdf={pdf}
                sizes={sizes}
                zoom={zoom}
                rotation={rotation}
                tool={tool}
                highlight={left === "search" ? query : ""}
                marks={marks}
                onMark={setDetailsId}
                onCurrentPage={setPage}
                onZoom={setZoom}
                placement={placement}
                annotate={annotating || notes.changes > 0 ? notes.annotate : null}
                pendingAnnots={notes.pending}
                existingAnnots={notes.existing}
                selectedAnnot={notes.selected}
                forms={formLayer}
                design={design}
              />
            </div>

            {(placing || right) && (
              <aside className="relative z-10 flex w-80 shrink-0 flex-col border-l border-line bg-bg">
                {placing ? (
                  <PlacementPanel
                    xfa={xfa}
                    shownFields={fields.length}
                    emptyFields={v?.emptyFields ?? []}
                    signable={!unsignable}
                    onSignField={setSignTarget}
                    onGoTo={goTo}
                    mode={mode}
                    onMode={setPlaceMode}
                    focusKey={focusTools}
                    signers={signerItems}
                    owner={owner}
                    onOwner={setOwnerBox}
                    onEditSigner={setEditingBox}
                    onRemoveSigner={onRemoveBox}
                    initialsPages={initialsSpecs.length}
                    signed={alreadySigned}
                    onAddBoxes={addBoxes}
                    onCancel={stopPlacing}
                  />
                ) : right === "signatures" ? (
                  <SignaturesPanel
                    status={status}
                    validation={v}
                    onGoTo={goTo}
                    onDetails={setDetailsId}
                    onVerify={verify}
                    onSignField={setSignTarget}
                    onAddLtv={(renew) => setOverlay({ kind: "add-ltv", renew })}
                    onCompare={compare}
                    onExport={() => setOverlay({ kind: "export-report" })}
                    onUnsign={openUnsign}
                  />
                ) : right === "comments" ? (
                  <CommentsPanel
                    items={notes.items}
                    loading={notes.loading}
                    selected={notes.selected}
                    onSelect={notes.setSelected}
                    onGoTo={goTo}
                    onContents={notes.setContents}
                    onColor={notes.recolour}
                    onDelete={notes.remove}
                    locked={v?.notAnnotatable || null}
                    signed={alreadySigned}
                    changes={notes.changes}
                    onSave={saveDocument}
                    onDiscard={notes.discard}
                  />
                ) : (
                  <InfoPanel
                    meta={meta}
                    pdf={pdf}
                    onReveal={() => run(documents.reveal(meta.id))}
                    encryption={v?.encryption ?? null}
                    onProtect={unprotectable ? null : openProtect}
                  />
                )}
              </aside>
            )}
          </>
        )}
      </div>

      <Rail>
        <RailButton label="Signatures (⌘B)" active={shownRight === "signatures"} onClick={() => toggleRight("signatures")}>
          <ShieldCheck />
        </RailButton>
        <RailButton label="Comments" active={shownRight === "comments"} onClick={() => toggleRight("comments")}>
          <MessageSquare />
        </RailButton>
        <RailButton label="Document properties" active={shownRight === "info"} onClick={() => toggleRight("info")}>
          <Info />
        </RailButton>
      </Rail>

      <SignatureDetails
        docId={meta.id}
        signature={details}
        revisions={v?.revisions ?? []}
        onClose={() => setDetailsId(null)}
        onCompare={(n) => {
          setDetailsId(null);
          compare(n);
        }}
      />
      {overlay?.kind === "compare" && v && v.revisions.length > 1 && (
        <CompareView meta={meta} revisions={v.revisions} signatures={v.signatures} initial={overlay.revision} onClose={closeOverlay} />
      )}
      {overlay?.kind === "add-ltv" && <AddLtvDialog doc={meta} renew={overlay.renew} onClose={closeOverlay} onOpened={onOpened} />}
      {overlay?.kind === "export-report" && <ExportReportDialog doc={meta} onClose={closeOverlay} />}
      {overlay?.kind === "organize" && pdf && (
        <OrganizeView
          meta={meta}
          pdf={pdf}
          onClose={closeOverlay}
          onOpened={onOpened}
          onError={onError}
          onSplit={() => setOverlay({ kind: "split" })}
        />
      )}
      {overlay?.kind === "split" && pdf && <SplitDialog doc={meta} pageCount={pdf.numPages} onClose={closeOverlay} onOpened={onOpened} />}
      {overlay?.kind === "ocr" && pdf && <OcrDialog doc={meta} pageCount={pdf.numPages} onClose={closeOverlay} />}
      {overlay?.kind === "compress" && <CompressDialog doc={meta} encrypted={!!v?.encryption} onClose={closeOverlay} onOpened={onOpened} />}
      {overlay?.kind === "unsign" && <UnsignDialog doc={meta} signedCount={v?.signedCount ?? 0} onClose={closeOverlay} onOpened={onOpened} />}
      {overlay?.kind === "protect" && <ProtectDialog doc={meta} encryption={v?.encryption ?? null} onClose={closeOverlay} onOpened={onOpened} />}
      <NewFieldDialog
        kind={fieldKind}
        box={fieldBox}
        names={fieldNames}
        groups={radioGroups}
        onClose={() => setFieldBox(null)}
        onAdd={(f) => {
          setFieldBox(null);
          changeForm([f], []);
        }}
      />
      <BoxOptions
        open={!!editingBox && signers.some((b) => b.id === editingBox)}
        label={editingBox ? signerLabel(editingBox) : ""}
        settings={(editingBox && boxSettings[editingBox]) || defaultBoxSettings}
        fields={form.fields}
        drawnPages={editingBox ? initialsOf(editingBox).length : 0}
        onChange={(st) => editingBox && setBoxSettings((all) => ({ ...all, [editingBox]: st }))}
        onClose={() => setEditingBox(null)}
      />
      <SignDialog
        doc={meta}
        target={signTarget}
        boxes={xfa ? [] : boxSpecs}
        initialsBoxes={xfa ? [] : initialsSpecs}
        canCertify={!alreadySigned}
        xfa={xfa}
        emptyFields={v?.emptyFields ?? []}
        missingRequired={missingRequired}
        onShowField={(p) => {
          setSignTarget(null);
          stopPlacing();
          goTo(p);
        }}
        onClose={() => setSignTarget(null)}
        onSigned={(m) => {
          stopPlacing();
          onOpened(m);
        }}
      />
    </div>
  );
}

const annotateHint: Record<AnnotTool, string> = {
  select: "Click an annotation to edit or delete it.",
  highlight: "Select text to highlight it.",
  note: "Click where the comment goes.",
  ink: "Draw on the page.",
};

function OpenError({ message }: { message: string }) {
  return (
    <div className="flex flex-1 items-center justify-center pb-10">
      <EmptyState tone="error" icon={<AlertTriangle className="size-5" />} title="This PDF could not be opened" detail={message} />
    </div>
  );
}

/** Asks for the password of a document that needs one to open. */
function PasswordPrompt({ docId, name }: { docId: string; name: string }) {
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const submit = async () => {
    if (!pw || busy) return;
    setBusy(true);
    setMessage("");
    try {
      if (!(await documents.unlock(docId, pw)).ok) {
        setMessage("That password is not correct.");
        setPw("");
      }
    } catch (e) {
      setMessage(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="flex flex-1 items-center justify-center pb-10">
      <div className="flex w-80 flex-col items-center gap-3 text-center">
        <span className="flex size-10 items-center justify-center rounded-full bg-surface-2 text-fg-muted">
          <Lock className="size-5" />
        </span>
        <div>
          <p className="font-medium">This document is protected with a password</p>
          <p className="mt-1 text-xs break-all text-fg-muted">Enter the password to open {name}.</p>
        </div>
        <div className="flex w-full gap-2">
          <PasswordInput value={pw} onChange={setPw} onEnter={submit} autoFocus placeholder="Password" className="min-w-0 flex-1" />
          <Button size="sm" variant="primary" disabled={!pw || busy} onClick={submit}>
            Open
          </Button>
        </div>
        {message && <p className="text-xs text-invalid">{message}</p>}
        <p className="text-xs text-fg-muted">The password is kept in memory only, while the document is open.</p>
      </div>
    </div>
  );
}

/** A notice above the pages, with a button that hides it. */
function DismissibleBanner({ icon, onDismiss, children }: { icon: ReactNode; onDismiss: () => void; children: ReactNode }) {
  return (
    <div className="flex items-center justify-center gap-3 border-y border-accent/30 bg-accent/8 px-3 py-1.5 text-xs">
      {icon}
      {children}
      <IconButton label="Dismiss" className="size-6" onClick={onDismiss}>
        <X className="size-3.5" />
      </IconButton>
    </div>
  );
}
