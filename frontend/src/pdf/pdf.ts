// PDF.js layer: loading, page layout, rendering, text, search, outline,
// attachments, metadata and signature widgets. PDF scripting is never enabled
// (pdf.sandbox.mjs is not loaded), so JavaScript inside documents never runs.
import { useEffect, useRef, useState, type RefObject } from "react";
import { docState, useDocState } from "../api/docstate";
import { passwords, usePasswordsVersion } from "../api/passwords";
import { useOpenedByGo } from "../api/validation";
import { getDocument, GlobalWorkerOptions, PDFDateString, TextLayer } from "pdfjs-dist";
import type { PDFDocumentLoadingTask, PDFDocumentProxy, PDFPageProxy } from "pdfjs-dist";
import workerUrl from "pdfjs-dist/build/pdf.worker.min.mjs?url";
import { errorMessage } from "../format";

GlobalWorkerOptions.workerSrc = workerUrl;

export type { PDFDocumentProxy };

const tasks = new Map<string, PDFDocumentLoadingTask>();
// The URL each loaded document was loaded from (releasePdf).
const urls = new WeakMap<PDFDocumentProxy, string>();

/**
 * The document's URL: the file, its display copy (view), its draft with
 * unsaved annotation changes (draft) or its first `upto` bytes (a signed
 * revision); upto -1 is the file under its own URL, so a view that outlives
 * the tab's document (comparing) is not released with it.
 */
const docUrl = (id: string, view: number, upto = 0, draft = 0) => {
  // The document as it is now: its unsaved state, or the file as last saved
  // (gen only makes the URL new, so nothing loaded before is reused).
  const { edit, gen } = docState(id);
  const q = new URLSearchParams();
  if (edit) q.set("edit", String(edit));
  else if (gen) q.set("gen", String(gen));
  if (upto > 0) q.set("upto", String(upto));
  else if (upto < 0) q.set("file", "");
  else if (draft) q.set("draft", String(draft));
  // A display copy is made over the state it shows (Go serves it only with it).
  else if (view) q.set("view", String(view));
  const s = q.toString();
  return s ? `/doc/${id}?${s}` : `/doc/${id}`;
};

/**
 * Loads the document served by Go at /doc/{id}, its display copy
 * (?view=…, see api/validation.ts) or a signed revision (?upto=…, a
 * revision's end, see api/validation.ts); cached until closePdf(id).
 */
export function loadPdf(id: string, view = 0, upto = 0, draft = 0): Promise<PDFDocumentProxy> {
  const url = docUrl(id, view, upto, draft);
  let task = tasks.get(url);
  if (!task) {
    const t = getDocument({ url, enableXfa: false });
    task = t;
    // An encrypted document: the passwords known when PDF.js asks, in turn.
    let tries: string[] | undefined;
    let tried = "";
    t.onPassword = (update: (pw: string) => void) => {
      tries ??= passwords.forDoc(id);
      const next = tries.shift();
      if (next === undefined) {
        // Failing: a password given from now on gets a new task, not this one.
        if (tasks.get(url) === t) tasks.delete(url);
        throw new LockedError();
      }
      update((tried = next));
    };
    t.promise.then(
      (pdf) => {
        urls.set(pdf, url);
        if (tried) passwords.opened(id, tried);
      },
      () => {
        // Not kept (a password given later opens it), and its worker ended.
        if (tasks.get(url) === t) tasks.delete(url);
        t.destroy();
      },
    );
    tasks.set(url, task);
  }
  // PDF.js rejects with its own PasswordException ("No password given",
  // "Incorrect Password") once onPassword gives up, not with the error
  // thrown there.
  return task.promise.catch((e) => {
    throw e?.name === "PasswordException" ? new LockedError() : e;
  });
}

/** A document that needs a password none of those given opens. */
export class LockedError extends Error {
  constructor() {
    super("The document is protected with a password.");
    this.name = "LockedError";
  }
}

function dropTask(url: string) {
  tasks.get(url)?.destroy();
  tasks.delete(url);
}

/** Releases a loaded document nothing shows any more (from the URL it was loaded from, whatever edits or saves came since). */
export function releasePdf(pdf: PDFDocumentProxy | undefined) {
  const url = pdf && urls.get(pdf);
  if (url) dropTask(url);
}

export function closePdf(id: string) {
  for (const url of [...tasks.keys()]) if (url === `/doc/${id}` || url.startsWith(`/doc/${id}?`)) dropTask(url);
}

/**
 * The document for a tab. When `view` changes, the previous document stays
 * on screen until the new one has loaded, then it is released; a view that
 * fails to load (superseded) is ignored.
 */
export function usePdf(id: string, view = 0, upto = 0, draft = 0) {
  // Loads again when the document changes (an edit, a save in place), and
  // when a password is given.
  const { edit, gen } = useDocState(id);
  const pwVersion = usePasswordsVersion();
  // Go opened it with the passwords it keeps for its protection: PDF.js may
  // try the others given this session.
  const goOpened = useOpenedByGo(id);
  const [state, setState] = useState<{ pdf?: PDFDocumentProxy; error?: string; locked?: boolean; url?: string }>({});
  const wanted = useRef("");
  useEffect(() => {
    let live = true;
    const url = docUrl(id, view, upto, draft);
    wanted.current = url;
    loadPdf(id, view, upto, draft).then(
      (pdf) => {
        if (!live) {
          // Superseded before it loaded: a display copy or draft nothing
          // shows (unless it is wanted again).
          if (!upto && wanted.current !== url) dropTask(url);
          return;
        }
        setState((prev) => {
          // Release the replaced document once React has moved off it.
          if (prev.url && prev.url !== url) setTimeout(() => dropTask(prev.url!), 1000);
          return { pdf, url };
        });
      },
      (e) => {
        if (!live) return;
        if (e instanceof LockedError) setState({ locked: true });
        else if ((view || draft || edit) && !upto) dropTask(url);
        else setState({ error: errorMessage(e) });
      },
    );
    return () => {
      live = false;
    };
    // A password given, or Go opening it, loads it again (a no-op once
    // loaded: the task is cached).
  }, [id, view, upto, draft, edit, gen, pwVersion, goOpened]);
  return state;
}

export interface PageSize {
  width: number;
  height: number;
}

const sizeOf = (p: PDFPageProxy): PageSize => {
  const vp = p.getViewport({ scale: 1 });
  return { width: vp.width, height: vp.height };
};

/**
 * Page sizes in PDF points (page /Rotate applied), for every page. Every page
 * first gets page 1's size so the view can render immediately; the real sizes
 * replace them once all pages are known.
 */
export function usePageSizes(pdf?: PDFDocumentProxy): PageSize[] {
  const [sizes, setSizes] = useState<PageSize[]>([]);
  useEffect(() => {
    if (!pdf) return;
    let live = true;
    pdf.getPage(1).then((p) => {
      if (!live) return;
      const first = sizeOf(p);
      setSizes(Array.from({ length: pdf.numPages }, () => first));
      if (pdf.numPages > 1) {
        Promise.all(Array.from({ length: pdf.numPages }, (_, i) => pdf.getPage(i + 1).then(sizeOf))).then((s) => live && setSizes(s));
      }
    });
    return () => {
      live = false;
    };
  }, [pdf]);
  return sizes;
}

/** Size of a page box after an extra rotation in degrees (0/90/180/270). */
export function rotated(size: PageSize, rotation: number): PageSize {
  return rotation % 180 === 0 ? size : { width: size.height, height: size.width };
}

function viewportFor(page: PDFPageProxy, scale: number, rotation: number) {
  return page.getViewport({ scale, rotation: (page.rotate + rotation) % 360 });
}

/**
 * Largest canvas drawn, in device pixels: past a limit WebKit leaves a canvas blank. A larger page (a high zoom) is
 * drawn at a lower resolution.
 */
const MAX_CANVAS_PIXELS = 1 << 25;

/**
 * Renders page into canvas at CSS scale `scale`, sharp on HiDPI screens. The page is drawn into a canvas of its own
 * and copied over once done, so the canvas keeps showing the previous drawing (stretched, after a zoom) in the
 * meantime instead of going blank. A canvas marked `data-fill` is sized by its CSS; others get the page's size.
 */
function renderPage(page: PDFPageProxy, canvas: HTMLCanvasElement, scale: number, rotation: number): { promise: Promise<void>; cancel: () => void } {
  const vp = viewportFor(page, scale, rotation);
  const area = vp.width * vp.height;
  let dpr = window.devicePixelRatio || 1;
  if (area * dpr * dpr > MAX_CANVAS_PIXELS) dpr = Math.sqrt(MAX_CANVAS_PIXELS / area);
  const off = document.createElement("canvas");
  off.width = Math.floor(vp.width * dpr);
  off.height = Math.floor(vp.height * dpr);
  const task = page.render({ canvas: off, viewport: vp, transform: dpr === 1 ? undefined : [dpr, 0, 0, dpr, 0, 0] });
  const promise = task.promise
    .then(() => {
      // Resized and drawn in one go: nothing is painted in between.
      canvas.width = off.width;
      canvas.height = off.height;
      if (!canvas.hasAttribute("data-fill")) {
        canvas.style.width = `${vp.width}px`;
        canvas.style.height = `${vp.height}px`;
      }
      canvas.getContext("2d")?.drawImage(off, 0, 0);
    })
    .finally(() => {
      off.width = off.height = 0; // free its memory now
    });
  return { promise, cancel: () => task.cancel() };
}

/**
 * Renders page `pageNumber` into `canvas` while `enabled`, and its text layer
 * into `text` when given. A new zoom draws the page again (the previous
 * drawing stays until then) and moves the text layer's spans without laying
 * them out again. The page's resources are freed once it is disabled.
 * Returns a counter that increases each time the text layer is laid out.
 */
export function useRenderedPage(
  pdf: PDFDocumentProxy,
  pageNumber: number,
  scale: number,
  rotation: number,
  enabled: boolean,
  canvas: RefObject<HTMLCanvasElement | null>,
  text?: RefObject<HTMLElement | null>,
) {
  const [textDone, setTextDone] = useState(0);
  const scaleRef = useRef(scale);
  scaleRef.current = scale;
  const layer = useRef<{ layer: TextLayer; page: PDFPageProxy; ready: boolean } | null>(null);

  // The drawing, at every zoom.
  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    let task: ReturnType<typeof renderPage> | undefined;
    pdf.getPage(pageNumber).then((p) => {
      if (cancelled || !canvas.current) return;
      task = renderPage(p, canvas.current, scale, rotation);
      task.promise.catch(() => {}); // cancelled renders reject
    });
    return () => {
      cancelled = true;
      task?.cancel();
    };
  }, [pdf, pageNumber, scale, rotation, enabled, canvas]);

  // The text layer, laid out once per page and rotation.
  useEffect(() => {
    if (!enabled || !text) return;
    let cancelled = false;
    pdf.getPage(pageNumber).then((p) => {
      if (cancelled || !text.current) return;
      text.current.replaceChildren();
      const l = new TextLayer({ textContentSource: p.streamTextContent(), container: text.current, viewport: viewportFor(p, scaleRef.current, rotation) });
      const entry = { layer: l, page: p, ready: false };
      layer.current = entry;
      l.render().then(
        () => {
          if (cancelled) return;
          entry.ready = true;
          // Zoomed while it was laid out.
          l.update({ viewport: viewportFor(p, scaleRef.current, rotation) });
          setTextDone((n) => n + 1);
        },
        () => {},
      );
    });
    return () => {
      cancelled = true;
      layer.current?.layer.cancel();
      layer.current = null;
    };
  }, [pdf, pageNumber, rotation, enabled, text]);

  // A new zoom moves the spans already laid out.
  useEffect(() => {
    const l = layer.current;
    if (l?.ready) l.layer.update({ viewport: viewportFor(l.page, scale, rotation) });
  }, [scale, rotation]);

  // Pages scrolled away drop their cached operator lists (not at each zoom:
  // drawing again would parse the page again).
  useEffect(() => {
    if (!enabled) return;
    return () => {
      pdf.getPage(pageNumber).then(
        (p) => p.cleanup(),
        () => {},
      );
    };
  }, [pdf, pageNumber, enabled]);

  return textDone;
}

export interface BoxRect {
  left: number;
  top: number;
  width: number;
  height: number;
}

/**
 * Converts rectangles in PDF user space ([x1, y1, x2, y2], as in /Rect) to
 * CSS pixels on the rendered page box at `scale` and extra `rotation`.
 */
export function useViewportRects(pdf: PDFDocumentProxy, pageNumber: number, scale: number, rotation: number, rects: number[][]): BoxRect[] {
  const [boxes, setBoxes] = useState<BoxRect[]>([]);
  useEffect(() => {
    if (rects.length === 0) {
      setBoxes([]);
      return;
    }
    let live = true;
    pdf.getPage(pageNumber).then((p) => {
      if (!live) return;
      setBoxes(viewportRects(viewportFor(p, scale, rotation), rects));
    });
    return () => {
      live = false;
    };
  }, [pdf, pageNumber, scale, rotation, rects]);
  return boxes;
}

export type PageViewport = ReturnType<PDFPageProxy["getViewport"]>;

/** The page's viewport at `scale` and extra `rotation`, to convert between PDF user space and the page's CSS pixels; null until known. */
export function usePageViewport(pdf: PDFDocumentProxy, pageNumber: number, scale: number, rotation: number): PageViewport | null {
  const [vp, setVp] = useState<PageViewport | null>(null);
  useEffect(() => {
    let live = true;
    pdf.getPage(pageNumber).then((p) => live && setVp(viewportFor(p, scale, rotation)));
    return () => {
      live = false;
    };
  }, [pdf, pageNumber, scale, rotation]);
  return vp;
}

/** Converts rectangles in PDF user space ([x1, y1, x2, y2]) to CSS pixels on a page drawn with viewport vp. */
export function viewportRects(vp: PageViewport, rects: number[][]): BoxRect[] {
  return rects.map((r) => {
    const [x1, y1] = vp.convertToViewportPoint(r[0], r[1]) as number[];
    const [x2, y2] = vp.convertToViewportPoint(r[2], r[3]) as number[];
    return { left: Math.min(x1, x2), top: Math.min(y1, y2), width: Math.abs(x2 - x1), height: Math.abs(y2 - y1) };
  });
}

/** Converts a box in a page's CSS pixels (as drawn at scale and rotation) to a PDF user-space rectangle [x1 y1 x2 y2]. */
export async function toPdfRect(pdf: PDFDocumentProxy, pageNumber: number, scale: number, rotation: number, box: BoxRect): Promise<number[]> {
  const vp = viewportFor(await pdf.getPage(pageNumber), scale, rotation);
  const [x1, y1] = vp.convertToPdfPoint(box.left, box.top) as number[];
  const [x2, y2] = vp.convertToPdfPoint(box.left + box.width, box.top + box.height) as number[];
  return [Math.min(x1, x2), Math.min(y1, y2), Math.max(x1, x2), Math.max(y1, y2)];
}

/** The page's own /Rotate (0, 90, 180 or 270), not the viewer's rotation. */
export async function pageRotation(pdf: PDFDocumentProxy, pageNumber: number): Promise<number> {
  return (await pdf.getPage(pageNumber)).rotate;
}

/** Marks text-layer spans that contain query (case-insensitive). */
export function highlightSpans(container: HTMLElement, query: string) {
  const q = query.trim().toLocaleLowerCase();
  for (const span of container.querySelectorAll("span")) {
    span.classList.toggle("highlight", q !== "" && (span.textContent ?? "").toLocaleLowerCase().includes(q));
  }
}

// ---- Search -----------------------------------------------------------------

const pageTexts = new WeakMap<PDFDocumentProxy, Promise<string[]>>();

function documentText(pdf: PDFDocumentProxy): Promise<string[]> {
  let t = pageTexts.get(pdf);
  if (!t) {
    t = Promise.all(
      Array.from({ length: pdf.numPages }, async (_, i) => {
        const content = await (await pdf.getPage(i + 1)).getTextContent();
        return content.items.map((it) => ("str" in it ? it.str + (it.hasEOL ? "\n" : "") : "")).join("");
      }),
    );
    pageTexts.set(pdf, t);
  }
  return t;
}

export interface SearchHit {
  page: number;
  snippet: { before: string; match: string; after: string };
}

export async function searchDocument(pdf: PDFDocumentProxy, query: string, limit = 200): Promise<SearchHit[]> {
  const q = query.trim().toLocaleLowerCase();
  if (q.length < 2) return [];
  const texts = await documentText(pdf);
  const hits: SearchHit[] = [];
  texts.forEach((text, i) => {
    const lower = text.toLocaleLowerCase();
    for (let at = lower.indexOf(q); at >= 0 && hits.length < limit; at = lower.indexOf(q, at + q.length)) {
      const flat = (s: string) => s.replace(/\s+/g, " ");
      hits.push({
        page: i + 1,
        snippet: {
          before: flat(text.slice(Math.max(0, at - 40), at)).trimStart(),
          match: text.slice(at, at + q.length),
          after: flat(text.slice(at + q.length, at + q.length + 60)).trimEnd(),
        },
      });
    }
  });
  return hits;
}

// ---- Outline, attachments, metadata --------------------------------------------

export interface OutlineNode {
  title: string;
  page: number | null;
  children: OutlineNode[];
}

type RawOutline = Awaited<ReturnType<PDFDocumentProxy["getOutline"]>>;

export async function outline(pdf: PDFDocumentProxy): Promise<OutlineNode[]> {
  const resolve = async (dest: unknown): Promise<number | null> => {
    try {
      const explicit = typeof dest === "string" ? await pdf.getDestination(dest) : dest;
      if (!Array.isArray(explicit) || !explicit[0]) return null;
      const ref = explicit[0];
      return typeof ref === "number" ? ref + 1 : (await pdf.getPageIndex(ref)) + 1;
    } catch {
      return null;
    }
  };
  const walk = async (items: NonNullable<RawOutline>): Promise<OutlineNode[]> =>
    Promise.all(items.map(async (it) => ({ title: it.title, page: await resolve(it.dest), children: await walk(it.items ?? []) })));
  const raw = await pdf.getOutline();
  return raw ? walk(raw) : [];
}

export interface Attachment {
  name: string;
  description?: string;
  content: Uint8Array;
}

export async function attachments(pdf: PDFDocumentProxy): Promise<Attachment[]> {
  type Raw = { filename: string; content: Uint8Array; description?: string };
  const raw = (await pdf.getAttachments()) as Record<string, Raw> | Map<string, Raw> | null;
  if (!raw) return [];
  const values = raw instanceof Map ? [...raw.values()] : Object.values(raw);
  return values.map((a) => ({ name: a.filename, description: a.description, content: a.content }));
}

export interface DocInfo {
  title?: string;
  author?: string;
  subject?: string;
  creator?: string;
  producer?: string;
  created?: Date;
  modified?: Date;
  pdfVersion?: string;
}

export async function metadata(pdf: PDFDocumentProxy): Promise<DocInfo> {
  const { info } = await pdf.getMetadata();
  const i = (info ?? {}) as Record<string, string | undefined>;
  const date = (s?: string) => (s ? (PDFDateString.toDateObject(s) ?? undefined) : undefined);
  const text = (s?: string) => (s && s.trim() ? s.trim() : undefined);
  return {
    title: text(i.Title),
    author: text(i.Author),
    subject: text(i.Subject),
    creator: text(i.Creator),
    producer: text(i.Producer),
    created: date(i.CreationDate),
    modified: date(i.ModDate),
    pdfVersion: text(i.PDFFormatVersion),
  };
}

/** Renders page `pageNumber` about `width` px wide, unrotated, on white, into a new canvas. */
async function renderToCanvas(pdf: PDFDocumentProxy, pageNumber: number, width: number): Promise<HTMLCanvasElement> {
  const page = await pdf.getPage(pageNumber);
  try {
    const vp = page.getViewport({ scale: width / page.getViewport({ scale: 1 }).width });
    const canvas = document.createElement("canvas");
    canvas.width = Math.floor(vp.width);
    canvas.height = Math.floor(vp.height);
    await page.render({ canvas, viewport: vp, background: "#ffffff" }).promise;
    return canvas;
  } finally {
    page.cleanup();
  }
}

/** Renders page 1 to a PNG about `width` px wide (recent-file thumbnails). */
export async function firstPagePng(pdf: PDFDocumentProxy, width = 240): Promise<Blob | null> {
  const canvas = await renderToCanvas(pdf, 1, width);
  return new Promise((res) => canvas.toBlob(res, "image/png"));
}

/** The pixels of page `pageNumber` rendered about `width` px wide (comparing revisions). */
export async function pagePixels(pdf: PDFDocumentProxy, pageNumber: number, width: number): Promise<ImageData> {
  const canvas = await renderToCanvas(pdf, pageNumber, width);
  const data = canvas.getContext("2d")!.getImageData(0, 0, canvas.width, canvas.height);
  canvas.width = canvas.height = 0; // free the backing store now, not at the next GC
  return data;
}
