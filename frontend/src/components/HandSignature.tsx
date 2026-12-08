import { useEffect, useMemo, useRef, useState, type PointerEvent } from "react";
import { onSketch, settings, type HandSignature, type SketchResult } from "../api";
import { errorMessage } from "../format";
import { Dialog } from "./ui/Dialog";
import { Button } from "./ui/Button";
import { Pen } from "./ui/icons";

/** Pen width as a fraction of the pad's height: pdfwrite.PenRatio, so the PDF looks like the pad. */
const PEN_RATIO = 0.0125;
/** What is drawn: the signature, or the initials put on the other pages (a narrower pad). */
export type DrawingKind = "signature" | "initials";

const pads: Record<DrawingKind, { w: number; h: number; title: string; subtitle: string; save: string; empty: string }> = {
  signature: {
    w: 520,
    h: 200,
    title: "Draw your signature",
    subtitle: "Saved on this Mac and shown in the signatures you make.",
    save: "Save signature",
    empty: "Sign here with your mouse or trackpad",
  },
  initials: {
    w: 300,
    h: 200,
    title: "Draw your initials",
    subtitle: "Saved on this Mac and put on the other pages when you initial them.",
    save: "Save initials",
    empty: "Initial here",
  },
};

export type Point = [number, number];

/** Why a sketch from an iPhone or iPad could not be used, by Go's SketchResult error. */
const sketchErrors: Record<string, string> = {
  "no-ink": "Nothing was drawn in the sketch.",
  "too-complex": "The sketch is too detailed to use as a signature. Try a simpler one.",
  unreadable: "The device did not send a drawing.",
};

/**
 * An SVG path through the stroke's points, smoothed through their midpoints.
 * This is the same curve Go draws (pdfwrite.Drawing.Ops).
 */
export function strokePath(st: Point[]): string {
  if (st.length === 1) return `M${f(st[0])}L${f(st[0])}`;
  let d = `M${f(st[0])}`;
  for (let i = 1; i < st.length - 1; i++) d += `Q${f(st[i])} ${f(mid(st[i], st[i + 1]))}`;
  return d + `L${f(st[st.length - 1])}`;
}

const f = (p: Point) => `${p[0].toFixed(1)} ${p[1].toFixed(1)}`;
const mid = (a: Point, b: Point): Point => [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2];

/** An SVG path of a closed shape (a traced sketch's outline), smoothed as Go fills it (pdfwrite's shapeOps). */
export function shapePath(sh: Point[]): string {
  const n = sh.length;
  let d = `M${f(mid(sh[n - 1], sh[0]))}`;
  for (let i = 0; i < n; i++) d += `Q${f(sh[i])} ${f(mid(sh[i], sh[(i + 1) % n]))}`;
  return d + "Z";
}

/** The saved handwritten signature (or initials), loaded once, with saving and the pad's open state. */
export function useHandSignature(onError: (e: unknown) => void, kind: DrawingKind = "signature") {
  const [drawn, setDrawn] = useState<HandSignature | null>(null);
  const [padOpen, setPadOpen] = useState(false);
  const errors = useRef(onError);
  errors.current = onError;
  useEffect(() => {
    (kind === "initials" ? settings.initials() : settings.signature()).then(setDrawn, (e) => errors.current(e));
  }, []);
  /** Saves (or with null, removes) the drawing and closes the pad. */
  const save = (sig: HandSignature | null) =>
    (kind === "initials" ? settings.setInitials(sig) : settings.setSignature(sig)).then(
      () => {
        setDrawn(sig);
        setPadOpen(false);
      },
      (e) => errors.current(e),
    );
  return { drawn, save, padOpen, setPadOpen };
}

/** A saved signature, trimmed to its strokes and drawn at scale (1 fills the box) in its box. */
export function SignatureDrawing({ signature: s, className, scale = 1 }: { signature: HandSignature; className?: string; scale?: number }) {
  const view = useMemo(() => {
    const strokes = (s.strokes ?? []) as Point[][];
    const shapes = ((s.shapes ?? []) as Point[][]).filter((sh) => sh.length >= 3);
    const pen = s.height * PEN_RATIO;
    // The box the strokes (with the pen's width) and shapes cover, as Go trims it.
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    const cover = (lines: Point[][], half: number) => {
      for (const st of lines)
        for (const [x, y] of st) {
          x0 = Math.min(x0, x - half);
          y0 = Math.min(y0, y - half);
          x1 = Math.max(x1, x + half);
          y1 = Math.max(y1, y + half);
        }
    };
    cover(strokes, pen / 2);
    cover(shapes, 0);
    if (x0 === Infinity) return null;
    return { pen, box: `${x0} ${y0} ${Math.max(x1 - x0, 1e-3)} ${Math.max(y1 - y0, 1e-3)}`, paths: strokes.map(strokePath), fill: shapes.map(shapePath).join("") };
  }, [s]);
  if (!view) return null;
  const size = `${scale * 100}%`;
  return (
    <svg viewBox={view.box} preserveAspectRatio="xMidYMid meet" className={className} style={{ width: size, height: size }} aria-label="Handwritten drawing">
      <g fill="none" stroke="black" strokeWidth={view.pen} strokeLinecap="round" strokeLinejoin="round">
        {view.paths.map((d, i) => (
          <path key={i} d={d} />
        ))}
      </g>
      {view.fill && <path d={view.fill} fill="black" fillRule="nonzero" />}
    </svg>
  );
}

/** A dialog to draw the handwritten signature (or initials) with the mouse or trackpad. */
export function SignaturePad({ open, onClose, onSave, kind = "signature" }: { open: boolean; onClose: () => void; onSave: (s: HandSignature) => void; kind?: DrawingKind }) {
  const pad = pads[kind];
  return (
    <Dialog open={open} onClose={onClose} title={pad.title} subtitle={pad.subtitle} icon={<Pen className="mt-0.5 size-5 text-accent" />} className={kind === "initials" ? "max-w-md" : "max-w-xl"}>
      {open && <Pad kind={kind} onClose={onClose} onSave={onSave} />}
    </Dialog>
  );
}

function Pad({ kind, onClose, onSave }: { kind: DrawingKind; onClose: () => void; onSave: (s: HandSignature) => void }) {
  const { w: PAD_W, h: PAD_H, save: saveLabel, empty: emptyText } = pads[kind];
  const canvas = useRef<HTMLCanvasElement>(null);
  const strokes = useRef<Point[][]>([]);
  const finished = useRef<Path2D[]>([]); // paths of the strokes before the current one
  const [empty, setEmpty] = useState(true);
  // A drawing made on an iPhone or iPad, shown in place of the canvas until cleared.
  const [sketch, setSketch] = useState<HandSignature | null>(null);
  const [waiting, setWaiting] = useState(false);
  const [sketchError, setSketchError] = useState("");

  useEffect(
    () =>
      onSketch((res: SketchResult) => {
        if (res.kind !== kind) return;
        setWaiting(false);
        if (res.drawing) {
          setSketch(res.drawing);
          setSketchError("");
        } else if (res.error && res.error !== "cancelled") {
          setSketchError(sketchErrors[res.error] ?? "The sketch could not be used.");
        }
      }),
    [kind],
  );
  const fromDevice = (el: Element) => {
    setSketchError("");
    setWaiting(true);
    settings.sketchFromDevice(kind, { w: PAD_W, h: PAD_H }, el).catch((e) => {
      setWaiting(false);
      setSketchError(errorMessage(e));
    });
  };

  const redraw = () => {
    const c = canvas.current;
    const ctx = c?.getContext("2d");
    if (!c || !ctx) return;
    const dpr = window.devicePixelRatio || 1;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, PAD_W, PAD_H);
    ctx.strokeStyle = "black";
    ctx.lineWidth = PAD_H * PEN_RATIO;
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    for (const p of finished.current) ctx.stroke(p);
    const cur = strokes.current[strokes.current.length - 1];
    if (cur && finished.current.length < strokes.current.length) ctx.stroke(new Path2D(strokePath(cur)));
  };

  useEffect(() => {
    const c = canvas.current;
    if (!c) return;
    const dpr = window.devicePixelRatio || 1;
    c.width = PAD_W * dpr;
    c.height = PAD_H * dpr;
    redraw();
  }, []);

  const at = (e: PointerEvent): Point => {
    const r = canvas.current!.getBoundingClientRect();
    const clamp = (v: number, hi: number) => Math.round(Math.min(Math.max(v, 0), hi) * 10) / 10;
    return [clamp(((e.clientX - r.left) * PAD_W) / r.width, PAD_W), clamp(((e.clientY - r.top) * PAD_H) / r.height, PAD_H)];
  };

  const down = (e: PointerEvent) => {
    e.currentTarget.setPointerCapture(e.pointerId);
    strokes.current.push([at(e)]);
    setEmpty(false);
    redraw();
  };
  const move = (e: PointerEvent) => {
    if (!e.currentTarget.hasPointerCapture(e.pointerId)) return; // not drawing
    const st = strokes.current[strokes.current.length - 1];
    const p = at(e);
    const last = st[st.length - 1];
    if (Math.hypot(p[0] - last[0], p[1] - last[1]) < 1.5) return; // keeps the file small
    st.push(p);
    redraw();
  };
  const up = () => {
    const cur = strokes.current[strokes.current.length - 1];
    if (cur && finished.current.length < strokes.current.length) finished.current.push(new Path2D(strokePath(cur)));
  };
  // Nothing drawn here nor sent from a device.
  const blank = empty && !sketch;
  const clear = () => {
    strokes.current = [];
    finished.current = [];
    setEmpty(true);
    setSketch(null);
    redraw();
  };

  return (
    <>
      <div className="px-5 py-5">
        <div className="relative overflow-hidden rounded-xl bg-white ring-1 ring-line">
          <canvas
            ref={canvas}
            style={{ aspectRatio: `${PAD_W} / ${PAD_H}` }}
            className="relative z-10 block w-full cursor-crosshair touch-none"
            onPointerDown={down}
            onPointerMove={move}
            onPointerUp={up}
            onPointerCancel={up}
          />
          {/* A guide line, not part of the signature. */}
          <div className="pointer-events-none absolute inset-x-8 bottom-[22%] border-b border-dashed border-black/20" />
          {sketch && (
            <div className="absolute inset-0 z-20 flex items-center justify-center bg-white p-[4%]">
              <SignatureDrawing signature={sketch} className="text-black" />
            </div>
          )}
          {blank && (
            <p className="pointer-events-none absolute inset-0 flex items-center justify-center px-6 text-center text-sm text-black/35">
              {waiting ? "Draw on your iPhone or iPad, then tap Done" : emptyText}
            </p>
          )}
        </div>
        {sketchError && <p className="mt-2 text-xs text-invalid">{sketchError}</p>}
      </div>
      <footer className="flex items-center gap-2 border-t border-line bg-surface px-5 py-3">
        <Button size="sm" variant="ghost" disabled={blank} onClick={clear}>
          Clear
        </Button>
        <Button size="sm" variant="ghost" onClick={(e) => fromDevice(e.currentTarget)} title="Draw with your finger or Apple Pencil on an iPhone or iPad near by">
          Use iPhone or iPad…
        </Button>
        <div className="flex-1" />
        <Button size="sm" variant="ghost" onClick={onClose}>
          Cancel
        </Button>
        <Button size="sm" variant="primary" disabled={blank} onClick={() => onSave(sketch ?? { width: PAD_W, height: PAD_H, strokes: strokes.current })}>
          {saveLabel}
        </Button>
      </footer>
    </>
  );
}
