import type { DocumentStatus } from "../types";
import { Button, IconButton, cx } from "./ui/Button";
import { StatusIcon, statusSoft } from "./ui/Status";
import { ChevronLeft, ChevronRight, Hand, Maximize, FormInput, MessageSquare, Minus, MousePointer, Pen, Plus, Printer, RotateCw, ScanText, Share, Highlighter } from "./ui/icons";
import { Pill, PillDivider } from "./Rail";

export type Tool = "select" | "hand";

interface Props {
  status: DocumentStatus;
  /** Signatures validated, or signature fields found before validation. */
  signatureCount: number;
  pageCount: number;
  page: number;
  onPage: (p: number) => void;
  zoom: number;
  canZoomIn: boolean;
  canZoomOut: boolean;
  onZoomIn: () => void;
  onZoomOut: () => void;
  onZoomReset: () => void;
  tool: Tool;
  onTool: (t: Tool) => void;
  onFitWidth: () => void;
  onRotate: () => void;
  onPrint: () => void;
  /** Why printing is not allowed (the permissions), when it is not. */
  printDisabled?: string | null;
  /** Shows the share menu below the button. */
  onShare: (button: Element) => void;
  onStatusClick: () => void;
  /** Enters (or leaves) signature placement. */
  onSign: () => void;
  placing: boolean;
  /** Why signing is not offered, when it is not. */
  signDisabled?: string | null;
  /** Hides signing altogether (an encrypted document, never signed). */
  signHidden?: boolean;
  /** Enters (or leaves) annotation editing. */
  onAnnotate: () => void;
  annotating: boolean;
  /** Why annotations may not be changed, when they may not. */
  annotateDisabled?: string | null;
  /** Enters (or leaves) form editing: adding and removing fields. */
  onDesign: () => void;
  /** Shows or hides the tint over form fields; null when the document has none to fill in. */
  highlightFields: boolean | null;
  onHighlightFields: () => void;
  designing: boolean;
  /** Why form fields may not be added or removed, when they may not. */
  designDisabled?: string | null;
  /** Opens text recognition. */
  onRecognize: () => void;
  /** Why text may not be recognized (a signed document, the permissions), when it may not. */
  recognizeDisabled?: string | null;
}

function statusLabel(status: DocumentStatus, n: number) {
  switch (status) {
    case "valid":
      return n === 1 ? "Signature valid" : `${n} signatures valid`;
    case "unknown":
      return n > 1 ? "Signatures need review" : "Signature needs review";
    case "invalid":
      return "Invalid signature";
    case "checking":
      return "Checking signatures…";
    case "unsigned":
      return "Not signed";
    case "unchecked":
      return n === 1 ? "1 signature · not checked" : `${n} signatures · not checked`;
    case "locked":
      return "Password needed";
  }
}

export function DocToolbar(p: Props) {
  return (
    <div className="grid h-14 shrink-0 grid-cols-[1fr_auto_1fr] items-center gap-3 px-3">
      <button
        type="button"
        onClick={p.onStatusClick}
        className={cx(
          "flex h-9 items-center gap-2 justify-self-start rounded-xl px-3 font-medium transition-[filter] hover:brightness-95 dark:hover:brightness-125",
          statusSoft(p.status),
        )}
      >
        <StatusIcon status={p.status} />
        <span className="whitespace-nowrap">{statusLabel(p.status, p.signatureCount)}</span>
      </button>

      <Pill>
        <IconButton tone="onMuted" label="Select" active={p.tool === "select"} onClick={() => p.onTool("select")}>
          <MousePointer />
        </IconButton>
        <IconButton tone="onMuted" label="Pan" active={p.tool === "hand"} onClick={() => p.onTool("hand")}>
          <Hand />
        </IconButton>
        <PillDivider />
        <IconButton tone="onMuted" label="Previous page" disabled={p.page <= 1} onClick={() => p.onPage(p.page - 1)}>
          <ChevronLeft />
        </IconButton>
        <span className="min-w-14 text-center text-xs tabular-nums">
          {p.page}
          <span className="text-fg-muted"> / {p.pageCount}</span>
        </span>
        <IconButton tone="onMuted" label="Next page" disabled={p.page >= p.pageCount} onClick={() => p.onPage(p.page + 1)}>
          <ChevronRight />
        </IconButton>
        <PillDivider />
        <IconButton tone="onMuted" label="Zoom out" disabled={!p.canZoomOut} onClick={p.onZoomOut}>
          <Minus />
        </IconButton>
        <button type="button" title="Reset zoom" onClick={p.onZoomReset} className="min-w-11 text-center text-xs tabular-nums hover:text-accent">
          {Math.round(p.zoom * 100)}%
        </button>
        <IconButton tone="onMuted" label="Zoom in" disabled={!p.canZoomIn} onClick={p.onZoomIn}>
          <Plus />
        </IconButton>
        <PillDivider />
        <IconButton tone="onMuted" label="Fit width" onClick={p.onFitWidth}>
          <Maximize />
        </IconButton>
        <IconButton tone="onMuted" label="Rotate" onClick={p.onRotate}>
          <RotateCw />
        </IconButton>
      </Pill>

      <div className="flex items-center gap-2 justify-self-end">
        <Pill>
          <IconButton tone="onMuted" label={p.printDisabled ?? "Print"} disabled={!!p.printDisabled} onClick={p.onPrint}>
            <Printer />
          </IconButton>
          <IconButton tone="onMuted" label="Share" onClick={(e) => p.onShare(e.currentTarget)}>
            <Share />
          </IconButton>
          <IconButton
            tone="onMuted"
            label={p.annotating ? "Stop annotating" : (p.annotateDisabled ?? "Annotate: highlight, comment, draw")}
            active={p.annotating}
            disabled={!p.annotating && !!p.annotateDisabled}
            onClick={p.onAnnotate}
          >
            <MessageSquare />
          </IconButton>
          {p.highlightFields !== null && (
            <IconButton tone="onMuted" label={p.highlightFields ? "Hide the field highlights" : "Highlight fields"} active={p.highlightFields} onClick={p.onHighlightFields}>
              <Highlighter />
            </IconButton>
          )}
          <IconButton
            tone="onMuted"
            label={p.designing ? "Stop editing the form" : (p.designDisabled ?? "Edit form: add text fields, check boxes, lists")}
            active={p.designing}
            disabled={!p.designing && !!p.designDisabled}
            onClick={p.onDesign}
          >
            <FormInput />
          </IconButton>
          <IconButton tone="onMuted" label={p.recognizeDisabled ?? "Recognize text in scanned pages"} disabled={!!p.recognizeDisabled} onClick={p.onRecognize}>
            <ScanText />
          </IconButton>
        </Pill>
        {!p.signHidden && (
          <Button variant={p.placing ? "secondary" : "primary"} className="h-9 rounded-xl" title={p.placing ? "Stop placing (Esc)" : (p.signDisabled ?? "Sign (⌘E)")} disabled={!p.placing && !!p.signDisabled} onClick={p.onSign}>
            <Pen className="size-4" />
            {p.placing ? "Cancel" : "Sign"}
            <kbd className="font-sans text-xs opacity-70">{p.placing ? "Esc" : "⌘E"}</kbd>
          </Button>
        )}
      </div>
    </div>
  );
}
