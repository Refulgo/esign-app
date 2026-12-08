import { Events } from "@wailsio/runtime";
import * as PagesService from "../../bindings/github.com/Refulgo/esign-app/internal/services/pagesservice";
import * as OCRService from "../../bindings/github.com/Refulgo/esign-app/internal/services/ocrservice";
import * as CompressService from "../../bindings/github.com/Refulgo/esign-app/internal/services/compressservice";
import type { PageItem, PagesResult, SplitResult, OCRResult, CompressResult, CompressMethods } from "../../bindings/github.com/Refulgo/esign-app/internal/services/models";
import type { Range as PageRange } from "../../bindings/github.com/Refulgo/esign-app/internal/pages/models";
import { CompressProgress, OcrProgress } from "../../bindings/events";

export type { PageItem, PageRange, PagesResult, SplitResult, OCRResult, CompressResult, CompressMethods };

/** Page tools: organizing changes the document's unsaved state; extract, merge and split write new files. */
export const pageTools = {
  /** PDFs to merge or insert; [] when cancelled. */
  chooseDocuments: async (title: string) => (await PagesService.ChooseDocuments(title)) ?? [],
  /** Why a file cannot be used ("" when it can). */
  check: (path: string) => PagesService.Check(path),
  /** Makes a file's pages readable at /doc/{id} without a tab (for inserting them); release it when done. Rejects with why a file cannot be used. */
  addSource: (path: string) => PagesService.AddSource(path),
  releaseSource: (id: string) => PagesService.ReleaseSource(id),
  /** Makes the pages listed the document's unsaved state (saved into the file with ⌘S); the error, or null. */
  organize: (docId: string, pages: PageItem[]) => PagesService.Organize(docId, pages),
  /** Where to save pages extracted; "" when cancelled. */
  chooseOutput: (docId: string) => PagesService.ChooseOutput(docId),
  /** Writes the pages listed to a new file and opens it. */
  extract: (docId: string, pages: PageItem[], outPath: string) => PagesService.Extract({ docId, pages, outPath }),
  chooseMergeOutput: (first: string) => PagesService.ChooseMergeOutput(first),
  merge: (paths: string[], outPath: string) => PagesService.Merge({ paths, outPath }),
  /** Reads "1-3, 5, 8-" for a document of n pages; rejects with the reason. */
  parseRanges: async (text: string, n: number) => (await PagesService.ParseRanges(text, n)) ?? [],
  chooseFolder: (docId: string) => PagesService.ChooseFolder(docId),
  split: (docId: string, ranges: PageRange[], folder: string) => PagesService.Split({ docId, ranges, folder }),
};

/** Text recognition (Apple Vision): makes scanned pages searchable, in the document's unsaved state. */
export const ocr = {
  available: () => OCRService.Available(),
  languages: async () => (await OCRService.Languages()) ?? [],
  pagesWithoutText: async (docId: string) => (await OCRService.PagesWithoutText(docId)) ?? [],
  /** Adds the text found to the document's unsaved state (saved into the file with ⌘S). */
  recognize: (docId: string, allPages: boolean, langs: string[]) => OCRService.Recognize({ docId, allPages, langs }),
  cancel: (docId: string) => OCRService.Cancel(docId),
};

/** Pages recognized so far. Returns an unsubscribe function. */
export function onOcrProgress(cb: (p: { docId: string; done: number; total: number }) => void): () => void {
  return Events.On(OcrProgress, (e) => cb(e.data));
}

/** Smaller copies: images recompressed (keeps everything else), or a macOS Quartz filter (pages drawn anew). */
export const compression = {
  methods: () => CompressService.Methods(),
  /** Where to save the copy; "" when cancelled. */
  chooseOutput: (docId: string) => CompressService.ChooseOutput(docId),
  /** Writes the smaller copy and opens it. */
  compress: (req: { docId: string; outPath: string; method: "images" | "quartz"; preset: string; filter: string }) => CompressService.Compress(req),
  cancel: (docId: string) => CompressService.Cancel(docId),
};

/** Images handled so far. Returns an unsubscribe function. */
export function onCompressProgress(cb: (p: { docId: string; done: number; total: number }) => void): () => void {
  return Events.On(CompressProgress, (e) => cb(e.data));
}
