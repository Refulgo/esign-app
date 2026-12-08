// Visual differences between two renderings of a page (a signed revision and
// the current document), as boxes around the areas that changed.

/** An area of a page, as fractions of its width and height from the top left. */
export interface DiffBox {
  x: number;
  y: number;
  w: number;
  h: number;
}

/** How a page differs: boxes around changed areas, or a note for the whole page (added, removed, resized). */
export interface PageDiff {
  boxes: DiffBox[];
  note?: string;
}

/** The whole page marked, with why. */
export const wholePage = (note: string): PageDiff => ({ boxes: [{ x: 0, y: 0, w: 1, h: 1 }], note });

const CELL = 6; // px: pixels are compared in cells this size
const THRESHOLD = 48; // a channel difference above this is a change, below it anti-aliasing
const MIN_PIXELS = 2; // changed pixels for a cell to count
const PAD = 4; // px around each box

/** The areas where two renderings of a page at the same size differ. */
export function diffPixels(a: ImageData, b: ImageData): PageDiff {
  if (Math.abs(a.width - b.width) > 1 || Math.abs(a.height - b.height) > 1) return wholePage("Page size changed");
  const width = Math.min(a.width, b.width);
  const height = Math.min(a.height, b.height);
  const cols = Math.ceil(width / CELL);
  const rows = Math.ceil(height / CELL);
  const changed = new Uint8Array(cols * rows);
  // Most pixels are identical: compare them whole (RGBA as one number) first.
  const a32 = new Uint32Array(a.data.buffer, a.data.byteOffset, a.data.length / 4);
  const b32 = new Uint32Array(b.data.buffer, b.data.byteOffset, b.data.length / 4);
  for (let y = 0; y < height; y++) {
    const ra = y * a.width;
    const rb = y * b.width;
    const row = Math.floor(y / CELL) * cols;
    for (let x = 0, cell = row, inCell = 0; x < width; x++, inCell++) {
      if (inCell === CELL) {
        cell++;
        inCell = 0;
      }
      if (a32[ra + x] === b32[rb + x]) continue;
      const i = (ra + x) * 4;
      const j = (rb + x) * 4;
      if (Math.abs(a.data[i] - b.data[j]) > THRESHOLD || Math.abs(a.data[i + 1] - b.data[j + 1]) > THRESHOLD || Math.abs(a.data[i + 2] - b.data[j + 2]) > THRESHOLD) {
        changed[cell]++;
      }
    }
  }

  // Group changed cells that touch (or nearly: one cell apart) into boxes.
  const seen = new Uint8Array(cols * rows);
  const boxes: DiffBox[] = [];
  for (let start = 0; start < changed.length; start++) {
    if (changed[start] < MIN_PIXELS || seen[start]) continue;
    let [x0, y0, x1, y1] = [cols, rows, 0, 0];
    const stack = [start];
    seen[start] = 1;
    while (stack.length) {
      const c = stack.pop()!;
      const cx = c % cols;
      const cy = (c - cx) / cols;
      [x0, y0, x1, y1] = [Math.min(x0, cx), Math.min(y0, cy), Math.max(x1, cx), Math.max(y1, cy)];
      for (let dy = -2; dy <= 2; dy++)
        for (let dx = -2; dx <= 2; dx++) {
          const nx = cx + dx;
          const ny = cy + dy;
          const n = ny * cols + nx;
          if (nx >= 0 && ny >= 0 && nx < cols && ny < rows && !seen[n] && changed[n] >= MIN_PIXELS) {
            seen[n] = 1;
            stack.push(n);
          }
        }
    }
    const left = Math.max(0, x0 * CELL - PAD);
    const top = Math.max(0, y0 * CELL - PAD);
    const right = Math.min(width, (x1 + 1) * CELL + PAD);
    const bottom = Math.min(height, (y1 + 1) * CELL + PAD);
    boxes.push({ x: left / width, y: top / height, w: (right - left) / width, h: (bottom - top) / height });
  }
  return { boxes };
}
