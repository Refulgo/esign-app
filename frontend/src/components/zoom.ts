/** Zoom steps of the toolbar's zoom in/out; the first and last are the limits for every zoom (pinch, fit width). */
export const ZOOMS = [0.25, 0.5, 0.75, 1, 1.25, 1.5, 2, 3, 4];
export const MIN_ZOOM = ZOOMS[0];
export const MAX_ZOOM = ZOOMS[ZOOMS.length - 1];
export const clampZoom = (z: number) => Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, z));

/** The next toolbar zoom step above or below z. */
export const zoomIn = (z: number) => ZOOMS.find((s) => s > z + 0.001) ?? z;
export const zoomOut = (z: number) => [...ZOOMS].reverse().find((s) => s < z - 0.001) ?? z;
