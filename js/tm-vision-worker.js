/*
 * tm-vision-worker.js — a picture of a diagram, decoded and looked at with OpenCV.js off the page's thread (SPEC2 §3.7).
 *
 * Started by the page from a blob: URL (TMLoad.startWorker), which sets self.TV_BASE to the app's address: OpenCV is
 * loaded by its absolute URL, from the app's own vendored copy. Nothing is fetched but that file.
 *
 * Messages in:  { id, cmd: 'decode', blob, maxPx }  → { png: Blob, src: {w, h}, work: {w, h, scale} }
 *                 the picture decoded here (the page never holds its pixels), drawn on white at the work size and
 *                 kept; OpenCV starts loading right after the answer, while the page reads the text (Tesseract)
 *               { id, cmd: 'detect', words, opts }  → { shapes, lines, noise, unexplained, inkCoverage, u, counts, timings }
 *                 in work px: boxes, containers, cylinders, icons, stars, arrowheads and connectors, with what no
 *                 item explains; words = the OCR words taken as text ({text, bbox: {x0, y0, x1, y1}}); opts.marks = the
 *                 other OCR words, the same way (text-like ink the OCR could not read: a line end may run on through them)
 * Messages out: { id, ok: true, result } or { id, ok: false, error }.
 *
 * The recipe is the prototype's (thresholds in u = max(W, H) / 1600), with what was measured on the corpus: icons are
 * found before arrowheads, a box holding an icon is a container, a cylinder is never as wide as a swimlane, a head joins
 * its line at its base only, lines cut by labels, crossings and icon edges are joined again, and a container broken by
 * its badge is made whole. Lines are reported unattached: the rules glue them. Each line end carries how sure the
 * reader is of its arrowhead. Every OpenCV Mat is deleted before the answer.
 *
 * Text in the picture is never read here: OCR runs on the page, and its words are only boxes to keep lines away from.
 */
'use strict';
let cv = null;
let cvLoading = null;
let picture = null;   // { rgba: Uint8ClampedArray, w, h }
const BASE = String(self.TV_BASE || '');
const CV_URL = BASE + 'js/vendor/opencv-4.12.0/opencv.js';
const CV_INIT_MS = 30000;

/** OpenCV, loaded once: never `await cv` (the module's `then` may never settle), wait for its runtime instead. */
function loadCv() {
  if (cvLoading) return cvLoading;
  cvLoading = new Promise((resolve, reject) => {
    const t0 = performance.now();
    const timer = setTimeout(() => reject(new Error('OpenCV didn’t start within 30 s')), CV_INIT_MS);
    const done = m => { clearTimeout(timer); cv = m; resolve(Math.round(performance.now() - t0)); };
    try { importScripts(CV_URL); } catch (e) { clearTimeout(timer); reject(new Error(`OpenCV couldn’t be loaded: ${e.message}`)); return; }
    const m = self.cv;
    if (!m) { clearTimeout(timer); reject(new Error('OpenCV loaded but did not register')); return; }
    if (m.Mat) { done(m); return; }
    if (typeof m.then === 'function' && !('onRuntimeInitialized' in m) && m instanceof Promise) { m.then(done, e => { clearTimeout(timer); reject(e); }); return; }
    m.onRuntimeInitialized = () => done(m);
  });
  cvLoading.catch(() => {});
  return cvLoading;
}

// ---------------------------------------------------------------- decode

/** Work size (§3.7.3): below 1.2 MP up to 2.5 MP; 1.2-3 MP as it is; above 3 MP down to 3 MP. */
function workSize(w, h) {
  const mp = w * h / 1e6;
  const s = mp < 1.2 ? Math.sqrt(2.5 / mp) : mp > 3 ? Math.sqrt(3 / mp) : 1;
  return { w: Math.max(1, Math.round(w * s)), h: Math.max(1, Math.round(h * s)), scale: s };
}

async function decode(blob, maxPx) {
  const bmp = await createImageBitmap(blob);   // full size, here: the page's heap never holds the picture
  const src = { w: bmp.width, h: bmp.height };
  try {
    if (maxPx && src.w * src.h > maxPx) throw new Error(`the picture is ${(src.w * src.h / 1e6).toFixed(0)} MP`);
    const work = workSize(src.w, src.h);
    const c = new OffscreenCanvas(work.w, work.h);
    const g = c.getContext('2d');
    g.fillStyle = '#fff';
    g.fillRect(0, 0, work.w, work.h);
    g.imageSmoothingQuality = 'high';
    g.drawImage(bmp, 0, 0, work.w, work.h);
    const img = g.getImageData(0, 0, work.w, work.h);
    // the paper: a dark theme is turned light, and a faint grid or texture on the paper is taken away, for the text
    // reader and the shape finder alike
    const paper = normalise(img.data, work.w, work.h);
    picture = { rgba: img.data.slice(), w: work.w, h: work.h, strips: [], paper };
    // the text reader is given light text on dark (a zone's header strip, a dark box) the other way round
    picture.strips = invertDark(img.data, work.w, work.h);
    if (picture.strips.length || paper.inverted || paper.faint) g.putImageData(img, 0, 0);
    const png = await c.convertToBlob({ type: 'image/png' });
    return { png, src, work, paper };
  } finally { bmp.close(); }
}

/**
 * The paper the diagram is drawn on, made plain white-ish and light (in place; → {lum, inverted, faint}):
 * - its colour is the commonest luminance; a dark paper (a dark theme) has every pixel's luminance turned over, its
 *   hue kept (r + 255 − 2L …), so the drawing is dark on light like any other;
 * - a faint grid, dotted paper or texture (grey or nearly, within 30 levels of the paper) is taken away where it stands
 *   alone: a faint pixel in a run no wider than 3u across, with no darker ink within 2 px. A faint area (a light box's
 *   fill) has long runs both ways and stays; a line's or a letter's anti-aliased edge touches its ink and stays.
 * The thresholds are in levels and u only: nothing in it is tuned to one picture.
 */
function normalise(d, W, H) {
  const N = W * H;
  const lum = new Uint8Array(N);
  const hist = new Uint32Array(256);
  for (let i = 0, k = 0; i < N; i++, k += 4) { const v = (d[k] * 299 + d[k + 1] * 587 + d[k + 2] * 114) / 1000 | 0; lum[i] = v; hist[v]++; }
  let mode = 255, best = -1;
  for (let v = 0; v < 256; v++) { let s = 0; for (let o = -2; o <= 2; o++) s += hist[clamp(v + o, 0, 255)]; if (s > best) { best = s; mode = v; } }
  const out = { lum: mode, inverted: false, faint: 0 };
  if (mode < 110 && best > 0.25 * N) {
    for (let i = 0, k = 0; i < N; i++, k += 4) {
      const dl = 255 - 2 * lum[i];
      d[k] = clamp(d[k] + dl, 0, 255); d[k + 1] = clamp(d[k + 1] + dl, 0, 255); d[k + 2] = clamp(d[k + 2] + dl, 0, 255);
      lum[i] = 255 - lum[i];
    }
    out.inverted = true; out.lum = 255 - mode;
  }
  const P = out.lum;
  if (P < 170) return out;   // (a mid-tone paper: left as it is)
  const u = Math.max(W, H) / 1600, thin = Math.max(3, Math.round(3 * u));
  // faint: lighter than the paper by at most 30 levels below it, and grey or nearly (a light blue grid included)
  const faint = new Uint8Array(N), inkNear = new Uint8Array(N);
  for (let i = 0, k = 0; i < N; i++, k += 4) {
    const v = lum[i];
    if (v < P - 30) { inkNear[i] = 1; continue; }
    if (v > P - 4) continue;
    const mx = Math.max(d[k], d[k + 1], d[k + 2]), mn = Math.min(d[k], d[k + 1], d[k + 2]);
    if (mx - mn <= 0.2 * mx) faint[i] = 1;
  }
  // ink within 2 px (a 5 × 5 square): a horizontal then a vertical pass
  const tmp = new Uint8Array(N);
  for (let y = 0; y < H; y++) for (let x = 0, r = y * W; x < W; x++) {
    let on = 0; for (let o = -2; o <= 2 && !on; o++) { const xx = x + o; if (xx >= 0 && xx < W && inkNear[r + xx]) on = 1; }
    tmp[r + x] = on;
  }
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
    let on = 0; for (let o = -2; o <= 2 && !on; o++) { const yy = y + o; if (yy >= 0 && yy < H && tmp[yy * W + x]) on = 1; }
    inkNear[y * W + x] = on;
  }
  // run lengths of faint pixels across (h) and down (v)
  const hr = new Uint16Array(N), vr = new Uint16Array(N);
  for (let y = 0; y < H; y++) {
    const r = y * W;
    for (let x = 0; x < W;) {
      if (!faint[r + x]) { x++; continue; }
      let e = x; while (e < W && faint[r + e]) e++;
      const n = Math.min(65535, e - x); for (let q = x; q < e; q++) hr[r + q] = n;
      x = e;
    }
  }
  for (let x = 0; x < W; x++) {
    for (let y = 0; y < H;) {
      if (!faint[y * W + x]) { y++; continue; }
      let e = y; while (e < H && faint[e * W + x]) e++;
      const n = Math.min(65535, e - y); for (let q = y; q < e; q++) vr[q * W + x] = n;
      y = e;
    }
  }
  let gone = 0;
  const pr = [0, 0, 0], pn = [0];
  // the paper's own colour: the mean of the pixels at the mode
  for (let i = 0, k = 0; i < N; i += 7, k += 28) if (Math.abs(lum[i] - P) <= 1) { pr[0] += d[k]; pr[1] += d[k + 1]; pr[2] += d[k + 2]; pn[0]++; }
  const pc = pn[0] ? pr.map(v => Math.round(v / pn[0])) : [P, P, P];
  const alone = i => faint[i] && !inkNear[i] && Math.min(hr[i], vr[i]) <= thin;
  // only a grid: at least 8 faint lines across the picture (each faint over 35 % of its length), evenly spaced (most gaps
  // within 15 % of the usual one). A light boundary, a zone's pale outline or the specks of a JPEG are not a grid: then
  // the picture is left exactly as it is.
  const colN = new Uint32Array(W), rowN = new Uint32Array(H);
  for (let y = 0; y < H; y++) for (let x = 0, i = y * W; x < W; x++, i++) if (alone(i)) { colN[x]++; rowN[y]++; gone++; }
  const lines = (cnt, len) => {
    const at = [];
    for (let k = 0; k < cnt.length;) {
      if (cnt[k] < 0.35 * len) { k++; continue; }
      let e = k; while (e < cnt.length && cnt[e] >= 0.35 * len) e++;
      at.push((k + e - 1) / 2); k = e;
    }
    if (at.length < 8) return false;
    const gaps = at.slice(1).map((v, i) => v - at[i]).sort((a, b) => a - b), med = gaps[gaps.length >> 1];
    return med >= 4 && gaps.filter(g => Math.abs(g - med) <= 0.15 * med).length >= 0.6 * gaps.length;
  };
  if (gone <= 0.002 * N || !(lines(colN, H) || lines(rowN, W))) { out.faint = 0; return out; }
  for (let i = 0, k = 0; i < N; i++, k += 4) if (alone(i)) { d[k] = pc[0]; d[k + 1] = pc[1]; d[k + 2] = pc[2]; }
  out.faint = gone;
  return out;
}

/**
 * The picture for a second reading of its text (asked only when the first found almost none): each pixel's luminance
 * divided by the lightest luminance within 10u (a square, two passes), so a fill, a shade or a vignette goes white and
 * only what is darker than its own surroundings (letters, lines) stays dark. → a PNG blob of the grey picture.
 */
async function flatPicture() {
  if (!picture) throw new Error('no picture decoded');
  const W = picture.w, H = picture.h, N = W * H, d = picture.rgba;
  const u = Math.max(W, H) / 1600, r = Math.max(4, Math.round(10 * u));
  const lum = new Uint8Array(N);
  for (let i = 0, k = 0; i < N; i++, k += 4) lum[i] = (d[k] * 299 + d[k + 1] * 587 + d[k + 2] * 114) / 1000 | 0;
  // light text on a dark strip was turned over for the first reading: the same here
  for (const st of picture.strips || []) for (let y = st.y; y < st.y + st.h; y++) for (let x = st.x; x < st.x + st.w; x++) lum[y * W + x] = 255 - lum[y * W + x];
  const mx = maxFilter(maxFilter(lum, W, H, r, true), W, H, r, false);
  const c = new OffscreenCanvas(W, H), g = c.getContext('2d'), img = g.createImageData(W, H), o = img.data;
  for (let i = 0, k = 0; i < N; i++, k += 4) {
    const v = mx[i] > 40 ? clamp(Math.round(255 * lum[i] / mx[i]), 0, 255) : 255;
    o[k] = o[k + 1] = o[k + 2] = v < 235 ? v : 255; o[k + 3] = 255;
  }
  g.putImageData(img, 0, 0);
  return { png: await c.convertToBlob({ type: 'image/png' }) };
}
/** The largest value within r along rows (horiz) or columns: van Herk / Gil-Werman, O(N). */
function maxFilter(a, W, H, r, horiz) {
  const out = new Uint8Array(W * H), n = horiz ? W : H, m = horiz ? H : W, w = 2 * r + 1;
  const g = new Uint8Array(n + w), h = new Uint8Array(n + w), line = new Uint8Array(n + 2 * r);
  for (let j = 0; j < m; j++) {
    const at = i => (horiz ? j * W + i : i * W + j);
    for (let i = 0; i < n + 2 * r; i++) { const q = clamp(i - r, 0, n - 1); line[i] = a[at(q)]; }
    const L = n + 2 * r;
    for (let i = 0; i < L; i++) g[i] = i % w === 0 ? line[i] : Math.max(g[i - 1], line[i]);
    for (let i = L - 1; i >= 0; i--) h[i] = (i % w === w - 1 || i === L - 1) ? line[i] : Math.max(h[i + 1], line[i]);
    for (let i = 0; i < n; i++) out[at(i)] = Math.max(h[i], g[i + w - 1]);
  }
  return out;
}

/**
 * Light text on a dark fill (a zone's name in its header strip, a dark box's label), made dark on light for the text
 * reader only: rows of dark ink at least 60u long (light letters in them bridged) are grouped where they touch; a group
 * at least 10u tall, mostly dark across its whole extent and with light in it is redrawn, its fill white and what is
 * lighter than the fill dark. A dark line, icon or arrowhead is too thin or too short; a dark title's letters leave too
 * much light between them. → the strips redrawn [{x, y, w, h}].
 */
function invertDark(d, W, H) {
  const u = Math.max(W, H) / 1600;
  const gap = Math.max(2, Math.round(6 * u)), minRun = Math.round(60 * u), minH = Math.round(10 * u);
  const dark = k => d[k] * 299 + d[k + 1] * 587 + d[k + 2] * 114 < 110000;   // luminance below 110
  const runs = [], parent = [];
  const find = i => { while (parent[i] !== i) { parent[i] = parent[parent[i]]; i = parent[i]; } return i; };
  let prev = [];
  for (let y = 0; y < H; y++) {
    const row = [];
    for (let x = 0; x < W;) {
      if (!dark((y * W + x) * 4)) { x++; continue; }
      let last = x, light = 0, lit = 0;
      for (let xx = x + 1; xx < W; xx++) {
        if (dark((y * W + xx) * 4)) { last = xx; lit += light; light = 0; } else if (++light > gap) break;
      }
      if (last - x + 1 >= minRun) {
        const i = runs.length;
        runs.push({ y, x1: x, x2: last, lit });
        parent.push(i);
        row.push(i);
        for (const j of prev) if (runs[j].x1 <= last && x <= runs[j].x2) parent[find(i)] = find(j);
      }
      x = last + 1;
    }
    prev = row;
    if (runs.length > 200000) return [];   // (a picture that is mostly dark rows: left as it is)
  }
  const groups = new Map();
  for (let i = 0; i < runs.length; i++) {
    const g = find(i), r = runs[i];
    const o = groups.get(g) || { x1: r.x1, x2: r.x2, y1: r.y, y2: r.y, dark: 0, lit: 0 };
    o.x1 = Math.min(o.x1, r.x1); o.x2 = Math.max(o.x2, r.x2); o.y1 = Math.min(o.y1, r.y); o.y2 = Math.max(o.y2, r.y);
    o.dark += r.x2 - r.x1 + 1 - r.lit; o.lit += r.lit;
    groups.set(g, o);
  }
  const strips = [];
  for (const o of groups.values()) {
    const w = o.x2 - o.x1 + 1, h = o.y2 - o.y1 + 1;
    if (h < minH || o.dark < 0.7 * w * h || o.lit < 10 * u * u) continue;
    strips.push({ x: o.x1, y: o.y1, w, h });
    // the fill goes white and what is lighter than it goes dark (a mid-grey fill would be taken for ink)
    const lum = k => (d[k] * 299 + d[k + 1] * 587 + d[k + 2] * 114) / 1000;
    const hist = new Uint32Array(256);
    for (let y = o.y1; y <= o.y2; y++) for (let k = (y * W + o.x1) * 4, e = (y * W + o.x2) * 4; k <= e; k += 4) hist[lum(k) | 0]++;
    let fill = 0;
    for (let n = 0, half = w * h / 2; fill < 255 && (n += hist[fill]) < half; fill++);
    for (let y = o.y1; y <= o.y2; y++) {
      for (let k = (y * W + o.x1) * 4, e = (y * W + o.x2) * 4; k <= e; k += 4) {
        const v = 255 - clamp((lum(k) - fill - 20) * 3, 0, 255);
        d[k] = d[k + 1] = d[k + 2] = v;
      }
    }
  }
  return strips;
}

// ---------------------------------------------------------------- detect

const odd = n => ((n | 0) % 2 ? (n | 0) : (n | 0) + 1);
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));

function detect(words, opts) {
  if (!picture) throw new Error('no picture decoded');
  self.__vdbg = opts.debug ? [] : null;
  const T = {};
  let t = performance.now();
  const lap = k => { const n = performance.now(); T[k] = Math.round(n - t); t = n; };
  const W = picture.w, H = picture.h;
  const u = Math.max(W, H) / 1600;              // 1.0 at a 1600 px wide drawing
  const ui = 48 * u;                            // an icon's side
  const keep = [];
  const M = m => (keep.push(m), m);
  try {
    const rgba = M(cv.matFromImageData({ data: picture.rgba, width: W, height: H }));
    const gray = M(new cv.Mat()); cv.cvtColor(rgba, gray, cv.COLOR_RGBA2GRAY);
    // ink: dark-on-light strokes, plus edges of filled shapes that have no stroke
    const ink = M(new cv.Mat());
    cv.adaptiveThreshold(gray, ink, 255, cv.ADAPTIVE_THRESH_MEAN_C, cv.THRESH_BINARY_INV, odd(25 * u), 12);
    if (opts.edges) { const ed = M(new cv.Mat()); cv.Canny(gray, ed, 40, 120); cv.bitwise_or(ink, ed, ink); }
    // (OpenCV.js's Mat.clone() hands back another handle on the same pixels: a copy is made with copyTo)
    const inkAll = M(new cv.Mat()); ink.copyTo(inkAll);   // everything drawn: the ink coverage, the heads' profiles
    lap('threshold');
    // OCR word boxes (padded): text is not taken for lines, and counts as covered when testing a side
    const pad = Math.max(2, Math.round(2 * u));
    const wordMask = M(cv.Mat.zeros(H, W, cv.CV_8UC1));
    for (const w of words) { const bb = w.bbox; if (bb) cv.rectangle(wordMask, new cv.Point(bb.x0 - pad, bb.y0 - pad), new cv.Point(bb.x1 + pad, bb.y1 + pad), new cv.Scalar(255), -1); }
    const notWords = M(new cv.Mat()); cv.bitwise_not(wordMask, notWords);
    lap('maskText');
    // long horizontal / vertical strokes, dashes closed first; made from the unmasked ink, then the text taken out
    const gapK = Math.max(3, Math.round(12 * u));      // largest dash gap bridged
    const minSide = Math.max(12, Math.round(36 * u));  // shortest box side
    const hMask = M(new cv.Mat()), vMask = M(new cv.Mat());
    const kh = M(cv.getStructuringElement(cv.MORPH_RECT, new cv.Size(gapK, 1)));
    const kv = M(cv.getStructuringElement(cv.MORPH_RECT, new cv.Size(1, gapK)));
    const kH = M(cv.getStructuringElement(cv.MORPH_RECT, new cv.Size(minSide, 1)));
    const kV = M(cv.getStructuringElement(cv.MORPH_RECT, new cv.Size(1, minSide)));
    cv.morphologyEx(ink, hMask, cv.MORPH_CLOSE, kh); cv.morphologyEx(hMask, hMask, cv.MORPH_OPEN, kH);
    cv.morphologyEx(ink, vMask, cv.MORPH_CLOSE, kv); cv.morphologyEx(vMask, vMask, cv.MORPH_OPEN, kV);
    cv.bitwise_and(hMask, notWords, hMask); cv.bitwise_and(vMask, notWords, vMask);
    cv.bitwise_and(ink, notWords, ink);   // connectors and arrowheads are looked for without the text
    lap('hvMasks');
    // icons and badges first: a container's badge (a small filled square on its corner) carries its sides on
    const iconDbg = opts.debug ? [] : null;
    const found = findIcons(rgba, gray, wordMask, words, W, H, u, M, iconDbg);
    // a coloured letter of a word that was read (a title in colour) is that word's, not an icon: inside the word's box,
    // no taller than it and a small part of its width (a solid tile with letters read on it is as wide as their word)
    found.icons = found.icons.filter(ic => !words.some(w => {
      const bb = w.bbox, g = 2 * u, wh = bb.y1 - bb.y0, ww = bb.x1 - bb.x0;
      return (String(w.text).match(/[A-Za-z0-9]/g) || []).length >= 3 && ic.x >= bb.x0 - g && ic.x + ic.w <= bb.x1 + g && ic.y >= bb.y0 - g && ic.y + ic.h <= bb.y1 + g
        && ic.h <= 1.3 * wh && ic.w <= 0.6 * ww;
    }));
    paintBadges(found.solids, hMask, vMask, u);
    const hCov = M(new cv.Mat()), vCov = M(new cv.Mat());
    cv.bitwise_or(hMask, wordMask, hCov); cv.bitwise_or(vMask, wordMask, vCov);
    const tol = Math.max(3, Math.round(6 * u));
    const bridge = Math.round(120 * u);   // longest label that may cut a side
    const wm = wordMask.data;
    const hSegs = mergeRuns(runs(hMask, true), true, tol, gapK * 2, bridge, wm, W);
    const vSegs = mergeRuns(runs(vMask, false), false, tol, gapK * 2, bridge, wm, W);
    lap('segments');
    const hc = hCov.data, vc = vCov.data, inkData = ink.data;
    // best row (or column) within ±tol: coverage share and longest gap
    // a frame's title written over its top side (the side stops either side of it): the title and up to 2.5 letter
    // heights either side of it count as side
    const titleH = (() => { const hs = words.map(w => w.bbox.y1 - w.bbox.y0).filter(v => v > 0).sort((a, b) => a - b); return hs.length ? hs[hs.length >> 1] : 12 * u; })();
    // (the title on the side's row, or about a line from it)
    const titleSpans = f => words.filter(w => Math.abs((w.bbox.y0 + w.bbox.y1) / 2 - f) <= Math.max(titleH, w.bbox.y1 - w.bbox.y0) && w.bbox.y1 - w.bbox.y0 <= 3 * titleH)
      .map(w => { const e = 2.5 * (w.bbox.y1 - w.bbox.y0); return [w.bbox.x0 - e, w.bbox.x1 + e]; });
    const side = (horiz, at, a1, a2, titled) => {
      let best = { cov: 0, gap: 1e9 };
      for (let o = -tol; o <= tol; o++) {
        const f = at + o; if (f < 0 || f >= (horiz ? H : W)) continue;
        let n = 0, gap = 0, run = 0;
        const sp = titled ? titleSpans(f) : null;
        for (let v = Math.max(0, a1); v < Math.min(horiz ? W : H, a2); v++) {
          const on = (horiz ? hc[f * W + v] : vc[v * W + f]) || (sp && sp.some(q => v >= q[0] && v <= q[1]));
          if (on) { n++; run = 0; } else { run++; if (run > gap) gap = run; }
        }
        const cov = n / Math.max(1, a2 - a1);
        if (cov > best.cov) best = { cov, gap, at: f };
      }
      return best;
    };
    const okSide = r => r.cov >= 0.9 && r.gap <= gapK * 2;
    // rectangles (sharp, rounded, dashed, containers): pairs of vertical runs closed by horizontal sides
    const rects = [];
    // a box's side never runs through the middle of an icon (a connector into it does)
    // (a small badge icon beside a frame's title, on its top side, is the title's: "[icon] App Service")
    const cutsIcon = r => found.icons.some(ic => {
      const mx = 0.25 * ic.w, my = 0.25 * ic.h, inY = (a, b) => a < ic.y + ic.h - my && b > ic.y + my, inX = (a, b) => a < ic.x + ic.w - mx && b > ic.x + mx;
      const badge = r.titled && Math.max(ic.w, ic.h) <= 0.75 * ui && r.y > ic.y && r.y < ic.y + ic.h;
      return ([r.x, r.x + r.w].some(x => x > ic.x + mx && x < ic.x + ic.w - mx) && inY(r.y, r.y + r.h))
        || ([r.y, r.y + r.h].some(y => y > ic.y + my && y < ic.y + ic.h - my && !(badge && y === r.y)) && inX(r.x, r.x + r.w));
    });
    const vs = vSegs.filter(s => s.len >= minSide).sort((a, b) => a.x - b.x);
    const corner = Math.round(18 * u);   // rounded corners: sides may stop this far short
    for (let i = 0; i < vs.length; i++) {
      for (let j = i + 1; j < vs.length; j++) {
        const L = vs[i], R = vs[j];
        if (R.x - L.x < minSide) continue;
        // the sides overlap: a side may run on past its corner (into another box's side, through a badge)
        // the sides overlap, one end agreeing: a side may run on past its corner (into another box's side)
        if (Math.abs(L.y1 - R.y1) > corner || Math.abs(L.y2 - R.y2) > corner) continue;
        const y1 = Math.round(Math.max(L.y1, R.y1)), y2 = Math.round(Math.min(L.y2, R.y2));
        if (y2 - y1 < minSide) continue;
        let top = null, bot = null;
        for (let d = -corner; d <= corner; d += Math.max(1, tol)) {   // sides may stop short of a corner, or run past it
          const a = side(true, y1 - d, L.x + corner, R.x - corner); if (okSide(a) && (!top || a.cov > top.cov)) top = Object.assign(a, { y: a.at });
          const b = side(true, y2 + d, L.x + corner, R.x - corner); if (okSide(b) && (!bot || b.cov > bot.cov)) bot = Object.assign(b, { y: b.at });
        }
        // (only when no drawn top was found at any offset: a frame's title written over its top side)
        for (let d = -corner; d <= corner && !top && bot; d += Math.max(1, tol)) {
          const a = side(true, y1 - d, L.x + corner, R.x - corner);
          if (a.cov < 0.15) continue;
          const a2 = side(true, y1 - d, L.x + corner, R.x - corner, true);
          if (okSide(a2)) top = Object.assign(a2, { y: a2.at, titled: true });
        }
        if (!top || !bot) continue;
        const cl = side(false, L.x, top.y + corner, bot.y - corner), cr = side(false, R.x, top.y + corner, bot.y - corner);
        if (!okSide(cl) || !okSide(cr)) continue;
        // two boxes side by side (swimlanes, a row of tiers) are not one: no side of another box runs top to bottom inside
        const t2 = 1.5 * tol;
        if (vs.some(v => v !== L && v !== R && v.x > L.x + tol && v.x < R.x - tol && Math.abs(v.y1 - top.y) <= t2 && Math.abs(v.y2 - bot.y) <= t2)) continue;
        if (hSegs.some(h => h.len >= minSide && h.y > top.y + tol && h.y < bot.y - tol && Math.abs(h.x1 - L.x) <= t2 && Math.abs(h.x2 - R.x) <= t2)) continue;
        const sq = cornerInk(inkData, W, H, L.x, top.y, tol) + cornerInk(inkData, W, H, R.x, top.y, tol) + cornerInk(inkData, W, H, L.x, bot.y, tol) + cornerInk(inkData, W, H, R.x, bot.y, tol);
        const rc = { x: L.x, y: top.y, w: R.x - L.x, h: bot.y - top.y, rounded: sq < 3, cov: +Math.min(top.cov, bot.cov, cl.cov, cr.cov).toFixed(2), titled: !!top.titled };
        if (!cutsIcon(rc)) rects.push(rc);
      }
    }
    // sides whose ends do not agree (one side run on into a neighbour's, across a gap a label bridged; boxes stacked in
    // a column share their sides): the box's top and bottom are the horizontal sides spanning the pair, taken in turn
    for (let i = 0; i < vs.length; i++) {
      for (let j = i + 1; j < vs.length; j++) {
        const L = vs[i], R = vs[j];
        if (R.x - L.x < minSide || (Math.abs(L.y1 - R.y1) <= corner && Math.abs(L.y2 - R.y2) <= corner)) continue;
        const lo = Math.max(L.y1, R.y1) - corner, hi = Math.min(L.y2, R.y2) + corner;
        if (hi - lo < minSide) continue;
        // (a side spans the pair and stops near it: a connector crossing both sides runs on past them)
        const ys = hSegs.filter(h => h.len >= minSide && h.y >= lo && h.y <= hi && h.x1 <= L.x + corner && h.x2 >= R.x - corner && h.x1 >= L.x - 3 * corner && h.x2 <= R.x + 3 * corner)
          .map(h => h.y).sort((a, b) => a - b);
        const lv = [];
        for (const y of ys) if (!lv.length || y - lv[lv.length - 1] > 2 * tol) lv.push(y);
        for (let k = 0; k + 1 < lv.length; k++) {
          const t0 = side(true, lv[k], L.x + corner, R.x - corner), b0 = side(true, lv[k + 1], L.x + corner, R.x - corner);
          if (!okSide(t0) || !okSide(b0) || b0.at - t0.at < minSide) continue;
          // a side starts at its top and a side ends at its bottom (the corners are there)
          if (!(Math.abs(L.y1 - t0.at) <= corner || Math.abs(R.y1 - t0.at) <= corner) || !(Math.abs(L.y2 - b0.at) <= corner || Math.abs(R.y2 - b0.at) <= corner)) continue;
          const cl = side(false, L.x, t0.at + corner, b0.at - corner), cr = side(false, R.x, t0.at + corner, b0.at - corner);
          if (!okSide(cl) || !okSide(cr)) continue;
          const t2 = 1.5 * tol;
          if (vs.some(v => v !== L && v !== R && v.x > L.x + tol && v.x < R.x - tol && Math.abs(v.y1 - t0.at) <= t2 && Math.abs(v.y2 - b0.at) <= t2)) continue;
          const sq = cornerInk(inkData, W, H, L.x, t0.at, tol) + cornerInk(inkData, W, H, R.x, t0.at, tol) + cornerInk(inkData, W, H, L.x, b0.at, tol) + cornerInk(inkData, W, H, R.x, b0.at, tol);
          const rc = { x: L.x, y: t0.at, w: R.x - L.x, h: b0.at - t0.at, rounded: sq < 3, cov: +Math.min(t0.cov, b0.cov, cl.cov, cr.cov).toFixed(2), stacked: true };
          if (!cutsIcon(rc)) rects.push(rc);
        }
      }
    }
    const boxes = [];
    rects.sort((a, b) => a.w * a.h - b.w * b.h);
    const sameBox = (a, b) => Math.abs(a.x - b.x) <= 2 * tol && Math.abs(a.y - b.y) <= 2 * tol && Math.abs(a.x + a.w - b.x - b.w) <= 2 * tol && Math.abs(a.y + a.h - b.y - b.h) <= 2 * tol;
    // a box sharing three sides with a smaller one it holds is that box run on to some other line (a header's,
    // a neighbour's side): the smaller is kept
    const threeSides = (a, b) => [Math.abs(a.x - b.x), Math.abs(a.y - b.y), Math.abs(a.x + a.w - b.x - b.w), Math.abs(a.y + a.h - b.y - b.h)].filter(d => d <= 2 * tol).length >= 3;
    // (against every candidate: a box run on past two sides, each to another line, is that box too)
    for (const r of rects) if (!boxes.some(b => sameBox(b, r)) && !rects.some(b => b !== r && b.w * b.h < r.w * r.h && threeSides(b, r) && insideBox(r, b, tol))) boxes.push(r);
    lap('rects');
    // cylinders: two vertical runs of the same extent, joined by elliptical arcs at top and bottom
    for (let i = 0; i < vs.length; i++) {
      for (let j = i + 1; j < vs.length; j++) {
        const L = vs[i], R = vs[j], w = R.x - L.x;
        if (w < minSide || Math.abs(L.y1 - R.y1) > tol * 2 || Math.abs(L.y2 - R.y2) > tol * 2) continue;
        if (w > 5 * ui) continue;   // swimlanes (two long sides) are not cylinders
        const y1 = Math.round((L.y1 + R.y1) / 2), y2 = Math.round((L.y2 + R.y2) / 2), cx = Math.round((L.x + R.x) / 2);
        if (boxes.some(b => Math.abs(b.x - L.x) < tol * 2 && Math.abs(b.x + b.w - R.x) < tol * 2 && b.y < y2 && b.y + b.h > y1)) continue;
        const fit = (yEnd, dir) => {   // coarse grid first, then refine around the best cell
          const rmax = Math.min(0.3 * w, 60 * u);
          let best = { share: 0, ry: 0, yc: yEnd };
          for (let yc = yEnd - 3 * tol; yc <= yEnd + 3 * tol; yc += 3) for (let ry = 3; ry <= rmax; ry += 3) {
            const sh = arcShare(inkData, W, H, cx, yc, w / 2, ry, dir, 0.3);
            if (sh > best.share + 0.01) best = { share: sh, ry, yc };
          }
          if (best.share < 0.7) return best;
          const c = best; best = { share: 0, ry: c.ry, yc: c.yc };
          for (let yc = c.yc - 2; yc <= c.yc + 2; yc++) for (let ry = Math.max(3, c.ry - 2); ry <= c.ry + 2; ry++) {
            const sh = arcShare(inkData, W, H, cx, yc, w / 2, ry, dir, 0.15);
            if (sh > best.share + 0.01) best = { share: sh, ry, yc };
          }
          return best;
        };
        const ft = fit(y1, -1), fb = fit(y2, 1);
        if (ft.share < 0.85 || fb.share < 0.85) continue;
        // a lid is a whole ellipse, curved (both its arcs): a box's straight top fits a flat "arc" as well
        let lid = null;
        for (let ry = Math.max(3 * u, 0.06 * w) | 0; ry <= Math.min(0.3 * w, 60 * u) && !lid; ry += 2) {
          for (let yc = y1 - 2 * tol; yc <= y1 + 2 * tol && !lid; yc += 2) {
            if (arcShare(inkData, W, H, cx, yc, w / 2, ry, -1, 0.15) >= 0.75 && arcShare(inkData, W, H, cx, yc, w / 2, ry, 1, 0.15) >= 0.75) lid = { ry, yc };
          }
        }
        if (!lid) continue;
        const up = Math.min(lid.yc - lid.ry, ft.yc - ft.ry), dn = fb.yc + fb.ry;
        const cyl = { x: L.x, y: up, w, h: dn - up, shape: 'cylinder', cov: 1, cap: 2 * lid.ry };
        if (boxes.some(b => contains(cyl, b, tol))) continue;   // a data store holds no other shapes
        cyl.share = ft.share + fb.share;
        // one data store, found from several pairs of sides (a blurred outline gives two runs a side): the best fit
        const twin = boxes.findIndex(b => b.shape === 'cylinder' && iou(b, cyl) > 0.4);
        if (twin >= 0) { if (boxes[twin].share >= cyl.share) continue; boxes.splice(twin, 1); }
        boxes.push(cyl);
      }
    }
    lap('cylinders');
    // a frame round a label (a caption's halo, a text box's border) is no taller than about two lines of text
    const wordH = (() => { const hs = words.map(w => w.bbox.y1 - w.bbox.y0).filter(v => v > 0).sort((a, b) => a - b); return hs.length ? hs[hs.length >> 1] : 12 * u; })();
    const frames = [];
    for (let i = boxes.length - 1; i >= 0; i--) {
      const b = boxes[i];
      if (b.shape !== 'cylinder' && Math.min(b.w, b.h) < 2.2 * wordH && words.some(w => w.bbox.x0 >= b.x - tol && w.bbox.x1 <= b.x + b.w + tol && w.bbox.y0 >= b.y - tol && w.bbox.y1 <= b.y + b.h + tol)) frames.push(...boxes.splice(i, 1));
    }
    // a box whose top side is the foot of a filled header strip as wide as it starts at the strip's top (its name is there)
    const strips = picture.strips || [];
    for (const b of boxes) {
      const st = b.shape !== 'cylinder' && strips.find(s => Math.abs(s.x - b.x) <= corner && Math.abs(s.x + s.w - b.x - b.w) <= corner && Math.abs(s.y + s.h - b.y) <= 2 * tol && s.y < b.y);
      if (st) { b.h += b.y - st.y; b.y = st.y; }
    }
    for (const b of boxes) {
      if (!b.shape) b.shape = b.rounded ? 'rounded' : 'rect';
      b.dashed = b.shape !== 'cylinder' && rowInkShare(inkData, W, b.y, b.x + corner, b.x + b.w - corner, tol) < 0.85;
    }
    // ---- icons: solid blobs, from colour alone and from colour or dark ink, found before the arrowheads
    const icons = found.icons;
    // a cylinder holds no icon (it would be a swimlane or a frame around one); a box mostly inside an icon, or that
    // is an icon's own tile, is part of the icon's drawing
    const overlap = (a, b) => Math.max(0, Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x)) * Math.max(0, Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y));
    for (let i = boxes.length - 1; i >= 0; i--) {
      const b = boxes[i];
      // (an icon in a cylinder's body, below its lid: a frame drawn round a component, not a data store)
      const body = b.shape === 'cylinder' && icons.some(ic => insideBox(b, ic, tol) && ic.y >= b.y + b.cap && Math.min(ic.w, ic.h) >= 0.5 * ui);
      if (body || icons.some(ic => overlap(ic, b) >= 0.6 * b.w * b.h || iou(ic, b) > 0.5)) boxes.splice(i, 1);
    }
    // what is left of an "icon" inside a data store is the store's own drawing (its shaded lid)
    for (let i = icons.length - 1; i >= 0; i--) if (boxes.some(b => b.shape === 'cylinder' && insideBox(b, icons[i], tol))) icons.splice(i, 1);
    // containers: boxes holding other boxes, or an icon, or as big as a zone
    for (const b of boxes) {
      b.holds = boxes.some(o => o !== b && contains(b, o, tol));
      b.holdsIcon = icons.some(ic => insideBox(b, ic, 0) && !(iou(ic, b) > 0.5));
      b.big = b.w * b.h >= 16 * ui * ui;
    }
    lap('icons');
    // ---- arrowheads: blobs that survive an opening which removes thin strokes (icons blanked first)
    const sw = strokeWidth(ink, W, H, u);
    const arrows = findHeads(ink, icons, u, M, sw);
    lap('arrowheads');
    // ---- stars: a filled 5-point star of about text height (Tesseract's model has no ★)
    const starDbg = opts.debug ? [] : null;
    const stars = findStars(gray, words, u, M, starDbg);
    lap('stars');
    // a small frame holding one icon and no other box (its title on or inside its top side) is one component drawn as
    // a framed picture, not a zone: the frame is the component and the icon its picture; a frame whose title was
    // written over its top side is taken to the title's top, so the title is inside it
    for (const b of boxes) {
      if (b.shape === 'cylinder' || b.holds || Math.max(b.w, b.h) > 10 * ui) continue;
      const inIt = icons.filter(ic => insideBox(b, ic, 0) && !(iou(ic, b) > 0.5));
      if (inIt.length !== 1 || stars.some(st => insideBox(b, st, 0)) || inIt[0].w * inIt[0].h < 0.03 * b.w * b.h) continue;
      // (an icon with its own caption under it, in the frame, is the component: the frame's title is a grouping's)
      const ic = inIt[0];
      if (words.some(w => w.bbox.y0 >= ic.y + ic.h - 2 * u && w.bbox.y0 <= ic.y + ic.h + 1.5 * ui && w.bbox.x1 >= ic.x - ic.w && w.bbox.x0 <= ic.x + 2 * ic.w && w.bbox.y1 <= b.y + b.h)) continue;
      // (and it has a title of its own, on or inside its top: a frame with no name is left a frame)
      if (!words.some(w => (w.bbox.y0 + w.bbox.y1) / 2 >= b.y - 1.5 * titleH && w.bbox.y1 <= ic.y + 2 * u && w.bbox.x0 >= b.x - tol && w.bbox.x1 <= b.x + b.w + tol)) continue;
      b.holdsIcon = false; b.big = false; b.picture = inIt[0];
      icons.splice(icons.indexOf(inIt[0]), 1);
      if (b.titled) {
        const t = words.filter(w => Math.abs((w.bbox.y0 + w.bbox.y1) / 2 - b.y) <= 1.5 * titleH && w.bbox.x0 >= b.x && w.bbox.x1 <= b.x + b.w);
        if (t.length) { const y0 = Math.min(...t.map(w => w.bbox.y0)) - tol; if (y0 < b.y) { b.h += b.y - y0; b.y = y0; } }
      }
    }
    // ---- connectors: what is left once box outlines, icons, stars and text are gone
    const rest = ink;   // (the ink itself: what is left of it once box outlines, icons, stars and text are gone)
    const edgeW = Math.max(2, Math.round(5 * u));
    for (const b of boxes) {
      if (b.shape === 'cylinder') {   // the whole outline area of a cylinder goes, it is mostly arcs
        cv.rectangle(rest, new cv.Point(b.x - edgeW, b.y - edgeW), new cv.Point(b.x + b.w + edgeW, b.y + b.h + edgeW), new cv.Scalar(0), -1);
      } else {
        cv.rectangle(rest, new cv.Point(b.x, b.y), new cv.Point(b.x + b.w, b.y + b.h), new cv.Scalar(0), edgeW * 2);
        // a box holding a box or an icon, or as big as a zone, is a container: its inside stays (its connectors)
        if (!b.holds && !b.holdsIcon && !b.big) cv.rectangle(rest, new cv.Point(b.x, b.y), new cv.Point(b.x + b.w, b.y + b.h), new cv.Scalar(0), -1);
      }
    }
    for (const f of frames) cv.rectangle(rest, new cv.Point(f.x, f.y), new cv.Point(f.x + f.w, f.y + f.h), new cv.Scalar(0), edgeW * 2);
    // a filled strip (a header, a dark box) carries no connector: its edges and the gaps between its letters go
    for (const s of strips) cv.rectangle(rest, new cv.Point(s.x - edgeW, s.y - edgeW), new cv.Point(s.x + s.w + edgeW, s.y + s.h + edgeW), new cv.Scalar(0), -1);
    // a label the text reader was unsure of ("ETL" on its line): a mark with two letters or more (a mark of dashes is a
    // line's own ink)
    const labels = (opts.marks || []).filter(m => /[A-Za-z0-9].*[A-Za-z0-9]/.test(String(m.text || '')) && m.bbox.x1 - m.bbox.x0 <= 12 * (m.bbox.y1 - m.bbox.y0));
    for (const ic of icons) { const g = Math.round(2 * u); cv.rectangle(rest, new cv.Point(ic.x - g, ic.y - g), new cv.Point(ic.x + ic.w + g, ic.y + ic.h + g), new cv.Scalar(0), -1); }
    for (const st of stars) cv.rectangle(rest, new cv.Point(st.x - 1, st.y - 1), new cv.Point(st.x + st.w + 1, st.y + st.h + 1), new cv.Scalar(0), -1);
    const restAll = M(new cv.Mat()); rest.copyTo(restAll);   // (with the dashes and dots the letter filter drops: for tracing)
    dropLetters(rest, u);
    lap('removeBoxes');
    // line segments (any angle) from the remaining strokes
    const hl = M(new cv.Mat());
    cv.HoughLinesP(rest, hl, 1, Math.PI / 360, Math.max(6, Math.round(9 * u)), Math.max(5, Math.round(8 * u)), Math.max(2, Math.round(6 * u)));
    let segs = [];
    for (let i = 0; i < hl.rows; i++) { const d = hl.data32S; segs.push({ x1: d[i * 4], y1: d[i * 4 + 1], x2: d[i * 4 + 2], y2: d[i * 4 + 3] }); }
    const rawSegs = segs.length;
    segs = mergeSegments(segs, Math.max(3, Math.round(4 * u)));
    // pieces wholly inside such a label are its letters, not line pieces (a line through it is kept, and one cut by it
    // is joined again across it, as across a label read)
    {
      const g = 2 * u, inL = (x, y) => labels.some(m => x >= m.bbox.x0 - g && x <= m.bbox.x1 + g && y >= m.bbox.y0 - g && y <= m.bbox.y1 + g);
      segs = segs.filter(sg => !(inL(sg.x1, sg.y1) && inL(sg.x2, sg.y2)));
    }
    // a "head" inside an icon is part of its pictogram
    for (let i = arrows.length - 1; i >= 0; i--) {
      const a = arrows[i], g = 2 * u;
      if (icons.concat(boxes.filter(b => b.picture).map(b => b.picture)).some(ic => a.tip.x >= ic.x - g && a.tip.x <= ic.x + ic.w + g && a.tip.y >= ic.y - g && a.tip.y <= ic.y + ic.h + g
        && a.base.x >= ic.x - g && a.base.x <= ic.x + ic.w + g && a.base.y >= ic.y - g && a.base.y <= ic.y + ic.h + g)) arrows.splice(i, 1);
    }
    // a "head" where three strokes or more meet from different directions is the blot of a fan's root, not a head
    for (let i = arrows.length - 1; i >= 0; i--) {
      const a = arrows[i], g = 3 * u, bx = a.box;
      const into = segs.filter(sg => Math.hypot(sg.x2 - sg.x1, sg.y2 - sg.y1) >= 10 * u).map(sg => {
        const inA = sg.x1 >= bx.x - g && sg.x1 <= bx.x + bx.w + g && sg.y1 >= bx.y - g && sg.y1 <= bx.y + bx.h + g;
        const inB = sg.x2 >= bx.x - g && sg.x2 <= bx.x + bx.w + g && sg.y2 >= bx.y - g && sg.y2 <= bx.y + bx.h + g;
        if (inA === inB) return null;
        return inA ? Math.atan2(sg.y2 - sg.y1, sg.x2 - sg.x1) : Math.atan2(sg.y1 - sg.y2, sg.x1 - sg.x2);
      }).filter(v => v != null);
      const dirs = [];
      for (const t of into) if (!dirs.some(o => Math.abs(Math.atan2(Math.sin(t - o), Math.cos(t - o))) < 0.35)) dirs.push(t);
      // (a true head points along one of its strokes: base → tip against a stroke coming in, within 25°)
      const axis = Math.atan2(a.tip.y - a.base.y, a.tip.x - a.base.x);
      const along = into.some(t => Math.abs(Math.atan2(Math.sin(t + Math.PI - axis), Math.cos(t + Math.PI - axis))) < 0.44);
      if (dirs.length >= 4 && !along) arrows.splice(i, 1);
    }
    // each head joins the chaining as a short segment base → tip, so a line cut by a label still reaches its head
    for (const a of arrows) segs.push({ x1: a.base.x, y1: a.base.y, x2: a.tip.x, y2: a.tip.y, head: true });
    lap('hough');
    // what may not be bridged (icons, node boxes) and where ink was erased (box borders) for the corner joins
    const nodeBoxes = boxes.filter(b => b.shape === 'cylinder' || !(b.holds || b.holdsIcon || b.big));
    const blockers = icons.concat(nodeBoxes.filter(b => !icons.some(ic => iou(ic, b) > 0.5)));
    const erased = [];
    for (const b of boxes) {
      if (b.shape === 'cylinder') continue;
      erased.push({ x: b.x - edgeW, y: b.y - edgeW, w: b.w + 2 * edgeW, h: 2 * edgeW }, { x: b.x - edgeW, y: b.y + b.h - edgeW, w: b.w + 2 * edgeW, h: 2 * edgeW },
        { x: b.x - edgeW, y: b.y - edgeW, w: 2 * edgeW, h: b.h + 2 * edgeW }, { x: b.x + b.w - edgeW, y: b.y - edgeW, w: 2 * edgeW, h: b.h + 2 * edgeW });
    }
    const polylines = chain(segs, { words: words.concat(labels), joinTol: Math.max(4, Math.round(8 * u)), labelGap: Math.round(160 * u),
      coverGap: Math.round(400 * u), blockers, erased, u });
    lap('chain');
    // curved and dash-dot connectors the straight-segment chaining leaves in pieces (or misses): traced whole
    const traced = traceCurves(restAll, polylines, arrows, blockers.concat(boxes.filter(b => !blockers.includes(b))), W, H, u, sw, M, blockers.length);
    lap('curves');
    const out = assemble({ W, H, u, ui, boxes, frames, icons, stars, arrows, polylines, words: words.concat(opts.marks || []), targets: blockers, inkD: inkAll.data, wordD: wordMask.data });
    lap('assemble');
    const cover = inkCoverage(inkAll, wordMask, out, u, M);
    out.inkCoverage = cover.coverage;
    out.unexplained = cover.regions;
    lap('ink');
    out.u = +u.toFixed(3);
    out.stroke = sw;
    out.fills = opts.edges ? null : countFills(gray, u, M);
    out.counts = { hRuns: hSegs.length, vRuns: vSegs.length, rectCandidates: rects.length, houghRaw: rawSegs, segments: segs.length, polylines: polylines.length,
      boxes: boxes.length, icons: icons.length, stars: stars.length, arrows: arrows.length, traced };
    out.timings = T;
    if (opts.debug) out.debug = { v: self.__vdbg, icons: iconDbg, stars: starDbg, vSegs: vSegs.filter(v => v.len > 60 * u), hSegs: hSegs.filter(h => h.len > 60 * u), solids: found.solids, rects, boxes };
    return out;
  } finally {
    for (const m of keep) { try { m.delete(); } catch (_) { /* already gone */ } }
  }
}

/**
 * Connectors drawn curved, or dashed with gaps wider than the chaining bridges: the ink left once the lines already
 * whole (both ends at a component) are taken out is thickened by 4u (dashes and dots run together), and each thin
 * stroke at least 50u long is followed end to end (the longest path through it) → a polyline from one component to
 * another, ending at an arrowhead's tip when one lies at its end. Pieces of it the chaining found are replaced by it.
 * Only a stroke whose two ends are at two different components (or at one and an arrowhead) is taken.
 */
function traceCurves(rest, polylines, arrows, targets, W, H, u, sw, M, nodes = targets.length) {
  const near = (p, b, d) => p.x >= b.x - d && p.x <= b.x + b.w + d && p.y >= b.y - d && p.y <= b.y + b.h + d;
  const reach = 40 * u;
  // (a container's end is at its border; a component's anywhere near it)
  const border = (p, b, d) => near(p, b, d) && !(p.x > b.x + d && p.x < b.x + b.w - d && p.y > b.y + d && p.y < b.y + b.h - d);
  const at = p => targets.findIndex((b, i) => (i < nodes ? near(p, b, reach) : border(p, b, reach)));
  const whole = pl => { const a = at(pl.pts[0]), b = at(pl.pts[pl.pts.length - 1]); return a >= 0 && b >= 0 && a !== b; };
  const left = M(new cv.Mat()); rest.copyTo(left);
  const thick = Math.max(3, Math.round(sw + 6 * u));
  for (const pl of polylines) if (whole(pl)) for (let i = 1; i < pl.pts.length; i++) cv.line(left, new cv.Point(pl.pts[i - 1].x, pl.pts[i - 1].y), new cv.Point(pl.pts[i].x, pl.pts[i].y), new cv.Scalar(0), thick);
  // (nothing inside a component: its own drawing)
  for (const b of targets) cv.rectangle(left, new cv.Point(b.x + 2 * u, b.y + 2 * u), new cv.Point(b.x + b.w - 2 * u, b.y + b.h - 2 * u), new cv.Scalar(0), -1);
  const out = [];
  // two passes: dashes and dots run together within 8u, then (what is left) long dashes within 18u
  for (const kr of [8, 18]) {
  const tube = M(new cv.Mat()), k = M(cv.getStructuringElement(cv.MORPH_ELLIPSE, new cv.Size(odd(kr * u), odd(kr * u))));
  cv.dilate(left, tube, k);
  const lab = M(new cv.Mat()), st = M(new cv.Mat()), ce = M(new cv.Mat());
  const n = cv.connectedComponentsWithStats(tube, lab, st, ce, 8, cv.CV_32S);
  const L = lab.data32S, S = st.data32S, inkL = left.data;
  const minLen = 50 * u, tw = kr * u + sw;
  const found = [];
  for (let c = 1; c < n && out.length < 60; c++) {
    const x = S[c * 5], y = S[c * 5 + 1], w = S[c * 5 + 2], h = S[c * 5 + 3], area = S[c * 5 + 4];
    if (Math.max(w, h) < minLen || area > 0.25 * W * H) continue;
    // the longest path through it: from any pixel to the farthest, then from there to the farthest again
    const bfs = (sx, sy, keepParent) => {
      const idx = (yy, xx) => (yy - y) * w + (xx - x);
      const D = new Int32Array(w * h).fill(-1), P = keepParent ? new Int32Array(w * h).fill(-1) : null;
      const q = new Int32Array(area + 1); let qh = 0, qt = 0;
      D[idx(sy, sx)] = 0; q[qt++] = sy * W + sx; let last = sy * W + sx;
      while (qh < qt) {
        const v = q[qh++], vy = (v / W) | 0, vx = v - vy * W; last = v;
        for (let dy = -1; dy <= 1; dy++) for (let dx = -1; dx <= 1; dx++) {
          if (!dx && !dy) continue;
          const nx = vx + dx, ny = vy + dy;
          if (nx < x || nx >= x + w || ny < y || ny >= y + h || L[ny * W + nx] !== c) continue;
          const j = idx(ny, nx);
          if (D[j] >= 0) continue;
          D[j] = D[idx(vy, vx)] + 1; if (P) P[j] = v; if (qt < q.length) q[qt++] = ny * W + nx;
        }
      }
      return { last, D, P, idx };
    };
    let s0 = -1;
    for (let yy = y; yy < y + h && s0 < 0; yy++) for (let xx = x; xx < x + w; xx++) if (L[yy * W + xx] === c) { s0 = yy * W + xx; break; }
    if (s0 < 0) continue;
    const a = bfs(s0 % W, (s0 / W) | 0, false).last;
    const r = bfs(a % W, (a / W) | 0, true);
    const b = r.last;
    const len = r.D[r.idx((b / W) | 0, b % W)];
    if (len < minLen || area > 1.8 * tw * len) continue;   // not a thin stroke (a blot, a word, a crossing of many)
    // the ink itself along the path: at least half the path has ink within the tube (a dash-dot line has some)
    const path = [];
    for (let v = b; v >= 0; v = r.P[r.idx((v / W) | 0, v % W)]) { path.push({ x: v % W, y: (v / W) | 0 }); if (v === a) break; }
    let inkOn = 0;
    for (const p of path) { let f = 0; const g = Math.round(4 * u); for (let dy = -g; dy <= g && !f; dy += 2) for (let dx = -g; dx <= g && !f; dx += 2) { const xx = p.x + dx, yy = p.y + dy; if (xx >= 0 && yy >= 0 && xx < W && yy < H && inkL[yy * W + xx]) f = 1; } inkOn += f; }
    if (inkOn < 0.5 * path.length) continue;
    // simplify: a point every 4u, then the points off the straight line by more than 2u
    const step = Math.max(2, Math.round(4 * u)), sp = path.filter((_, i) => i % step === 0 || i === path.length - 1);
    const pts = rdp(sp, 2 * u);
    // an arrowhead at an end: the line ends at its tip
    for (const end of [0, 1]) {
      const p = end ? pts[pts.length - 1] : pts[0];
      const h = arrows.find(ar => Math.hypot(ar.base.x - p.x, ar.base.y - p.y) <= 8 * u || Math.hypot(ar.tip.x - p.x, ar.tip.y - p.y) <= 4 * u);
      if (h && Math.hypot(h.tip.x - p.x, h.tip.y - p.y) > 2 * u) { if (end) pts.push({ x: h.tip.x, y: h.tip.y }); else pts.unshift({ x: h.tip.x, y: h.tip.y }); }
    }
    const e0 = at(pts[0]), e1 = at(pts[pts.length - 1]);
    const headAt = p => arrows.some(ar => Math.hypot(ar.tip.x - p.x, ar.tip.y - p.y) <= 2 * u);
    // (an end at a container's border counts only with an arrowhead there: a pale outline is not a connector)
    const okEnd = (e, p) => e >= 0 && (e < nodes || headAt(p));
    // (a stroke with no arrowhead is taken only when it curves: a straight, square stroke the chaining did not take
    // is a box's outline or a frame's side)
    let slant = 0, all = 0;
    for (let i = 1; i < pts.length; i++) {
      const dx = Math.abs(pts[i].x - pts[i - 1].x), dy = Math.abs(pts[i].y - pts[i - 1].y), l = Math.hypot(dx, dy);
      all += l; if (dx > 0.18 * l && dy > 0.18 * l) slant += l;
    }
    const curved = slant >= 0.3 * all;   // (a box's rounded corners are a small part of its outline)
    if (!curved && !headAt(pts[0]) && !headAt(pts[pts.length - 1])) continue;
    const pa = pts[0], pb = pts[pts.length - 1];
    if (!((okEnd(e0, pa) && okEnd(e1, pb) && e0 !== e1) || (e0 >= 0 && e0 < nodes && headAt(pb)) || (e1 >= 0 && e1 < nodes && headAt(pa)))) continue;
    found.push({ pts, traced: true, c });
  }
  // the chaining's pieces of a traced stroke go: it is whole now
  for (let i = polylines.length - 1; i >= 0; i--) {
    const pl = polylines[i];
    if (whole(pl)) continue;
    const ids = pl.pts.map(p => L[Math.round(clamp(p.y, 0, H - 1)) * W + Math.round(clamp(p.x, 0, W - 1))]);
    if (found.some(o => ids.filter(v => v === o.c).length >= 0.8 * ids.length)) polylines.splice(i, 1);
  }
  // (what this pass took is not looked at again)
  for (const o of found) {
    for (let q = 1; q < o.pts.length; q++) cv.line(left, new cv.Point(o.pts[q - 1].x, o.pts[q - 1].y), new cv.Point(o.pts[q].x, o.pts[q].y), new cv.Scalar(0), Math.round(kr * u + sw));
    delete o.c; out.push(o);
  }
  }
  for (const o of out) polylines.push(o);
  return out.length;
}
/** Ramer-Douglas-Peucker on {x, y} points. */
function rdp(pts, eps) {
  if (pts.length < 3) return pts.slice();
  const a = pts[0], b = pts[pts.length - 1];
  let best = -1, bd = 0;
  for (let i = 1; i < pts.length - 1; i++) { const d = lineDist({ x1: a.x, y1: a.y, x2: b.x, y2: b.y }, pts[i].x, pts[i].y); if (d > bd) { bd = d; best = i; } }
  if (bd <= eps) return [a, b];
  return rdp(pts.slice(0, best + 1), eps).slice(0, -1).concat(rdp(pts.slice(best), eps));
}

/**
 * Boxes drawn as fills only (no outline): fewer than 3 boxes found while the picture holds 3 or more filled regions of a
 * box's size → read again with the fills' edges as ink (§3.7.5).
 */
function detectAll(words, opts) {
  const first = detect(words, opts);
  if (opts.edges || first.counts.boxes >= 3 || (first.fills || 0) < 3) return first;
  const again = detect(words, Object.assign({}, opts, { edges: true }));
  again.counts.edgesFrom = { boxes: first.counts.boxes, fills: first.fills };
  for (const k of Object.keys(first.timings)) again.timings[k + 'First'] = first.timings[k];
  return again;
}

/** Filled regions of at least a box's size (light tints included), strokes and text opened away: how many. */
function countFills(gray, u, M) {
  const fill = M(new cv.Mat()); cv.threshold(gray, fill, 238, 255, cv.THRESH_BINARY_INV);
  const k = M(cv.getStructuringElement(cv.MORPH_RECT, new cv.Size(odd(6 * u), odd(6 * u))));
  cv.morphologyEx(fill, fill, cv.MORPH_OPEN, k);
  const lab = M(new cv.Mat()), st = M(new cv.Mat()), ce = M(new cv.Mat());
  const n = cv.connectedComponentsWithStats(fill, lab, st, ce, 8, cv.CV_32S);
  const side = 36 * u, ui = 48 * u;
  let c = 0;
  for (let i = 1; i < n; i++) {
    const w = st.intAt(i, 2), h = st.intAt(i, 3), a = st.intAt(i, 4);
    if (w >= side && h >= side && a >= 0.6 * w * h && !(w <= 2 * ui && h <= 2 * ui && Math.max(w, h) <= 1.3 * Math.min(w, h) && a >= 0.9 * w * h)) c++;   // (not an icon's tile)
  }
  return c;
}

// ---------------------------------------------------------------- icons, heads, stars

function findIcons(rgba, gray, wordMask, words, W, H, u, M, dbg) {
  const ui = 48 * u;
  const rgb = M(new cv.Mat()); cv.cvtColor(rgba, rgb, cv.COLOR_RGBA2RGB);
  const hsv = M(new cv.Mat()); cv.cvtColor(rgb, hsv, cv.COLOR_RGB2HSV);
  const hd = hsv.data, gd = gray.data, wd = wordMask.data;
  // colour (pass 0) and colour or dark (pass 1) are found apart, so a dark arrowhead touching a coloured tile is not part of it
  const byPass = [[], []], solids = [];
  for (const pass of [0, 1]) {
    const solid = M(cv.Mat.zeros(H, W, cv.CV_8UC1)); const sd = solid.data;
    for (let k = 0, q = 0; k < W * H; k++, q += 3) {
      const S = hd[q + 1], V = hd[q + 2];
      if (pass ? gd[k] < 110 || (S >= 64 && V >= 40) : S >= 64 && V >= 40) sd[k] = 255;
    }
    // dark pictograms are drawn ~1.6× a connector's stroke: a 2u opening keeps them and drops connectors at any work size
    const ko = M(cv.getStructuringElement(cv.MORPH_ELLIPSE, new cv.Size(odd((pass ? 2 : 3) * u), odd((pass ? 2 : 3) * u))));
    cv.morphologyEx(solid, solid, cv.MORPH_OPEN, ko);
    const kc = M(cv.getStructuringElement(cv.MORPH_ELLIPSE, new cv.Size(odd(4 * u), odd(4 * u))));
    cv.morphologyEx(solid, solid, cv.MORPH_CLOSE, kc);
    const lab = M(new cv.Mat()), st = M(new cv.Mat()), ce = M(new cv.Mat());
    const n = cv.connectedComponentsWithStats(solid, lab, st, ce, 8, cv.CV_32S);
    const od = solid.data, L32 = lab.data32S;   // (density over the closed mask)
    const shapeOk = (w, h) => !(Math.max(w, h) < 0.5 * ui || Math.max(w, h) > 4 * ui || Math.min(w, h) < 0.25 * ui || Math.max(w, h) > 2.2 * Math.min(w, h));   // icons are about square
    const comps = [];
    for (let i = 1; i < n; i++) {
      const x = st.intAt(i, 0), y = st.intAt(i, 1), w = st.intAt(i, 2), h = st.intAt(i, 3);
      // a badge: a small, nearly square, mostly filled blob (painted onto the side masks, §3.7.5)
      if (pass && Math.min(w, h) >= 8 * u && Math.max(w, h) <= 0.9 * ui && Math.max(w, h) <= 1.5 * Math.min(w, h) && st.intAt(i, 4) >= 0.5 * w * h) solids.push({ x, y, w, h });
      if (dbg && Math.max(w, h) >= 0.3 * ui && Math.max(w, h) <= 6 * ui) dbg.push({ pass, x, y, w, h });
      comps.push({ i, x, y, w, h });
    }
    // the blobs to judge: each icon-shaped blob, and an icon drawn in separate parts (heads apart from bodies): a part
    // too flat or too small to be an icon alone, with the parts within 5u of it, when together they are icon-shaped
    const cands = comps.filter(c => shapeOk(c.w, c.h)).map(c => Object.assign({ ids: new Set([c.i]) }, c));
    {
      const g = 5 * u, near = (a, b) => a.x - g <= b.x + b.w && b.x - g <= a.x + a.w && a.y - g <= b.y + b.h && b.y - g <= a.y + a.h;
      const parts = comps.filter(c => !shapeOk(c.w, c.h) && Math.max(c.w, c.h) >= 0.15 * ui && Math.max(c.w, c.h) <= 4 * ui);
      for (const a of parts) {
        if (Math.max(a.w, a.h) < 0.6 * ui || Math.min(a.w, a.h) < 0.25 * ui) continue;
        const grp = { ids: new Set([a.i]), x: a.x, y: a.y, w: a.w, h: a.h, parts: true };
        for (let grown = true; grown;) {
          grown = false;
          for (const b of parts) {
            if (grp.ids.has(b.i) || !near(grp, b)) continue;
            const x = Math.min(grp.x, b.x), y = Math.min(grp.y, b.y);
            grp.w = Math.max(grp.x + grp.w, b.x + b.w) - x; grp.h = Math.max(grp.y + grp.h, b.y + b.h) - y; grp.x = x; grp.y = y;
            grp.ids.add(b.i); grown = true;
          }
        }
        if (grp.ids.size >= 2 && shapeOk(grp.w, grp.h) && !cands.some(c => c.parts && iou(c, grp) > 0.9)) cands.push(grp);
      }
    }
    for (const cd of cands) {
      const { x, y, w, h, ids } = cd;
      let ink = 0, sat = 0, word = 0;
      for (let yy = y; yy < y + h; yy++) for (let xx = x; xx < x + w; xx++) {
        const k = yy * W + xx; if (!ids.has(L32[k])) continue;
        if (od[k]) { ink++; if (hd[k * 3 + 1] >= 64) sat++; }
        if (wd[k]) word++;
      }
      const area = w * h, density = ink / area;
      if (word > 0.5 * area && density < 0.5) continue;   // a run of text the OCR read (a solid tile is an icon, whatever the OCR made of it)
      // letters run together (a bold title's): dark, inside a word of three letters or more that is much wider than them
      const g = 2 * u;
      if (sat < 0.2 * ink && words.some(wd => { const b = wd.bbox; return (String(wd.text).match(/[A-Za-z0-9]/g) || []).length >= 3 && b.x1 - b.x0 >= 1.5 * w
        && x >= b.x0 - g && x + w <= b.x1 + g && y >= b.y0 - g && y + h <= b.y1 + g; })) continue;
      if (dbg) dbg.push({ pass, x, y, w, h, density: +density.toFixed(2), word, sat });
      if (density < 0.12) continue;
      byPass[pass].push({ x, y, w, h, density: +density.toFixed(2), sat: +(sat / Math.max(1, ink)).toFixed(2), conf: +Math.min(0.9, 0.5 + density / 2).toFixed(2) });
    }
  }
  const icons = [];
  for (const c of byPass[1]) { const tile = byPass[0].find(x => iou(x, c) >= 0.6); icons.push(tile || c); }
  // a colour tile whose dark-ink blob was too big (a dark connector touching it) is still an icon
  const meets = (a, b) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
  for (const t of byPass[0]) if (!icons.some(ic => meets(ic, t))) icons.push(t);
  // merge icons within 2u
  for (let again = true; again;) {
    again = false;
    for (let a = 0; a < icons.length && !again; a++) for (let b = a + 1; b < icons.length; b++) {
      const A = icons[a], B = icons[b], g = 2 * u;
      if (A.x - g > B.x + B.w || B.x - g > A.x + A.w || A.y - g > B.y + B.h || B.y - g > A.y + A.h) continue;
      const x = Math.min(A.x, B.x), y = Math.min(A.y, B.y);
      const m = { x, y, w: Math.max(A.x + A.w, B.x + B.w) - x, h: Math.max(A.y + A.h, B.y + B.h) - y };
      if (Math.max(m.w, m.h) > 4 * ui) continue;
      icons[a] = Object.assign({}, A, m, { conf: Math.max(A.conf, B.conf) }); icons.splice(b, 1); again = true; break;
    }
  }
  return { icons, solids };
}

/**
 * A container's badge (a filled square on its corner) cuts its top and left sides short of the corner: a badge that
 * touches the end of a long horizontal or vertical stroke is painted onto both side masks, so the sides run on through it.
 */
function paintBadges(solids, hMask, vMask, u) {
  if (!solids.length) return;
  const W = hMask.cols, H = hMask.rows, hd = hMask.data, vd = vMask.data;
  const g = Math.max(2, Math.round(3 * u)), long = Math.round(100 * u);
  const runAt = (d, x0, y0, dx, dy) => {   // a stroke starting at (x0, y0) and going at least `long` along (dx, dy)
    let n = 0, first = 0;
    for (let t = 0, x = x0, y = y0; t < long + g; t++, x += dx, y += dy) {
      if (x < 0 || y < 0 || x >= W || y >= H) break;
      if (d[y * W + x]) { n++; if (t < 2 * g) first++; }
    }
    return first >= g && n >= long * 0.8;
  };
  for (const b of solids) {
    // the sides that stop at the badge carry on through it, column by column (row by row): the side's own line only
    for (let x = Math.max(0, b.x - g); x < Math.min(W, b.x + b.w + g); x++) {
      if (!runAt(vd, x, Math.min(H - 1, b.y + b.h + g), 0, 1) && !runAt(vd, x, Math.max(0, b.y - g), 0, -1)) continue;
      for (let y = Math.max(0, b.y - g); y < Math.min(H, b.y + b.h + g); y++) vd[y * W + x] = 255;
    }
    for (let y = Math.max(0, b.y - g); y < Math.min(H, b.y + b.h + g); y++) {
      if (!runAt(hd, Math.min(W - 1, b.x + b.w + g), y, 1, 0) && !runAt(hd, Math.max(0, b.x - g), y, -1, 0)) continue;
      for (let x = Math.max(0, b.x - g); x < Math.min(W, b.x + b.w + g); x++) hd[y * W + x] = 255;
    }
  }
}

/**
 * The drawing's usual stroke width: the commonest length of the short ink runs across rows and down columns (1 to 12u
 * long; a stroke crossed square on gives its width). Lines drawn thick for the picture's size need a wider opening to
 * be told from their arrowheads.
 */
function strokeWidth(ink, W, H, u) {
  const d = ink.data, maxL = Math.max(3, Math.round(12 * u)), hist = new Uint32Array(maxL + 1);
  const step = Math.max(1, Math.round(2 * u));
  for (let y = 0; y < H; y += step) for (let x = 0; x < W;) {
    if (!d[y * W + x]) { x++; continue; }
    let e = x; while (e < W && d[y * W + e]) e++;
    if (e - x <= maxL) hist[e - x]++;
    x = e;
  }
  for (let x = 0; x < W; x += step) for (let y = 0; y < H;) {
    if (!d[y * W + x]) { y++; continue; }
    let e = y; while (e < H && d[e * W + x]) e++;
    if (e - y <= maxL) hist[e - y]++;
    y = e;
  }
  let best = 1;
  for (let L = 1; L <= maxL; L++) if (hist[L] > hist[best]) best = L;
  return best;
}

function findHeads(ink, icons, u, M, sw = 0) {
  const thick = M(new cv.Mat());
  // 3.5u (5u erased 11 px heads); wider for strokes drawn thicker than 2.5u, so a thick line is still opened away
  const kd = sw > 2.5 * u ? Math.max(3.5 * u, 1.5 * sw + 1) : 3.5 * u, ka = (kd / (3.5 * u)) ** 2;
  const ko = M(cv.getStructuringElement(cv.MORPH_ELLIPSE, new cv.Size(odd(kd), odd(kd))));
  const noIcons = ink;   // icon tiles out of the ink first: a head touching a tile would merge with its outline
  const g = Math.round(u);
  for (const ic of icons) cv.rectangle(noIcons, new cv.Point(ic.x - g, ic.y - g), new cv.Point(ic.x + ic.w + g, ic.y + ic.h + g), new cv.Scalar(0), -1);
  cv.morphologyEx(noIcons, thick, cv.MORPH_OPEN, ko);
  const arrows = [];
  const cs = M(new cv.MatVector()), hi = M(new cv.Mat());
  cv.findContours(thick, cs, hi, cv.RETR_EXTERNAL, cv.CHAIN_APPROX_SIMPLE);
  for (let i = 0; i < cs.size(); i++) {
    const c = cs.get(i);
    try {
      const area = cv.contourArea(c);
      if (area < 14 * u * u * ka || area > 600 * u * u * ka) continue;
      const tri = new cv.Mat();
      cv.minEnclosingTriangle(c, tri);
      const P = [0, 1, 2].map(k => ({ x: tri.data32F[k * 2], y: tri.data32F[k * 2 + 1] }));
      tri.delete();
      const triArea = Math.abs((P[1].x - P[0].x) * (P[2].y - P[0].y) - (P[2].x - P[0].x) * (P[1].y - P[0].y)) / 2;
      const fill = area / Math.max(1, triArea);
      if (fill <= 0.6) continue;
      const sd = (a, b) => Math.hypot(P[a].x - P[b].x, P[a].y - P[b].y);
      const opp = [sd(1, 2), sd(0, 2), sd(0, 1)];
      const k = opp.indexOf(Math.min(...opp));   // the tip: the vertex opposite the shortest side
      const base = P.filter((_, n) => n !== k);
      const bx = (base[0].x + base[1].x) / 2, by = (base[0].y + base[1].y) / 2;
      const r = cv.boundingRect(c);
      arrows.push({ tip: { x: Math.round(P[k].x), y: Math.round(P[k].y) }, base: { x: Math.round(bx), y: Math.round(by) }, fill: +fill.toFixed(2),
        box: { x: r.x, y: r.y, w: r.width, h: r.height } });
      cv.drawContours(ink, cs, i, new cv.Scalar(0), -1);   // the head is not part of the line
      cv.drawContours(ink, cs, i, new cv.Scalar(0), Math.max(1, Math.round(u)));
    } finally { c.delete(); }
  }
  return arrows;
}

function findStars(gray, words, u, M, dbg) {
  const stars = [];
  const hs = words.map(w => w.bbox.y1 - w.bbox.y0).filter(v => v > 0).sort((a, b) => a - b);
  const lineH = hs.length ? hs[hs.length >> 1] : 14 * u;
  const dark = M(new cv.Mat()); cv.threshold(gray, dark, 170, 255, cv.THRESH_BINARY_INV);
  // a five-point star, the shape a candidate is matched against (Hu moments: any size, any turn)
  const ref = [];
  for (let k = 0; k < 10; k++) { const a = -Math.PI / 2 + k * Math.PI / 5, r = k % 2 ? 38 : 100; ref.push(Math.round(200 + r * Math.cos(a)), Math.round(200 + r * Math.sin(a))); }
  const starRef = M(cv.matFromArray(10, 1, cv.CV_32SC2, ref));
  const cs = M(new cv.MatVector()), hi = M(new cv.Mat());
  // every outer boundary, not only the outermost: a ★ inside a zone's closed outline is the outline's grandchild
  cv.findContours(dark, cs, hi, cv.RETR_CCOMP, cv.CHAIN_APPROX_NONE);
  for (let i = 0; i < cs.size(); i++) {
    if (hi.data32S[i * 4 + 3] !== -1) continue;   // a hole
    const c = cs.get(i);
    try {
      const r = cv.boundingRect(c);
      const sz = Math.max(r.width, r.height);
      if (sz < 0.5 * lineH || sz > 2.2 * lineH || r.width < 0.7 * r.height || r.width > 1.4 * r.height) continue;
      const area = cv.contourArea(c);
      const hull = new cv.Mat(); cv.convexHull(c, hull, false, true);
      const solidity = area / Math.max(1, cv.contourArea(hull)); hull.delete();
      const ap = new cv.Mat(); cv.approxPolyDP(c, ap, 0.04 * cv.arcLength(c, true), true);
      const verts = ap.rows; ap.delete();
      let defects = 0;
      try {
        const h2 = new cv.Mat(); cv.convexHull(c, h2, false, false);
        if (h2.rows > 3) {
          const df = new cv.Mat(); cv.convexityDefects(c, h2, df);
          for (let k = 0; k < df.rows; k++) if (df.data32S[k * 4 + 3] / 256 > 0.12 * sz) defects++;
          df.delete();
        }
        h2.delete();
      } catch (_) { /* a self-intersecting contour */ }
      const hu = defects >= 3 ? cv.matchShapes(c, starRef, 1, 0) : 9;   // (CONTOURS_MATCH_I1)
      if (dbg) dbg.push({ x: r.x, y: r.y, w: r.width, h: r.height, solidity: +solidity.toFixed(2), defects, verts, hu: +hu.toFixed(3) });
      // measured on the corpus: a drawn ★ has 4-6 deep defects, solidity 0.49-0.65 (a blurred one fills in) and
      // matches a star's Hu moments within 0.12; letters and title glyphs with as many defects are 0.25 or more away
      if (solidity > 0.35 && solidity < 0.68 && defects >= 4 && defects <= 6 && hu <= 0.13 && sz >= 0.7 * lineH) {
        stars.push({ x: r.x, y: r.y, w: r.width, h: r.height, conf: defects === 5 && hu <= 0.07 ? 0.9 : 0.6 });
      }
    } finally { c.delete(); }
  }
  return stars;
}

/** Letter-like leftovers (text the OCR missed): small blobs that are not thin strokes. */
function dropLetters(rest, u) {
  const lab = new cv.Mat(), st = new cv.Mat(), ce = new cv.Mat();
  try {
    const n = cv.connectedComponentsWithStats(rest, lab, st, ce, 8, cv.CV_32S);
    const drop = new Uint8Array(n);
    const small = 20 * u, thin = 4 * u;
    for (let i = 1; i < n; i++) {
      const w = st.intAt(i, 2), h = st.intAt(i, 3), a = st.intAt(i, 4);
      if ((w <= small && h <= small && Math.min(w, h) >= thin) || a < 6 * u * u) drop[i] = 1;
    }
    const L32 = lab.data32S, rd = rest.data;
    for (let k = 0; k < L32.length; k++) if (drop[L32[k]]) rd[k] = 0;
  } finally { lab.delete(); st.delete(); ce.delete(); }
}

// ---------------------------------------------------------------- the reading, assembled (work px)

/**
 * Boxes, icons, stars, heads and polylines → shapes, lines and noise: an icon tile is the icon, not a box; heads are
 * paired with line ends, each end with its confidence; a short stroke or a head on its own is noise; a closed polyline of
 * axis-aligned sides is a box the rectangle search missed; a polyline along a box's border is that border.
 */
function assemble({ W, H, u, ui, boxes, frames, icons, stars, arrows, polylines, words, targets, inkD, wordD }) {
  const shapes = [], lines = [], noise = [];
  let n = 0;
  const id = () => 'c' + (++n);
  const KIND = { rect: 'rect', rounded: 'roundrect', cylinder: 'cylinder' };
  for (const b of boxes) {
    if (icons.some(ic => iou(ic, b) > 0.5) && Math.max(b.w, b.h) <= 4 * ui) continue;   // the icon's own tile
    shapes.push({ id: id(), kind: KIND[b.shape] || 'rect', x: b.x, y: b.y, w: b.w, h: b.h, dashed: !!b.dashed, filled: false, fill: null, stroke: null, sw: 1,
      icon: '', text: '', conf: b.shape === 'cylinder' ? 0.7 : +Math.min(0.95, 0.5 + (b.cov || 0.9) / 2).toFixed(2) });
  }
  for (const f of frames) noise.push({ id: id(), what: 'short-stroke', x: f.x, y: f.y, w: f.w, h: f.h, conf: 0.5 });   // a label's frame
  for (const ic of icons) shapes.push({ id: id(), kind: 'image', x: ic.x, y: ic.y, w: ic.w, h: ic.h, dashed: false, filled: true, fill: null, stroke: null, sw: 0, icon: '', text: '', conf: ic.conf });
  for (const st of stars) shapes.push({ id: id(), kind: 'star', x: st.x, y: st.y, w: st.w, h: st.h, dashed: false, filled: true, fill: null, stroke: null, sw: 0, icon: '', text: '', conf: st.conf });
  // (a box's or a container's border: never an open head's arm)
  const eg = 2 * u, onEdge = (x, y) => boxes.some(b => (Math.abs(x - b.x) <= eg || Math.abs(x - b.x - b.w) <= eg) && y >= b.y - eg && y <= b.y + b.h + eg
    || (Math.abs(y - b.y) <= eg || Math.abs(y - b.y - b.h) <= eg) && x >= b.x - eg && x <= b.x + b.w + eg);
  // heads paired with the nearest line ends (within 2u of the tip or the base)
  const heads = arrows.map((a, i) => ({ i, a, used: false }));
  const pls = polylines.map(pl => ({ pts: pl.pts.map(p => [p.x, p.y]), traced: !!pl.traced }));
  const tracedIds = new Set();
  const cands = [];
  pls.forEach((pl, li) => [0, 1].forEach(k => {
    const p = k ? pl.pts[pl.pts.length - 1] : pl.pts[0];
    for (const h of heads) {
      // (the tip first: a line that is only its head has its base at the other end)
      const d = Math.min(Math.hypot(h.a.tip.x - p[0], h.a.tip.y - p[1]), Math.hypot(h.a.base.x - p[0], h.a.base.y - p[1]) + 0.01);
      if (d <= 2 * u) cands.push({ li, k, h, d });
    }
  }));
  cands.sort((a, b) => a.d - b.d);
  const endHead = new Map();
  for (const c of cands) { const key = c.li + ':' + c.k; if (c.h.used || endHead.has(key)) continue; c.h.used = true; endHead.set(key, c.h); }
  const lineBox = pts => { const xs = pts.map(p => p[0]), ys = pts.map(p => p[1]); return { x: Math.min(...xs), y: Math.min(...ys), w: Math.max(...xs) - Math.min(...xs), h: Math.max(...ys) - Math.min(...ys) }; };
  pls.forEach((pl, li) => {
    const conf = [0, 1].map(k => {
      const h = endHead.get(li + ':' + k);
      const p = k ? pl.pts[pl.pts.length - 1] : pl.pts[0], q = k ? pl.pts[pl.pts.length - 2] : pl.pts[1];
      if (!h) {
        const near = heads.some(x => !x.used && Math.min(Math.hypot(x.a.tip.x - p[0], x.a.tip.y - p[1]), Math.hypot(x.a.base.x - p[0], x.a.base.y - p[1])) <= 8 * u);
        return near ? 0.15 : 0.05;
      }
      // the head's axis against the last segment (a head chained into the polyline is its own last segment)
      const ax = h.a.tip.x - h.a.base.x, ay = h.a.tip.y - h.a.base.y;
      let sx = p[0] - q[0], sy = p[1] - q[1];
      const atTip = Math.hypot(h.a.tip.x - p[0], h.a.tip.y - p[1]) <= 2 * u;
      if (!atTip) {
        sx = h.a.tip.x - p[0]; sy = h.a.tip.y - p[1];
        if (k) pl.pts[pl.pts.length - 1] = [h.a.tip.x, h.a.tip.y]; else pl.pts[0] = [h.a.tip.x, h.a.tip.y];
      }
      const cos = (ax * sx + ay * sy) / ((Math.hypot(ax, ay) * Math.hypot(sx, sy)) || 1);
      return +(clamp((h.a.fill - 0.45) / 0.25, 0, 1) * Math.max(0, cos)).toFixed(2);
    });
    // an end with no head found may still have one the blob search missed (merged with a box's border): the stroke
    // widening to a head's width just before the end
    for (const k of [0, 1]) {
      // (a head found as a blob but not surely, ≥ 0.5 and < 0.75, may be an open "V" whose arms made a blob: a clear V
      // there makes it sure)
      if (conf[k] >= 0.75 || !inkD) continue;
      // (where three other lines end too, the end is a fan's root or a bus's tee: its neighbours' strokes are no V)
      const pe = k ? pl.pts[pl.pts.length - 1] : pl.pts[0];
      // (long lines only: an open head's own arms, read as short strokes, end there too)
      const plLen = o => o.pts.reduce((a, q, i) => a + (i ? Math.hypot(q[0] - o.pts[i - 1][0], q[1] - o.pts[i - 1][1]) : 0), 0);
      if (pls.filter((o, oi) => oi !== li && plLen(o) >= 30 * u && [o.pts[0], o.pts[o.pts.length - 1]].some(q => Math.hypot(q[0] - pe[0], q[1] - pe[1]) <= 8 * u)).length >= 3) continue;
      const found = conf[k] >= 0.5;
      const blob = !!endHead.get(li + ':' + k);   // (a head blob there, turned the wrong way: an open head's strokes, perhaps)
      // (a little hook at the end, a stray piece of the head or an open head's arm turning back within 18u, is looked past)
      const P = pl.pts;
      for (let drop = 0; drop <= 2 && P.length - drop >= 2; drop++) {
        const e = k ? P.length - 1 - drop : drop, f = k ? e - 1 : e + 1, g = k ? e + 1 : e - 1;
        if (drop) {   // only a short piece turning back from the one before it
          const a = P[f], b = P[e], c = P[g];
          if (Math.hypot(c[0] - b[0], c[1] - b[1]) > 18 * u || (b[0] - a[0]) * (c[0] - b[0]) + (b[1] - a[1]) * (c[1] - b[1]) >= 0) break;
        }
        const tip = reach(P[e], P[f], words, targets, u) || P[e];   // (looked at from the component's edge, where the tip is)
        // (or an open "V" head: two short strokes back from the tip, one either side of the line)
        // (a clear V first: a V's arms also widen the stroke, which alone says less)
        const vv = vHead(tip, P[f], inkD, wordD, W, H, u, onEdge);
        const v = vv >= 0.8 ? vv : found ? 0 : !blob && headProfile(tip, P[f], inkD, wordD, W, H, u, onEdge) ? 0.6 : vv;
        if (v) {
          conf[k] = Math.max(conf[k], v);
          if (drop) { if (k) P.splice(P.length - drop, drop); else P.splice(0, drop); }
          break;
        }
      }
    }
    // an end with no head that stops short of a component (at a caption the text mask cut away, or at an icon's
    // blanked margin) is carried on along its last segment, through text, to the component's edge within 30u
    for (const k of [0, 1]) {
      if (endHead.get(li + ':' + k)) continue;
      const P = pl.pts, p = k ? P[P.length - 1] : P[0], q = k ? P[P.length - 2] : P[1];
      const hit = reach(p, q, words, targets, u);
      if (hit) { if (k) P[P.length - 1] = hit; else P[0] = hit; }
    }
    const headLen = [0, 1].map(k => endHead.get(li + ':' + k)).filter(Boolean).reduce((a, h) => a + Math.hypot(h.a.tip.x - h.a.base.x, h.a.tip.y - h.a.base.y), 0);
    // (as carried on: a head whose line was all label, carried back through the label to its component, is a line)
    const len = pl.pts.reduce((a, p, i) => (i ? a + Math.hypot(p[0] - pl.pts[i - 1][0], p[1] - pl.pts[i - 1][1]) : 0), 0);
    if ((len < 25 * u && !endHead.has(li + ':0') && !endHead.has(li + ':1')) || (headLen && len <= 1.5 * headLen + 4 * u)) {
      for (const k of [0, 1]) { const h = endHead.get(li + ':' + k); if (h) h.used = false; }   // a head alone: reported unused
      noise.push(Object.assign({ id: id(), what: 'short-stroke', conf: 0.5 }, lineBox(pl.pts)));
      return;
    }
    if (pl.traced) tracedIds.add('c' + (n + 1));
    lines.push({ id: id(), pts: pl.pts, dashed: false, color: null, width: 1, arrowStart: conf[0] >= 0.5, arrowEnd: conf[1] >= 0.5,
      arrowStartConf: conf[0], arrowEndConf: conf[1], glue: [null, null], text: '', conf: 0.8 });
  });
  // a box the detector missed (a container cut by its badge, title or a crossing line) comes back as one closed
  // polyline of axis-aligned sides: it is that box. A polyline running along a detected box's border is that border.
  const boxShapes = shapes.filter(s => s.kind !== 'image' && s.kind !== 'star');
  const tolB = 4 * u;
  // every point (and the middle of every piece) within 16u outside one node box's side, or on it; its ends not at two
  // different boxes (a short connector between two boxes close together)
  const sh = 30 * u;
  const bandOf = (b, p) => { const dx = Math.max(b.x - p[0], 0, p[0] - b.x - b.w), dy = Math.max(b.y - p[1], 0, p[1] - b.y - b.h);
    const inside = !dx && !dy, edge = Math.min(Math.abs(p[0] - b.x), Math.abs(p[0] - b.x - b.w), Math.abs(p[1] - b.y), Math.abs(p[1] - b.y - b.h));
    return inside ? edge <= tolB : Math.hypot(dx, dy) <= sh; };
  const shadowOf = P => {
    const mids = P.concat(P.slice(1).map((p, i) => [(p[0] + P[i][0]) / 2, (p[1] + P[i][1]) / 2]));
    const host = boxShapes.find(b => b.w * b.h <= 16 * ui * ui && mids.every(p => bandOf(b, p)));
    if (!host) return false;
    const endAt = p => boxShapes.filter(b => b !== host && bandOf(b, p));
    return !(endAt(P[0]).length && endAt(P[P.length - 1]).length);
  };
  for (const l of lines.slice()) {
    const P = l.pts, k = P.length;
    const axis = P.every((p, i) => !i || Math.abs(p[0] - P[i - 1][0]) <= tolB || Math.abs(p[1] - P[i - 1][1]) <= tolB);
    const bb = lineBox(P);
    const closed = k >= 4 && Math.hypot(P[0][0] - P[k - 1][0], P[0][1] - P[k - 1][1]) <= 3 * tolB;
    // (its points and the middle of each of its pieces on a border: a connector from one box's side to another's has
    // its ends on borders, not its middle)
    const onBorder = p => boxShapes.some(b => ((Math.abs(p[0] - b.x) <= tolB || Math.abs(p[0] - b.x - b.w) <= tolB) && p[1] >= b.y - tolB && p[1] <= b.y + b.h + tolB)
      || ((Math.abs(p[1] - b.y) <= tolB || Math.abs(p[1] - b.y - b.h) <= tolB) && p[0] >= b.x - tolB && p[0] <= b.x + b.w + tolB));
    const alongBorder = P => P.every(onBorder) && P.every((p, i) => !i || onBorder([(p[0] + P[i - 1][0]) / 2, (p[1] + P[i - 1][1]) / 2]));
    // (a followed stroke is never a box: it was taken as a line from one component to another)
    if (axis && closed && bb.w > 20 * u && bb.h > 20 * u && !l.arrowStart && !l.arrowEnd && !tracedIds.has(l.id)) {
      lines.splice(lines.indexOf(l), 1);
      shapes.push({ id: l.id, kind: 'rect', x: bb.x, y: bb.y, w: bb.w, h: bb.h, dashed: false, filled: false, fill: null, stroke: null, sw: 1, icon: '', text: '', conf: 0.6 });
    } else if (axis && alongBorder(P) && !l.arrowStart && !l.arrowEnd) {
      lines.splice(lines.indexOf(l), 1);
      noise.push(Object.assign({ id: l.id, what: 'short-stroke', conf: 0.5 }, bb));
    } else if (!l.arrowStart && !l.arrowEnd && shadowOf(P)) {
      // the offset copies behind a box ("several of these", a drop shadow) are drawn along its sides: its drawing
      lines.splice(lines.indexOf(l), 1);
      noise.push(Object.assign({ id: l.id, what: 'short-stroke', conf: 0.5 }, bb));
    }
  }
  for (const h of heads) if (!h.used) noise.push({ id: id(), what: 'arrowhead-unused', x: Math.min(h.a.tip.x, h.a.base.x), y: Math.min(h.a.tip.y, h.a.base.y), w: Math.abs(h.a.tip.x - h.a.base.x), h: Math.abs(h.a.tip.y - h.a.base.y), conf: h.a.fill });
  return { shapes, lines, noise, heads: arrows };
}

/**
 * Does the stroke widen into a head just before its end p (last segment q → p)? Widths across the stroke, from the
 * raw ink, at 2u-16u back from the end, against the stroke's own width further back: a head is at least 2.5 times as
 * wide (and 4u), narrowing again towards the tip.
 */
function headProfile(p, q, inkD, wordD, W, H, u, onEdge) {
  const dx = p[0] - q[0], dy = p[1] - q[1], n = Math.hypot(dx, dy);
  if (n < 20 * u) return false;
  const ux = dx / n, uy = dy / n, nx = -uy, ny = ux;
  const at = (x, y) => { const xi = Math.round(x), yi = Math.round(y); return xi >= 0 && yi >= 0 && xi < W && yi < H ? yi * W + xi : -1; };
  const isInk = k => !!inkD[k] && !(onEdge && onEdge(k % W, (k / W) | 0));   // (a box's border is not the stroke)
  const width = t => {   // the run of ink across the stroke through its centre, t back from the end
    const cx = p[0] - ux * t, cy = p[1] - uy * t;
    const c = at(cx, cy);
    if (c < 0 || wordD[c]) return -1;
    let a = 0, b = 0;
    const lim = 12 * u;
    if (!isInk(c)) { // the centre may be a pixel off
      let found = false;
      for (const o of [-1, 1, -2, 2]) { const k = at(cx + nx * o, cy + ny * o); if (k >= 0 && isInk(k)) { found = true; break; } }
      if (!found) return 0;
    }
    for (let s = 1; s <= lim; s++) { const k = at(cx + nx * s, cy + ny * s); if (k < 0 || !isInk(k)) break; a = s; }
    for (let s = 1; s <= lim; s++) { const k = at(cx - nx * s, cy - ny * s); if (k < 0 || !isInk(k)) break; b = s; }
    return a + b + 1;
  };
  const base = [];
  for (let t = 22 * u; t <= 32 * u; t += Math.max(1, u)) { const w = width(t); if (w > 0) base.push(w); }
  if (base.length < 3) return false;
  base.sort((a, b) => a - b);
  const lw = base[base.length >> 1];
  let max = 0, maxAt = 0;
  const ws = [];
  for (let t = 1; t <= 16 * u; t += 1) { const w = width(t); ws.push([t, w]); if (w < 0) return false; if (w > max) { max = w; maxAt = t; } }
  if (max < Math.max(4 * u, 2.5 * lw) || max >= 22 * u) return false;
  // narrower towards the tip than at the widest
  const tipW = ws.filter(([t]) => t <= Math.max(2, maxAt * 0.4)).map(([, w]) => w);
  return tipW.length > 0 && Math.min(...tipW) <= 0.6 * max && maxAt >= 3 * u;
}

/**
 * An open "V" arrowhead at the end p of a line (last segment q → p): from the tip (p, or 1u past it), two
 * strokes of ink 6u-24u long running back at 20°-55° to the line, one on either side, alike and ending free → its
 * confidence (≤ 0.7), or 0.
 * Text and boxes' borders are not ink here; a filled head (ink between the strokes) is headProfile's.
 */
function vHead(p, q, inkD, wordD, W, H, u, onEdge) {
  const dx = p[0] - q[0], dy = p[1] - q[1], n = Math.hypot(dx, dy);
  if (n < 12 * u) return 0;
  const ux = dx / n, uy = dy / n;
  const ink = (x, y) => { const xi = Math.round(x), yi = Math.round(y); if (xi < 0 || yi < 0 || xi >= W || yi >= H) return false; const k = yi * W + xi; return !!inkD[k] && !wordD[k] && !(onEdge && onEdge(xi, yi)); };
  const inkNear = (x, y) => ink(x, y) || ink(x + 1, y) || ink(x - 1, y) || ink(x, y + 1) || ink(x, y - 1);
  let best = 0;
  // (the end may lie a little past the V's tip, inside the box it points at: the tip is looked for up to 6u back too)
  const step = Math.max(1, u);
  for (const ahead of [0, step, -step, -2 * step, -3 * step, -4 * step, -5 * step, -6 * step]) {
    if (best) break;
    const tx = p[0] + ux * ahead, ty = p[1] + uy * ahead;
    const arm = side => {   // the longest run of ink back from the tip at one side, over the angles 20°-70°
      let top = { len: 0, a: 0 };
      for (let deg = 20; deg <= 55; deg += 5) {   // (steeper: a box's border at the tip would pass for an arm)
        const a = deg * Math.PI / 180 * side, ca = Math.cos(a), sa = Math.sin(a);
        const rx = -ux * ca + uy * sa, ry = -uy * ca - ux * sa;   // back along the line, turned by a
        let len = 0, miss = 0;
        for (let t = 1; t <= 26 * u; t++) {
          const x = tx + rx * t, y = ty + ry * t;
          if (onEdge && onEdge(Math.round(x), Math.round(y))) continue;   // (over a border: neither arm nor gap)
          if (inkNear(x, y)) { len = t; miss = 0; } else if (++miss > Math.max(1, u)) break;
        }
        // an arm ends free: no ink just past its end (a border or another line runs on)
        const free = !inkNear(tx + rx * (len + 2 * u), ty + ry * (len + 2 * u)) && !inkNear(tx + rx * (len + 3 * u), ty + ry * (len + 3 * u));
        // (and it leaves the line: at least 3u off its axis, or it is the line's own ink)
        // (and 5u back along the line: along a box's border the ray would run a few pixels only)
        if (free && len * Math.sin(deg * Math.PI / 180) >= 3 * u && len * Math.cos(deg * Math.PI / 180) >= 5 * u && len > top.len) top = { len, a: deg };
      }
      return top;
    };
    const l = arm(1), r = arm(-1);
    if (self.__vdbg) self.__vdbg.push({ p: p.map(Math.round), tip: [Math.round(tx), Math.round(ty)], l, r });
    if (l.len < 6 * u || r.len < 6 * u || l.len > 24 * u || r.len > 24 * u) continue;
    if (Math.abs(l.a - r.a) > 15 || Math.max(l.len, r.len) > 1.5 * Math.min(l.len, r.len)) continue;   // a V is symmetric
    // open: little ink between the arms (a filled head is solid there), and the line itself reaches the tip
    // (across the head, between the arms, at a few depths: a filled head is solid from arm to arm; an open one has only
    // the line's own stroke there, wherever the line runs, so a tip read a pixel or two off the line does not matter)
    let filled = 0, tot = 0;
    const half = Math.tan(((l.a + r.a) / 2) * Math.PI / 180);
    for (const f of [0.45, 0.6, 0.75]) {
      const t = f * Math.min(l.len, r.len) * Math.cos(((l.a + r.a) / 2) * Math.PI / 180), w = 0.7 * t * half;
      for (let o = -w; o <= w; o += 1) { tot++; if (ink(tx - ux * t - uy * o, ty - uy * t + ux * o)) filled++; }
    }
    if (tot && filled / tot > 0.85) continue;
    // a clear V (arms at the same angle, about as long, long enough to be no stray ticks) is an arrowhead as sure as a
    // filled one, so the direction it gives is not assumed (SPEC2 §3.2.6: assumed below 0.6 after both ends' doubt)
    const even = Math.max(l.len, r.len) <= 1.25 * Math.min(l.len, r.len);
    // (10°: the angles are taken against the line's last segment, which a pixel or two of skew in the reading tilts)
    best = Math.abs(l.a - r.a) <= 10 && even && Math.min(l.len, r.len) >= 8 * u ? 0.8 : Math.abs(l.a - r.a) <= 5 ? 0.65 : 0.55;
  }
  return best;
}

/**
 * From the end p of a line (its last segment q → p), along that direction: the first point on a component's edge within
 * 30u, or 30u past the last text box crossed (text sits on lines, under icons), or null.
 */
function reach(p, q, words, targets, u) {
  const dx = p[0] - q[0], dy = p[1] - q[1], n = Math.hypot(dx, dy);
  if (n < 1) return null;
  const ux = dx / n, uy = dy / n, pad = 2 * u;
  // a target the end already lies in or on: nothing to do
  const on = (x, y, g) => targets.find(b => x >= b.x - g && x <= b.x + b.w + g && y >= b.y - g && y <= b.y + b.h + g);
  if (on(p[0], p[1], u)) return null;
  let limit = 30 * u;
  for (let t = 1; t <= limit && t <= 300 * u; t += 1) {
    const x = p[0] + ux * t, y = p[1] + uy * t;
    const b = on(x, y, 0);
    if (b) return [Math.round(x * 10) / 10, Math.round(y * 10) / 10];
    if (words.some(w => x >= w.bbox.x0 - pad && x <= w.bbox.x1 + pad && y >= w.bbox.y0 - pad && y <= w.bbox.y1 + pad)) limit = Math.max(limit, t + 30 * u);
  }
  return null;
}

/**
 * Ink coverage (§3.4.1): of the ink outside the text boxes, the share some shape outline, line (2u either side), head,
 * icon or star explains; what is left, merged within 3u, makes the unexplained regions (largest first).
 */
function inkCoverage(inkAll, wordMask, out, u, M) {
  const W = inkAll.cols, H = inkAll.rows;
  const left = inkAll;   // (last use: what is explained is taken out of it)
  const pad = Math.round(2 * u);
  const zero = new cv.Scalar(0);
  // text boxes are not ink to explain
  const notWords = M(new cv.Mat()); cv.bitwise_not(wordMask, notWords); cv.bitwise_and(left, notWords, left);
  const total = cv.countNonZero(left);
  const edge = Math.max(2, Math.round(5 * u));
  for (const s of out.shapes) {
    if (s.kind === 'image' || s.kind === 'star' || s.kind === 'cylinder') cv.rectangle(left, new cv.Point(s.x - pad, s.y - pad), new cv.Point(s.x + s.w + pad, s.y + s.h + pad), zero, -1);
    else cv.rectangle(left, new cv.Point(s.x, s.y), new cv.Point(s.x + s.w, s.y + s.h), zero, edge * 2);
  }
  const lw = Math.max(1, Math.round(4 * u) + 1);
  for (const l of out.lines) for (let i = 1; i < l.pts.length; i++) {
    cv.line(left, new cv.Point(Math.round(l.pts[i - 1][0]), Math.round(l.pts[i - 1][1])), new cv.Point(Math.round(l.pts[i][0]), Math.round(l.pts[i][1])), zero, lw);
  }
  for (const h of out.heads) cv.rectangle(left, new cv.Point(h.box.x - pad, h.box.y - pad), new cv.Point(h.box.x + h.box.w + pad, h.box.y + h.box.h + pad), zero, -1);
  for (const x of out.noise) if (x.what !== 'ocr-word') cv.rectangle(left, new cv.Point(Math.round(x.x) - pad, Math.round(x.y) - pad), new cv.Point(Math.round(x.x + x.w) + pad, Math.round(x.y + x.h) + pad), zero, -1);
  const rest = cv.countNonZero(left);
  // regions: what is left, merged within 3u; a region of fewer than 32u² ink pixels is a speck
  const merged = M(new cv.Mat());
  const k = M(cv.getStructuringElement(cv.MORPH_RECT, new cv.Size(odd(3 * u), odd(3 * u))));
  cv.dilate(left, merged, k);
  const lab = M(new cv.Mat()), st = M(new cv.Mat()), ce = M(new cv.Mat());
  const n = cv.connectedComponentsWithStats(merged, lab, st, ce, 8, cv.CV_32S);
  const L32 = lab.data32S, ld = left.data;
  const inkOf = new Int32Array(n);
  for (let p = 0; p < W * H; p++) if (ld[p]) inkOf[L32[p]]++;
  const regions = [];
  for (let i = 1; i < n; i++) {
    if (inkOf[i] < 32 * u * u) continue;
    regions.push({ x: st.intAt(i, 0), y: st.intAt(i, 1), w: st.intAt(i, 2), h: st.intAt(i, 3), ink: inkOf[i] });
  }
  regions.sort((a, b) => b.ink - a.ink);
  return { coverage: total ? +(1 - rest / total).toFixed(3) : 1, regions: regions.slice(0, 60) };
}

// ---------------------------------------------------------------- helpers

function runs(mask, horiz) {
  // connected components of an h or v mask → axis-aligned runs {x|y, from, to}
  const lab = new cv.Mat(), st = new cv.Mat(), ce = new cv.Mat();
  const out = [];
  try {
    const n = cv.connectedComponentsWithStats(mask, lab, st, ce, 8, cv.CV_32S);
    for (let i = 1; i < n; i++) {
      const x = st.intAt(i, 0), y = st.intAt(i, 1), w = st.intAt(i, 2), h = st.intAt(i, 3);
      if (horiz) out.push({ y: Math.round(y + h / 2), x1: x, x2: x + w, len: w, th: h });
      else out.push({ x: Math.round(x + w / 2), y1: y, y2: y + h, len: h, th: w });
    }
  } finally { lab.delete(); st.delete(); ce.delete(); }
  return out;
}
function arcShare(d, W, H, cx, cy, rx, ry, dir, step) {   // share of half-ellipse sample points with ink nearby
  let hit = 0, n = 0;
  for (let t = 0.25; t <= Math.PI - 0.25; t += step) {
    const x = Math.round(cx + rx * Math.cos(t)), y = Math.round(cy + dir * ry * Math.sin(t)); n++;
    let ok = false;
    for (let dy = -2; dy <= 2 && !ok; dy++) for (let dx = -2; dx <= 2 && !ok; dx++) { const yy = y + dy, xx = x + dx; if (yy >= 0 && yy < H && xx >= 0 && xx < W && d[yy * W + xx]) ok = true; }
    if (ok) hit++;
  }
  return hit / n;
}
function cornerInk(d, W, H, x, y, tol) {   // 1 when the exact corner has ink (square corner), 0 when it is empty (rounded)
  const r = Math.max(1, Math.round(tol / 3));
  for (let dy = -r; dy <= r; dy++) for (let dx = -r; dx <= r; dx++) { const yy = y + dy, xx = x + dx; if (yy >= 0 && yy < H && xx >= 0 && xx < W && d[yy * W + xx]) return 1; }
  return 0;
}
function mergeRuns(rs, horiz, tol, smallGap, bridge, wm, W) {
  // join collinear runs: small gaps always (dashes the closing missed), long gaps only across a text box; overlapping
  // runs (one side found as two pieces, a pixel apart) are one
  const K = horiz ? 'y' : 'x', A = horiz ? 'x1' : 'y1', B = horiz ? 'x2' : 'y2';
  rs.sort((p, q) => p[A] - q[A]);
  const out = [];
  for (const r of rs) {
    const near = out.filter(o => Math.abs(o[K] - r[K]) <= Math.max(2, tol / 2) && r[A] - o[B] <= bridge);
    let joined = null;
    for (const prev of near) {
      const gap = r[A] - prev[B];
      let text = gap <= smallGap;
      if (!text) { const mid = Math.round((r[A] + prev[B]) / 2), at = Math.round((r[K] + prev[K]) / 2); text = horiz ? !!wm[at * W + mid] : !!wm[mid * W + at]; }
      if (text) { joined = prev; break; }
    }
    if (joined) {
      if (r.len > joined.len) joined[K] = r[K];   // the longer piece says where the side is
      joined[B] = Math.max(joined[B], r[B]); joined.len = joined[B] - joined[A];
      continue;
    }
    out.push(Object.assign({}, r));
  }
  // a run that ends in a text box carries on through it (the box was cut out of the mask)
  const N = horiz ? W : wm.length / W;
  const at = (k, v) => (horiz ? wm[k * W + v] : wm[v * W + k]);
  for (const r of out) {
    while (r[A] > 0 && at(r[K], r[A] - 1)) r[A]--;
    while (r[B] < N - 1 && at(r[K], r[B])) r[B]++;
    r.len = r[B] - r[A];
  }
  return out;
}
function rowInkShare(d, W, y, x1, x2, tol) {
  let best = 0;
  for (let yy = y - tol; yy <= y + tol; yy++) {
    if (yy < 0 || yy >= d.length / W) continue;
    let s = 0;
    for (let x = x1; x < x2; x++) if (d[yy * W + x]) s++;
    best = Math.max(best, s / Math.max(1, x2 - x1));
  }
  return best;
}
const dist = (a, b) => Math.hypot(a.x - b.x, a.y - b.y);
function iou(a, b) {
  const x1 = Math.max(a.x, b.x), y1 = Math.max(a.y, b.y), x2 = Math.min(a.x + a.w, b.x + b.w), y2 = Math.min(a.y + a.h, b.y + b.h);
  const i = Math.max(0, x2 - x1) * Math.max(0, y2 - y1); return i / (a.w * a.h + b.w * b.h - i);
}
const contains = (o, b, t) => b.x >= o.x - t && b.y >= o.y - t && b.x + b.w <= o.x + o.w + t && b.y + b.h <= o.y + o.h + t && o.w * o.h > b.w * b.h * 1.2;
const insideBox = (o, b, t) => b.x >= o.x - t && b.y >= o.y - t && b.x + b.w <= o.x + o.w + t && b.y + b.h <= o.y + o.h + t;
function mergeSegments(segs, tol) {
  // Hough gives several near-parallel hits per thick stroke: fold those that lie on one another
  const out = [];
  segs.sort((a, b) => Math.hypot(b.x2 - b.x1, b.y2 - b.y1) - Math.hypot(a.x2 - a.x1, a.y2 - a.y1));
  for (const s of segs) {
    let merged = false;
    for (const o of out) {
      if (lineDist(o, s.x1, s.y1) > tol || lineDist(o, s.x2, s.y2) > tol) continue;
      const dx = o.x2 - o.x1, dy = o.y2 - o.y1, n = Math.hypot(dx, dy), ux = dx / n, uy = dy / n;
      const t1 = (s.x1 - o.x1) * ux + (s.y1 - o.y1) * uy, t2 = (s.x2 - o.x1) * ux + (s.y2 - o.y1) * uy;
      const lo = Math.min(t1, t2), hi = Math.max(t1, t2);
      if (hi < -tol || lo > n + tol) continue;
      const a = Math.min(0, lo), b = Math.max(n, hi);
      const ox = o.x1, oy = o.y1;
      o.x1 = ox + ux * a; o.y1 = oy + uy * a; o.x2 = ox + ux * b; o.y2 = oy + uy * b;
      merged = true; break;
    }
    if (!merged) out.push(Object.assign({}, s));
  }
  return out;
}
function lineDist(s, x, y) {
  const dx = s.x2 - s.x1, dy = s.y2 - s.y1, n = Math.hypot(dx, dy) || 1;
  return Math.abs((x - s.x1) * dy - (y - s.y1) * dx) / n;
}
/**
 * Join segment ends into polylines. An end joins the nearest end within joinTol; failing that, a collinear piece ahead
 * of it (a line cut by a label, a crossing or an erased box border): within labelGap, or further (to coverGap) when text
 * covers most of the gap, never across an icon or a box that is a node; failing that, a piece
 * meeting it at a corner where ink was erased (a box border, a label). A head joins its line at its base only, and a
 * line ends at a head's tip.
 */
function chain(segs, ctx) {
  const { words, joinTol, labelGap, coverGap, blockers, erased, u } = ctx;
  const E = segs.map((s, i) => ({ i, head: !!s.head, a: { x: s.x1, y: s.y1 }, b: { x: s.x2, y: s.y2 } }));
  const tips = new Set(E.filter(e => e.head).map(e => e.b));
  const used = new Set(), out = [];
  const pad = joinTol;
  const inWord = (x, y) => words.some(w => x >= w.bbox.x0 - pad && x <= w.bbox.x1 + pad && y >= w.bbox.y0 - pad && y <= w.bbox.y1 + pad);
  const covered = (p, q) => {   // share of the gap p → q inside text boxes
    const d = dist(p, q), n = Math.max(2, Math.ceil(d / 3));
    let k = 0;
    for (let i = 1; i < n; i++) { const t = i / n; if (inWord(p.x + (q.x - p.x) * t, p.y + (q.y - p.y) * t)) k++; }
    return k / (n - 1);
  };
  // does the gap p → q pass through an icon or a node box (its inside, 2u in from its edge)?
  const blocked = (p, q) => blockers.some(b => segBox(p, q, { x: b.x + 2 * u, y: b.y + 2 * u, w: b.w - 4 * u, h: b.h - 4 * u }));
  const inErased = (x, y) => erased.some(r => x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h) || inWord(x, y);
  const allEnds = E.flatMap(e => [e.a, e.b]);
  const findNext = (p, dirFrom) => {
    let best = null, corner = null;
    const ux0 = dirFrom ? p.x - dirFrom.x : 0, uy0 = dirFrom ? p.y - dirFrom.y : 0, n0 = Math.hypot(ux0, uy0) || 1;
    const ux = ux0 / n0, uy = uy0 / n0;
    // where three strokes or more meet (a fan's root, a bus's tee), a stroke is carried on only straight through: the
    // fan's lines are not joined to each other
    const junction = allEnds.filter(q => dist(p, q) <= joinTol).length >= 3;
    for (const e of E) {
      if (used.has(e.i)) continue;
      for (const [near, far] of e.head ? [[e.a, e.b]] : [[e.a, e.b], [e.b, e.a]]) {
        const d = dist(p, near);
        if (d <= joinTol) {
          if (junction && dirFrom && !e.head) { const vx = far.x - near.x, vy = far.y - near.y, m = Math.hypot(vx, vy) || 1; if ((ux * vx + uy * vy) / m < 0.9) continue; }
          if (!best || d < best.d) best = { e, near, far, d, via: [] };
          continue;
        }
        if (!dirFrom || d > coverGap) continue;
        const vx = far.x - near.x, vy = far.y - near.y, m = Math.hypot(vx, vy) || 1;
        const cos = (ux * vx + uy * vy) / m, off = Math.abs((near.x - p.x) * uy - (near.y - p.y) * ux);
        const ahead = (near.x - p.x) * ux + (near.y - p.y) * uy;   // the gap must lie ahead of the end
        if (ahead > 0 && cos > 0.98 && off <= joinTol) {   // collinear continuation
          if (blocked(p, near)) continue;
          const ok = d <= labelGap || covered(p, near) >= 0.6;
          if (ok && (!best || d < best.d)) best = { e, near, far, d, via: [] };
          continue;
        }
        // a corner: the two pieces, carried on, meet within 16u of both ends, at a place where ink was erased
        if (d > 24 * u || Math.abs(cos) > 0.5) continue;
        const wx = -vx / m, wy = -vy / m;   // the piece's direction carried on past `near`
        const den = ux * wy - uy * wx;
        if (Math.abs(den) < 1e-6) continue;
        const t = ((near.x - p.x) * wy - (near.y - p.y) * wx) / den;
        const s2 = ((near.x - p.x) * uy - (near.y - p.y) * ux) / den;
        if (t < -2 * u || t > 16 * u || s2 < -2 * u || s2 > 16 * u) continue;
        const P = { x: p.x + ux * t, y: p.y + uy * t };
        if (!inErased(P.x, P.y) || blocked(p, P) || blocked(P, near)) continue;
        if (!corner || d < corner.d) corner = { e, near, far, d, via: [P] };
      }
    }
    return best || corner;
  };
  for (const s of E) {
    if (used.has(s.i)) continue;
    used.add(s.i);
    const pts = [s.a, s.b];
    let heads = s.head ? 1 : 0;
    for (const sideOf of [1, 0]) {   // grow forward from b, then backward from a
      for (;;) {
        const end = sideOf ? pts[pts.length - 1] : pts[0], prev = sideOf ? pts[pts.length - 2] : pts[1];
        if (tips.has(end)) break;
        const nx = findNext(end, prev);
        if (!nx) break;
        used.add(nx.e.i);
        if (nx.e.head) heads++;
        const exact = nx.d <= joinTol;
        const mid = { x: (end.x + nx.near.x) / 2, y: (end.y + nx.near.y) / 2 };
        const add = (exact ? [] : nx.via.concat([nx.near])).concat([nx.far]);
        if (sideOf) { pts[pts.length - 1] = exact ? mid : end; pts.push(...add); }
        else { pts[0] = exact ? mid : end; pts.unshift(...add.reverse()); }
      }
    }
    out.push({ pts: simplify(pts), heads });
  }
  return out;
}
/** Does the segment p → q cross the box b? */
function segBox(p, q, b) {
  if (b.w <= 0 || b.h <= 0) return false;
  let t0 = 0, t1 = 1;
  const dx = q.x - p.x, dy = q.y - p.y;
  for (const [pp, qq] of [[-dx, p.x - b.x], [dx, b.x + b.w - p.x], [-dy, p.y - b.y], [dy, b.y + b.h - p.y]]) {
    if (pp === 0) { if (qq < 0) return false; continue; }
    const r = qq / pp;
    if (pp < 0) { if (r > t1) return false; if (r > t0) t0 = r; } else { if (r < t0) return false; if (r < t1) t1 = r; }
  }
  return t0 <= t1;
}
function simplify(pts) {   // drop points that lie on the straight line between their neighbours
  const out = [pts[0]];
  for (let i = 1; i < pts.length - 1; i++) {
    const a = out[out.length - 1], b = pts[i], c = pts[i + 1];
    const cross = Math.abs((b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x)) / (dist(a, c) || 1);
    if (cross > 3) out.push(b);
  }
  out.push(pts[pts.length - 1]);
  return out;
}

// ---------------------------------------------------------------- messages

self.onmessage = async ev => {
  const msg = ev.data || {};
  try {
    if (msg.cmd === 'decode') {
      const r = await decode(msg.blob, msg.maxPx);
      self.postMessage({ id: msg.id, ok: true, result: r });
      setTimeout(() => { loadCv(); }, 0);   // OpenCV loads while the page reads the text
      return;
    }
    if (msg.cmd === 'flat') {
      const r = await flatPicture();
      self.postMessage({ id: msg.id, ok: true, result: r });
      return;
    }
    if (msg.cmd === 'detect') {
      const t0 = performance.now();
      const waited = await loadCv();
      const t1 = performance.now();
      const result = detectAll(msg.words || [], msg.opts || {});
      result.timings.cvWait = Math.round(t1 - t0);
      result.timings.cvLoad = waited;
      result.timings.detect = Math.round(performance.now() - t1);
      result.wasmHeapMB = +(cv.HEAPU8 ? cv.HEAPU8.length / 1048576 : 0).toFixed(1);
      self.postMessage({ id: msg.id, ok: true, result });
      return;
    }
    self.postMessage({ id: msg.id, ok: false, error: 'unknown command' });
  } catch (e) {
    let text = String((e && e.message) || e);
    if (typeof e === 'number' && cv && cv.exceptionFromPtr) { try { text = cv.exceptionFromPtr(e).msg; } catch (_) { /* keep the number */ } }
    self.postMessage({ id: msg.id, ok: false, error: text });
  }
};
