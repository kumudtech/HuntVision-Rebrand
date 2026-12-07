/*
 * tm-claude-read.js — the picture as Claude reads it, the way the architecture-to-drawio-dfd skill reads one by eye
 * (SPEC3): the whole picture with a labelled coordinate grid, enlarged overlapping parts of it (tiles) with the same grid,
 * then, between passes, the reading checked here and drawn over the gridded picture (the overlay) for Claude to check
 * against the picture. Only used when the analyst asks for Claude's reading of a picture and confirms it; everything here
 * runs in the page and sends nothing (threatmodel.js sends what it returns).
 *
 * Global `TMClaudeRead`:
 *   plan(w, h)                → { width, height, step, overview: {w, h, scale}, tiles: [{box: [x, y, w, h], w, h, sx, sy}] }
 *                                (pure) the grid step (100 source px, 200 when the long edge is over 2500), the overview's
 *                                size (native up to 2576 px on the long edge and 3.75 MP, else smaller), and the tiles:
 *                                about 3 × 2 for a landscape picture up to about 2000 px wide (2 × 3 for a portrait one,
 *                                3 × 3 for a square one), more for larger ones (at most 12), OVERLAP source px over their
 *                                neighbours, each enlarged so its long edge is about 2000 px (2 times for a picture up to
 *                                1000 px, never more than 3 times, never made smaller unless the size limits make it).
 *   gridLines(lo, len, step)  → the source-px values of the grid lines in [lo, lo + len] (pure)
 *   toSource(tile, x, y)      → [x, y] in source px of a point on a tile's image; toTile(tile, x, y) the other way (pure)
 *   prepare(blob, opts)       → Promise<Prepared>: { width, height, step, overview: Img, tiles: [Img], close(),
 *                                timings: {decode, draw, encode, longest} }, drawn in a worker of its own when the browser
 *                                can draw there (OffscreenCanvas), so a large picture never holds up the page; in the page
 *                                otherwise (or with opts.worker false). Img: { role, box?, data (base64), mediaType,
 *                                width, height, sx, sy, labels: [{axis, value, at, shown}] } (labels: the grid lines, at
 *                                their position in the image's px; shown: labelled, which is every line unless they are too
 *                                close together for that, then every 2nd, 5th, 10th, … at round values)
 *   overlay(prepared, model)  → Promise<Img & {drawn: {zones, elements, flows}, undrawn: {...}}>: the reading (the page's
 *                                model form, boxes in source px) drawn over the gridded picture at the overview's size:
 *                                zones red and dashed, elements blue, flows green arrows between element centres (an
 *                                arrowhead at each end of a two-way flow, drawn over every tag), each with its id and label
 *   check(model)              → [{level: 'error' | 'warning' | 'info', code, text}]: the DFD check's findings on the
 *                                reading as it is (DfdCheck.check without fixing), with the ids they concern but not the
 *                                editor's advice, and the skill's step-5 counts to check against the picture; at most
 *                                200 rows, the counts always among them
 *   asSent(model)             → the reading in the schema's form (flat boxes, context fields), to send back with a check pass
 *   errors(rows)              → how many errors rows hold
 *
 * Text from the picture or from Claude is data: it is drawn on a canvas with fillText, never parsed or acted on.
 */
(function tmClaudeRead(global) {
  'use strict';

  const MAX_EDGE = 2576, MAX_PIXELS = 3750000;     // the most Claude takes of one image without making it smaller
  const OVERLAP = 60;                              // source px a tile shares with its neighbour
  const TILE_EDGE = 2000;                          // a tile's long edge once enlarged, about
  const MAX_SCALE = 3;
  const SMALL = 1000, SMALL_SCALE = 2;             // a picture up to SMALL px on its long edge: its parts enlarged 2 times
  const MIN_PART = 90;                             // source px a part spans at least (a tiny picture is cut in fewer)
  const MAX_TILES = 12;
  const IMAGE_BYTES = 3.5 * 1024 * 1024;           // one image, encoded
  const ALL_BYTES = 15 * 1024 * 1024;              // every image of the largest pass (overview, tiles, overlay), encoded
  const GRID = '#ff00ff';
  const MAX_ROWS = 200;                            // the checker's rows a check pass sends (the server takes 200)
  const FOR_THE_ANALYST = new Set(['no-context', 'no-crown-jewel']);   // what the picture rarely says: not for Claude to fix

  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  const str = v => (v == null ? '' : String(v));

  function plan(W, H) {
    W = Math.max(1, Math.floor(W)); H = Math.max(1, Math.floor(H));
    const long = Math.max(W, H), short = Math.min(W, H);
    const step = long > 2500 ? 200 : 100;
    const os = Math.min(1, MAX_EDGE / long, Math.sqrt(MAX_PIXELS / (W * H)));
    const overview = { w: Math.max(1, Math.round(W * os)), h: Math.max(1, Math.round(H * os)), scale: os };
    // about 3 × 2 up to 2400 px on the long edge (3 × 3 for a square one), more beyond; a part at least MIN_PART px
    const fits = len => Math.max(1, Math.floor(len / MIN_PART));
    let nl = Math.min(Math.max(3, Math.ceil(long / 800)), fits(long));
    const across = n => Math.min(Math.max(1, Math.round(n * short / long)), fits(short));
    while (nl > 1 && nl * across(nl) > MAX_TILES) nl--;
    const ns = across(nl);
    const top = long <= SMALL ? SMALL_SCALE : MAX_SCALE;   // a small picture's parts are enlarged 2 times
    const cols = W >= H ? nl : ns, rows = W >= H ? ns : nl;
    const cuts = (len, n) => {
      const out = [];
      for (let i = 0; i < n; i++) {
        const a = i === 0 ? 0 : Math.max(0, Math.floor(len * i / n) - OVERLAP / 2);
        const b = i === n - 1 ? len : Math.min(len, Math.ceil(len * (i + 1) / n) + OVERLAP / 2);
        out.push([a, b - a]);
      }
      return out;
    };
    const tiles = [];
    for (const [y, h] of cuts(H, rows)) {
      for (const [x, w] of cuts(W, cols)) {
        const lg = Math.max(w, h);
        const s = Math.min(clamp(TILE_EDGE / lg, 1, top), MAX_EDGE / lg, Math.sqrt(MAX_PIXELS / (w * h)));
        const tw = Math.max(1, Math.round(w * s)), th = Math.max(1, Math.round(h * s));
        tiles.push({ box: [x, y, w, h], w: tw, h: th, sx: tw / w, sy: th / h });
      }
    }
    return { width: W, height: H, step, cols, rows, overview, tiles };
  }

  function gridLines(lo, len, step) {
    const out = [];
    for (let v = Math.ceil(lo / step) * step; v <= lo + len; v += step) out.push(v);
    return out;
  }

  const toSource = (t, x, y) => [t.box[0] + x / t.sx, t.box[1] + y / t.sy];
  const toTile = (t, x, y) => [(x - t.box[0]) * t.sx, (y - t.box[1]) * t.sy];

  // ---------------------------------------------------------------- drawing

  function canvasOf(w, h) {
    if (typeof OffscreenCanvas === 'function') return new OffscreenCanvas(w, h);
    const c = document.createElement('canvas');
    c.width = w; c.height = h;
    return c;
  }

  /** The picture's region box drawn at (sx, sy) on a white canvas of w × h, with the grid in source px. */
  function drawRegion(bitmap, box, w, h, sx, sy, step) {
    const c = canvasOf(w, h);
    const ctx = c.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, w, h);
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(bitmap, box[0], box[1], box[2], box[3], 0, 0, w, h);
    const labels = grid(ctx, box, w, h, sx, sy, step);
    return { canvas: c, ctx, labels };
  }

  function grid(ctx, box, w, h, sx, sy, step) {
    const labels = [];
    const font = clamp(Math.round(Math.min(w, h) / 70), 11, 18);
    ctx.save();
    ctx.strokeStyle = GRID;
    ctx.lineWidth = 1;
    ctx.beginPath();
    const xs = gridLines(box[0], box[2], step).map(v => [v, Math.min(w - 1, Math.round((v - box[0]) * sx))]);
    const ys = gridLines(box[1], box[3], step).map(v => [v, Math.min(h - 1, Math.round((v - box[1]) * sy))]);
    for (const [, x] of xs) { ctx.moveTo(x + 0.5, 0); ctx.lineTo(x + 0.5, h); }
    for (const [, y] of ys) { ctx.moveTo(0, y + 0.5); ctx.lineTo(w, y + 0.5); }
    ctx.stroke();
    ctx.font = `bold ${font}px sans-serif`;
    ctx.textBaseline = 'top';
    ctx.lineJoin = 'round';
    const label = (text, x, y) => {
      ctx.lineWidth = 3;
      ctx.strokeStyle = '#ffffff';
      ctx.strokeText(text, x, y);
      ctx.fillStyle = GRID;
      ctx.fillText(text, x, y);
    };
    // where the lines are closer together than a label needs (a very long picture made small), only every k-th line is
    // labelled, k = 2, 5, 10, … times the step, at round values: never one label drawn over the next
    const every = (gap, room) => {   // gap: px between neighbouring lines; room: px one label needs
      for (const k of [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000]) if (gap * k >= room) return k * step;
      return Infinity;
    };
    const widest = Math.max(0, ...xs.map(([v]) => ctx.measureText(String(v)).width));
    const ex = every(step * sx, widest + 2 + 6), ey = every(step * sy, font + 6);
    for (const [v, x] of xs) {
      const shown = v % ex === 0;
      if (shown) label(String(v), x + 2, 2);
      labels.push({ axis: 'x', value: v, at: x, shown });
    }
    for (const [v, y] of ys) {
      const shown = v % ey === 0;
      if (shown) label(String(v), 2, y + 2 + (y < font + 4 ? font + 2 : 0));
      labels.push({ axis: 'y', value: v, at: y, shown });
    }
    ctx.restore();
    return labels;
  }

  function blobOf(canvas, type, quality) {
    if (canvas.convertToBlob) return canvas.convertToBlob(quality == null ? { type } : { type, quality });
    return new Promise(r => canvas.toBlob(r, type, quality));
  }

  async function encode(canvas, budget) {
    let type = 'image/png', quality = null;
    let blob = await blobOf(canvas, type);
    for (const q of [0.9, 0.8, 0.7, 0.6, 0.5, 0.4]) {   // a photo or noise needs the low ones; a diagram fits as PNG
      if (blob && blob.size <= budget) break;
      type = 'image/jpeg';
      quality = q;
      blob = await blobOf(canvas, type, q);
    }
    if (!blob) throw new Error('the browser couldn’t encode it.');
    if (blob.size > budget) throw new Error('it is still too large to send after being made smaller.');
    const bytes = new Uint8Array(await blob.arrayBuffer());
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return { data: btoa(bin), mediaType: type, bytes: blob.size, quality };
  }

  const tick = () => new Promise(r => setTimeout(r, 0));

  async function prepareHere(blob, opts = {}) {
    const t0 = performance.now();
    let bitmap;
    try { bitmap = await createImageBitmap(blob); } catch (_) { throw new Error('the browser can’t open it as a picture.'); }
    if (!bitmap.width || !bitmap.height) throw new Error('the browser can’t open it as a picture.');
    const p = plan(bitmap.width, bitmap.height);
    const budget = Math.min(IMAGE_BYTES, Math.floor(ALL_BYTES / (p.tiles.length + 2)), opts.budget > 0 ? opts.budget : Infinity);
    const timings = { decode: Math.round(performance.now() - t0), draw: 0, encode: 0, longest: 0 };
    const make = async (role, box, w, h, sx, sy) => {
      const a = performance.now();
      const r = drawRegion(bitmap, box, w, h, sx, sy, p.step);
      const b = performance.now();
      const e = await encode(r.canvas, budget);
      timings.draw += b - a;
      timings.encode += performance.now() - b;
      timings.longest = Math.max(timings.longest, b - a);
      if (opts.signal && opts.signal.aborted) throw new Error('stopped.');
      await tick();
      return Object.assign({ role }, role === 'tile' ? { box } : {}, e, { width: w, height: h, sx, sy, labels: r.labels });
    };
    const ov = p.overview;
    const overview = await make('overview', [0, 0, p.width, p.height], ov.w, ov.h, ov.w / p.width, ov.h / p.height);
    const tiles = [];
    for (const t of p.tiles) tiles.push(await make('tile', t.box, t.w, t.h, t.sx, t.sy));
    timings.draw = Math.round(timings.draw); timings.encode = Math.round(timings.encode); timings.longest = Math.round(timings.longest);
    return { width: p.width, height: p.height, step: p.step, plan: p, overview, tiles, bitmap, budget, timings,
      close() { try { bitmap.close(); } catch (_) { /* closed */ } } };
  }

  // ---------------------------------------------------------------- the overlay

  const boxOf = x => {
    const g = (x && x.geometry) || x || {};
    const b = ['x', 'y', 'w', 'h'].map(k => Number(g[k]));
    return b.every(Number.isFinite) && b[2] > 0 && b[3] > 0 ? b : null;
  };

  function tag(ctx, text, x, y, color, font, maxW) {
    ctx.font = `bold ${font}px sans-serif`;
    let s = text;
    while (s.length > 4 && ctx.measureText(s).width > maxW) s = s.slice(0, -2);
    if (s !== text) s = s.replace(/.$/, '…');
    const w = ctx.measureText(s).width + 6, h = font + 4;
    ctx.fillStyle = 'rgba(255,255,255,0.85)';
    ctx.fillRect(x, y, w, h);
    ctx.fillStyle = color;
    ctx.textBaseline = 'top';
    ctx.fillText(s, x + 3, y + 2);
  }

  function arrowHead(ctx, from, to, size) {
    const a = Math.atan2(to[1] - from[1], to[0] - from[0]);
    const back = Math.min(Math.hypot(to[0] - from[0], to[1] - from[1]), size * 2.2);
    ctx.save();
    ctx.strokeStyle = ctx.fillStyle = '#008a00';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(to[0] - back * Math.cos(a), to[1] - back * Math.sin(a));
    ctx.lineTo(to[0], to[1]);
    ctx.stroke();
    ctx.beginPath();
    ctx.moveTo(to[0], to[1]);
    ctx.lineTo(to[0] - size * Math.cos(a - 0.45), to[1] - size * Math.sin(a - 0.45));
    ctx.lineTo(to[0] - size * Math.cos(a + 0.45), to[1] - size * Math.sin(a + 0.45));
    ctx.closePath();
    ctx.lineWidth = 2;
    ctx.strokeStyle = '#ffffff';
    ctx.stroke();
    ctx.fill();
    ctx.restore();
  }

  /** Where a line from a box's centre towards p leaves the box. */
  function edgePoint(b, p) {
    const c = [b[0] + b[2] / 2, b[1] + b[3] / 2];
    const dx = p[0] - c[0], dy = p[1] - c[1];
    if (!dx && !dy) return c;
    const t = Math.min(dx ? (b[2] / 2) / Math.abs(dx) : Infinity, dy ? (b[3] / 2) / Math.abs(dy) : Infinity, 1);
    return [c[0] + dx * t, c[1] + dy * t];
  }

  async function overlayHere(prep, model) {
    const m = model || {};
    const ov = prep.plan.overview;
    const sx = ov.w / prep.width, sy = ov.h / prep.height;
    const r = drawRegion(prep.bitmap, [0, 0, prep.width, prep.height], ov.w, ov.h, sx, sy, prep.step);
    const ctx = r.ctx;
    const font = clamp(Math.round(Math.max(ov.w, ov.h) / 110), 11, 16);
    const at = b => [b[0] * sx, b[1] * sy, b[2] * sx, b[3] * sy];
    const drawn = { zones: [], elements: [], flows: [] }, undrawn = { zones: [], elements: [], flows: [] };
    const list = v => (Array.isArray(v) ? v.filter(x => x && typeof x === 'object') : []);
    ctx.save();
    ctx.lineWidth = 2;
    ctx.strokeStyle = '#e00000';
    ctx.setLineDash([8, 5]);
    for (const z of list(m.zones)) {
      const b = boxOf(z);
      if (!b) { undrawn.zones.push(str(z.id)); continue; }
      const q = at(b);
      ctx.strokeRect(q[0], q[1], q[2], q[3]);
      drawn.zones.push(str(z.id));
    }
    ctx.setLineDash([]);
    ctx.strokeStyle = '#0050e0';
    const centre = new Map();
    for (const e of list(m.elements)) {
      const b = boxOf(e);
      if (!b) { undrawn.elements.push(str(e.id)); continue; }
      const q = at(b);
      ctx.strokeRect(q[0], q[1], q[2], q[3]);
      centre.set(str(e.id), q);
      drawn.elements.push(str(e.id));
    }
    ctx.strokeStyle = ctx.fillStyle = '#008a00';
    const flowTags = [], heads = [];
    for (const f of list(m.flows)) {
      const a = centre.get(str(f.source)), b = centre.get(str(f.target));
      if (!a || !b || a === b) { undrawn.flows.push(str(f.id)); continue; }
      const ca = [a[0] + a[2] / 2, a[1] + a[3] / 2], cb = [b[0] + b[2] / 2, b[1] + b[3] / 2];
      const p = edgePoint(a, cb), q = edgePoint(b, ca);
      ctx.strokeStyle = ctx.fillStyle = '#008a00';
      ctx.beginPath();
      ctx.moveTo(p[0], p[1]);
      ctx.lineTo(q[0], q[1]);
      ctx.stroke();
      heads.push([p, q]);
      if (f.bidirectional) heads.push([q, p]);
      flowTags.push([`${str(f.id)} ${str(f.label)}`.trim(), (p[0] + q[0]) / 2, (p[1] + q[1]) / 2]);
      drawn.flows.push(str(f.id));
    }
    // the tags last, over the lines: zones at their top-left corner, elements above their box, flows at their middle
    for (const z of list(m.zones)) {
      const b = boxOf(z);
      if (b) { const q = at(b); tag(ctx, `${str(z.id)} ${str(z.label)}`.trim(), q[0] + 2, q[1] + 2, '#c00000', font, Math.max(80, q[2] - 4)); }
    }
    for (const e of list(m.elements)) {
      const q = centre.get(str(e.id));
      if (q) tag(ctx, `${str(e.id)} ${str(e.label)}`.trim(), q[0], Math.max(0, q[1] - font - 5), '#0040b0', font, Math.max(90, q[2] + 60));
    }
    for (const [t, x, y] of flowTags) tag(ctx, t, x - 10, y - font / 2 - 2, '#006400', font - 1, 160);
    // the arrowheads last of all, over every tag (an element's tag sits where a flow coming in from above ends): the
    // direction is what the check pass compares, so a head is never hidden. Each with the line's last stretch, and a
    // white rim so it shows on a tag's background as on the picture.
    for (const [a, b] of heads) arrowHead(ctx, a, b, 12);
    ctx.restore();
    const e = await encode(r.canvas, prep.budget || IMAGE_BYTES);
    return Object.assign({ role: 'overlay' }, e, { width: ov.w, height: ov.h, sx, sy, labels: r.labels, drawn, undrawn });
  }

  // ---------------------------------------------------------------- in a worker, off the page's thread

  // Drawing a large picture onto a canvas takes the thread it runs on for a while (a 9000 × 9000 picture: 170 ms for the
  // overview alone), so prepare() and overlay() run in a worker of their own when the browser can draw there
  // (OffscreenCanvas): the page stays responsive. The worker is this file's own code, from a blob: URL (no file is
  // fetched for it); it holds the decoded picture until close(). Without a worker the same code runs in the page.
  const canWorker = () => typeof Worker === 'function' && typeof OffscreenCanvas === 'function'
    && typeof Blob === 'function' && typeof URL === 'function' && typeof URL.createObjectURL === 'function';
  let workerUrl = null;
  const fallback = message => Object.assign(new Error(message), { fallback: true });

  function prepareInWorker(blob, opts) {
    return new Promise((resolve, reject) => {
      let w;
      try {
        if (!workerUrl) workerUrl = URL.createObjectURL(new Blob([`self.TM_CLAUDE_READ_WORKER=true;(${tmClaudeRead.toString()})(self);`], { type: 'text/javascript' }));
        w = new Worker(workerUrl, { name: 'claude-read' });
      } catch (_) { reject(fallback('no worker')); return; }
      let n = 0, dead = null;
      const waiting = new Map();
      const fail = err => { dead = dead || err; for (const r of waiting.values()) r.reject(err); waiting.clear(); };
      w.onmessage = ev => {
        const d = ev.data || {}, r = waiting.get(d.id);
        if (!r) return;
        waiting.delete(d.id);
        if (d.unsupported) r.reject(fallback('the browser can’t draw in a worker'));
        else if (d.ok) r.resolve(d.result);
        else r.reject(new Error(str(d.error) || 'the picture couldn’t be prepared.'));
      };
      w.onerror = ev => { if (ev && ev.preventDefault) ev.preventDefault(); w.terminate(); fail(fallback('the worker stopped')); };
      const rpc = (op, extra) => (dead ? Promise.reject(dead) : new Promise((res, rej) => {
        const id = ++n;
        waiting.set(id, { resolve: res, reject: rej });
        try { w.postMessage(Object.assign({ id, op }, extra)); } catch (e) { waiting.delete(id); rej(e); }
      }));
      const stop = () => { w.terminate(); fail(new Error('stopped.')); };
      const sig = opts.signal;
      if (sig) {
        if (sig.aborted) { stop(); reject(new Error('stopped.')); return; }
        sig.addEventListener('abort', stop, { once: true });
      }
      rpc('prepare', { blob, budget: opts.budget }).then(out => {
        if (sig) sig.removeEventListener('abort', stop);
        resolve(Object.assign(out, {
          inWorker: true,
          overlayIn: model => rpc('overlay', { model }),
          close() { w.terminate(); fail(new Error('closed.')); },
        }));
      }, e => {
        if (sig) sig.removeEventListener('abort', stop);
        w.terminate();
        reject(e);
      });
    });
  }

  /** The picture as Claude is sent it: in a worker when the browser can, else in the page (opts.worker false: the page). */
  async function prepare(blob, opts = {}) {
    if (opts.worker !== false && canWorker()) {
      try {
        return await prepareInWorker(blob, opts);
      } catch (e) {
        if (!e || !e.fallback) throw e;
      }
    }
    return prepareHere(blob, opts);
  }

  /** The reading drawn over the gridded picture, where prepare() drew the picture. */
  function overlay(prep, model) {
    return prep && prep.inWorker ? prep.overlayIn(model) : overlayHere(prep, model);
  }

  /** The worker's side: prepare once, then draw the overlays asked for, on the picture it holds. */
  function serve(scope) {
    let held = null;
    scope.onmessage = async ev => {
      const d = ev.data || {};
      const reply = m => scope.postMessage(Object.assign({ id: d.id }, m));
      try {
        if (d.op === 'prepare') {
          if (typeof OffscreenCanvas !== 'function' || typeof OffscreenCanvas.prototype.convertToBlob !== 'function'
            || typeof createImageBitmap !== 'function') { reply({ unsupported: true }); return; }
          if (held) held.close();
          held = await prepareHere(d.blob, { budget: d.budget });
          const out = {};
          for (const k of Object.keys(held)) if (k !== 'bitmap' && typeof held[k] !== 'function') out[k] = held[k];
          reply({ ok: true, result: out });
        } else if (d.op === 'overlay') {
          if (!held) throw new Error('the picture is no longer prepared.');
          reply({ ok: true, result: await overlayHere(held, d.model) });
        }
      } catch (e) {
        reply({ ok: false, error: str((e && e.message) || e) });
      }
    };
  }

  // ---------------------------------------------------------------- the check between passes

  /** The reading as the DFD check takes it (a TMParse-shaped model; the reply is one already, from tm_claude.decompose). */
  function asModel(reply) {
    const r = reply && typeof reply === 'object' ? reply : {};
    const list = v => (Array.isArray(v) ? v.filter(x => x && typeof x === 'object') : []);
    const geo = x => { const b = boxOf(x); return b ? { x: b[0], y: b[1], w: b[2], h: b[3] } : null; };
    return {
      name: str(r.name), source: { kind: 'image', method: 'claude' }, notes: [],
      zones: list(r.zones).map(z => ({ id: str(z.id), label: str(z.label), parent: z.parent == null ? null : str(z.parent), geometry: geo(z) })),
      elements: list(r.elements).map(e => ({ id: str(e.id), label: str(e.label), type: str(e.type), zone: e.zone == null ? null : str(e.zone), geometry: geo(e),
        context: Object.assign({}, e.context && typeof e.context === 'object' ? e.context : {}), crownJewel: e.crownJewel === true ? true : e.crownJewel === false ? false : null, ai: !!e.ai })),
      flows: list(r.flows).map((f, i) => ({ id: str(f.id) || `f${i + 1}`, source: str(f.source), target: str(f.target), label: str(f.label), bidirectional: !!f.bidirectional })),
    };
  }

  function check(reply) {
    const m = asModel(reply);
    const rows = [];
    let found = [];
    try {
      found = global.DfdCheck.check(m, { fix: false }).findings || [];
    } catch (e) {
      rows.push({ level: 'warning', code: 'check', text: `The DFD check couldn’t run on the reading (${str(e && e.message).slice(0, 120)}).` });
    }
    // what the reading holds, without the editor's advice on finishing a decomposition (fill in the context, label a flow
    // with its protocol, name elements apart, mark a crown jewel), which the reading rules forbid unless the picture says
    // so: a finding's fix is left out, and so are the two findings only the analyst can settle
    for (const f of found) {
      if (FOR_THE_ANALYST.has(f.code)) continue;
      const r = f.refs || {};
      const ids = [...(r.zones || []), ...(r.elements || []), ...(r.flows || [])].filter(Boolean).slice(0, 8);
      const level = f.level === 'error' ? 'error' : 'warning';
      rows.push({ level, code: str(f.code), text: `${ids.length ? `[${ids.join(', ')}] ` : ''}${str(f.text)}`.slice(0, 480) });
    }
    // the skill's step 5: the counts, zone by zone, to compare with the picture
    const inZone = new Map(m.zones.map(z => [z.id, []]));
    const outside = [];
    for (const e of m.elements) (inZone.get(e.zone) || outside).push(e.id);
    rows.push({ level: 'info', code: 'counts', text: `The reading has ${m.zones.length} zones, ${m.elements.length} elements and ${m.flows.length} data flows: count each in the picture, zone by zone.` });
    for (const z of m.zones.slice(0, 40)) {
      const ids = inZone.get(z.id);
      rows.push({ level: 'info', code: 'zone-count', text: `Zone ${z.id} "${z.label.slice(0, 80)}" holds ${ids.length} element${ids.length === 1 ? '' : 's'}${ids.length ? ` (${ids.slice(0, 30).join(', ')})` : ''}.` });
    }
    if (outside.length) rows.push({ level: 'info', code: 'zone-count', text: `Outside every zone: ${outside.length} element${outside.length === 1 ? '' : 's'} (${outside.slice(0, 30).join(', ')}).` });
    // at most MAX_ROWS (what the server takes): errors, then warnings, then the step-5 counts, which are always kept; a
    // row says how many findings were left out (and how many of those were errors, which still count)
    const of = level => rows.filter(r => r.level === level);
    const info = of('info'), found2 = of('error').concat(of('warning'));
    const room = MAX_ROWS - info.length - 1;
    const kept = found2.slice(0, room), cut = found2.slice(room);
    const more = cut.length ? [{ level: 'info', code: 'cut', errorsCut: cut.filter(r => r.level === 'error').length,
      text: `${cut.length} more finding${cut.length === 1 ? '' : 's'} of the checker (${cut.filter(r => r.level === 'error').length} of them errors) are not listed here: only the first ${kept.length} are.` }] : [];
    return kept.concat(more, info);
  }

  const errors = rows => (rows || []).reduce((n, r) => n + (r.level === 'error' ? 1 : 0) + (r.code === 'cut' ? r.errorsCut || 0 : 0), 0);

  /** The reading in the schema's form (as Claude gave it), boxes in source px, to send back with a check pass. */
  function asSent(reply) {
    const m = asModel(reply);
    const r1 = v => Math.round(Number(v) * 10) / 10;
    const flat = x => (x.geometry ? { x: r1(x.geometry.x), y: r1(x.geometry.y), w: r1(x.geometry.w), h: r1(x.geometry.h) } : { x: 0, y: 0, w: 0, h: 0 });
    const ctx = (e, k) => str(e.context[k]).slice(0, 300);
    const types = ['entity', 'process', 'cluster', 'datastore'];
    return {
      name: m.name.slice(0, 300),
      zones: m.zones.slice(0, 200).map(z => Object.assign({ id: z.id.slice(0, 80), label: z.label.slice(0, 300), parent: z.parent }, flat(z))),
      elements: m.elements.slice(0, 500).map(e => Object.assign({ id: e.id.slice(0, 80), label: e.label.slice(0, 300), type: types.includes(e.type) ? e.type : 'process', zone: e.zone }, flat(e),
        { purpose: ctx(e, 'purpose'), sensitivity: ctx(e, 'sensitivity'), auth: ctx(e, 'auth'), trust: ctx(e, 'trust'), crownJewel: e.crownJewel, ai: e.ai })),
      flows: m.flows.slice(0, 1000).map(f => ({ id: f.id.slice(0, 80), source: f.source.slice(0, 80), target: f.target.slice(0, 80), label: f.label.slice(0, 300), bidirectional: f.bidirectional })),
      notes: (Array.isArray(reply && reply.notes) ? reply.notes : []).filter(n => typeof n === 'string').slice(0, 100).map(n => n.slice(0, 600)),
    };
  }

  if (global.TM_CLAUDE_READ_WORKER === true && typeof document === 'undefined' && typeof global.postMessage === 'function') { serve(global); return; }

  global.TMClaudeRead = { plan, gridLines, toSource, toTile, prepare, overlay, check, errors, asSent, asModel,
    OVERLAP, MAX_TILES, MAX_SCALE, SMALL, SMALL_SCALE, IMAGE_BYTES, ALL_BYTES };
})(typeof globalThis !== 'undefined' ? globalThis : this);
