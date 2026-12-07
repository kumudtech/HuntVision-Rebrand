/*
 * tm-pdf.js — a diagram in a PDF, read in the browser with the vendored pdf.js. Global `TMPdf`.
 *
 *   open(bytes, {key, signal}) → doc: {pages, score(n), readPage(n, {file}), close()}
 *     score(n)    → {n, kind: 'shapes'|'picture'|'mixed'|'empty'|'complex'|'dense', score, boxes, connectors, arrowheads,
 *                    texts, textInBoxes, imageShare, ops, ink}  what a page holds (§3.9), from its operators ('dense':
 *                    too much line to draw on the page's thread; readPage refuses it)
 *     readPage(n) → {vector: true, kind, scene, render} for drawn shapes: a Scene (y down, page points at scale 1)
 *                   {vector: false, kind, blob, size}     for a picture page (a scan, one big embedded picture): the
 *                                                          page rendered at ≤ 3 MP, for the picture reader
 *                   render = {blob, size: [w, h], scale}: the page as a PNG, the original beside the result (§6.4)
 *   close()                      closes the open document (on the next upload, and on pagehide)
 *   toScene(raw, file, page)     the operator walk's geometry → Scene (pure; also used by the tests)
 *   measure(raw)                 the page's counts and kind (pure)
 *
 * pdf.js is fetched only when a PDF is opened (TMLoad.loadModule), and parses in its own module worker started from a
 * blob: URL of ours (TMLoad.startWorker): every file it needs is the app's own, under js/vendor/pdfjs-6.5.438/.
 * Scripting and XFA are off. Text in a PDF is data: it is copied as text, never acted on.
 *
 * The walk follows the prototype's (CTM stack, line width, dash, colours, constructPath; clipping paths skipped), and
 * the rules measured on the corpus (P1.5): a text drawn twice is one; white unstroked fills (label halos, the page
 * background) and specks are not shapes; small touching pieces make an icon, as does a big glyph on its own; the fill
 * and the stroke of one outline are one shape; an ellipse is told from a rounded box by its points; an open curve
 * under an ellipse, or a closed outline with an open arc across its top, is a cylinder (an open curve alone is not a
 * shape); a stroke along a shape's border is its outline; a stroke inside a leaf shape is part of its drawing; an
 * arrowhead goes to the nearest line end within 1.5 × its size of its tip or centre.
 */
(function (global) {
  'use strict';

  const DIR = 'js/vendor/pdfjs-6.5.438/';
  const MAX_BYTES = 50 * 1024 * 1024;
  const MAX_OPS = 200000;          // operators per page; a page with more is offered only as a picture
  const MAX_PATH = 600000;         // path numbers per page (about 200,000 points): one operator can hold a whole path
  const MAX_INK = 3e6;             // pt of line per page (15 times the most a corpus diagram page holds): past it, refused
  const MAX_ONE_PATH = 200000;     // path numbers in one operator: pdf.js draws an operator in one go on the page's thread
  const YIELD = 5000;              // the walk lets the page breathe every so many operators…
  const YIELD_PATH = 30000;        // …or path numbers
  const EXACT = 64;                // dropCollinear's restarting scan below this many points, one linear pass above
  const RENDER_PX = 3e6, RENDER_EDGE = 8000;

  const plain = (msg, cause) => { const e = new Error(msg); e.plain = true; if (cause) e.cause = cause; return e; };
  const aborted = () => { const e = new Error('Reading cancelled.'); e.name = 'AbortError'; return e; };
  const check = signal => { if (signal && signal.aborted) throw aborted(); };
  const tick = () => new Promise(r => setTimeout(r, 0));

  // ---------------------------------------------------------------- geometry

  const mul = (m, n) => [m[0] * n[0] + m[2] * n[1], m[1] * n[0] + m[3] * n[1], m[0] * n[2] + m[2] * n[3],
    m[1] * n[2] + m[3] * n[3], m[0] * n[4] + m[2] * n[5] + m[4], m[1] * n[4] + m[3] * n[5] + m[5]];
  const ap = (m, x, y) => [m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5]];
  const r1 = v => Math.round(v * 10) / 10;
  const median = v => { if (!v.length) return 0; const s = v.slice().sort((a, b) => a - b); return s[s.length >> 1]; };
  const hex2 = v => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, '0');
  const rgb = a => (typeof a[0] === 'string' ? a[0] : '#' + Array.from(a).slice(0, 3).map(hex2).join(''));

  // pdf.js path codes (DrawOPS): moveTo 0, lineTo 1, curveTo 2, quadraticCurveTo 3, closePath 4
  function subpaths(buf, m) {
    const out = [];
    let cur = null;
    const start = (x, y) => { cur = { pts: [ap(m, x, y)], curves: 0, closed: false }; out.push(cur); };
    for (let k = 0; k < buf.length;) {
      const op = buf[k++];
      if (op === 0) { start(buf[k], buf[k + 1]); k += 2; }
      else if (op === 1) { if (!cur) start(buf[k], buf[k + 1]); else cur.pts.push(ap(m, buf[k], buf[k + 1])); k += 2; }
      else if (op === 2) { if (!cur) start(buf[k + 4], buf[k + 5]); else { cur.pts.push(ap(m, buf[k + 4], buf[k + 5])); cur.curves++; } k += 6; }
      else if (op === 3) { if (!cur) start(buf[k + 2], buf[k + 3]); else { cur.pts.push(ap(m, buf[k + 2], buf[k + 3])); cur.curves++; } k += 4; }
      else if (op === 4) { if (cur) { cur.closed = true; cur = null; } }
      else break;
    }
    for (const s of out) {
      let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
      for (const p of s.pts) { x0 = Math.min(x0, p[0]); y0 = Math.min(y0, p[1]); x1 = Math.max(x1, p[0]); y1 = Math.max(y1, p[1]); }
      s.box = { x: r1(x0), y: r1(y0), w: r1(x1 - x0), h: r1(y1 - y0) };
      const p0 = s.pts[0], pn = s.pts[s.pts.length - 1];   // a closing segment back to the first point counts as closed
      if (s.pts.length > 2 && Math.hypot(p0[0] - pn[0], p0[1] - pn[1]) < 0.01) { s.closed = true; s.pts.pop(); }
    }
    return out;
  }
  const bends = (a, b, c) => Math.abs((b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])) >= 0.5 * Math.hypot(c[0] - a[0], c[1] - a[1]);
  function dropCollinear(pts, closed) {   // a rectangle may come as 5+ points (LibreOffice starts mid-side)
    if (pts.length > EXACT) return dropCollinearLong(pts, closed);
    const out = pts.slice();
    for (let changed = true; changed && out.length > 3;) {
      changed = false;
      for (let i = 0; i < out.length; i++) {
        if (!closed && (i === 0 || i === out.length - 1)) continue;
        const a = out[(i - 1 + out.length) % out.length], b = out[i], c = out[(i + 1) % out.length];
        if (!bends(a, b, c)) { out.splice(i, 1); changed = true; break; }
      }
    }
    return out;
  }
  /**
   * The same in one pass, for a long path (a plotted series, a map outline): each point that doesn't bend the line
   * between the kept point before it and the next is dropped as it is met. For an open path this drops exactly what the
   * restarting scan drops; a closed path then has its seam (the last and first points) checked the same way.
   */
  function dropCollinearLong(pts, closed) {
    const out = [];
    for (let j = 0; j < pts.length; j++) {
      const c = pts[j];
      while (out.length >= 2 && out.length + (pts.length - j) > 3 && !bends(out[out.length - 2], out[out.length - 1], c)) out.pop();
      out.push(c);
    }
    if (closed) {
      let head = 0;
      for (let changed = true; changed && out.length - head > 3;) {
        changed = false;
        const n = out.length;
        if (!bends(out[n - 2], out[n - 1], out[head])) { out.pop(); changed = true; continue; }
        if (!bends(out[n - 1], out[head], out[head + 1])) { head++; changed = true; }
      }
      return head ? out.slice(head) : out;
    }
    return out;
  }
  function classify(s) {
    if (s.curves === 0) s.pts = dropCollinear(s.pts, s.closed);
    const n = s.pts.length;
    const axis = (p, q) => Math.abs(p[0] - q[0]) < 0.5 || Math.abs(p[1] - q[1]) < 0.5;
    if (s.curves === 0) {
      if (s.closed && n === 4 && s.pts.every((p, i) => axis(p, s.pts[(i + 1) % 4]))) return 'rect';
      if (s.closed && n === 3) return 'triangle';
      if (!s.closed && n === 2) return 'line';
      if (!s.closed) return 'polyline';
      return 'polygon';
    }
    if (s.closed && s.curves === 4 && n === 8) return 'rounded';
    return 'curve';
  }
  function arrowOf(P) {
    const side = (a, b) => Math.hypot(P[a][0] - P[b][0], P[a][1] - P[b][1]);
    const opp = [side(1, 2), side(0, 2), side(0, 1)];
    const k = opp.indexOf(Math.min(...opp));
    const base = P.filter((_, i) => i !== k), bx = (base[0][0] + base[1][0]) / 2, by = (base[0][1] + base[1][1]) / 2;
    return { tip: [r1(P[k][0]), r1(P[k][1])], dir: Math.round(Math.atan2(P[k][1] - by, P[k][0] - bx) * 180 / Math.PI), size: r1(Math.max(...opp)) };
  }
  // Skia (Chrome's "Save as PDF") draws a dashed stroke as many small filled rectangles, and some producers draw solid
  // lines as thin fills: thin filled rectangles in a row are one (dashed) line
  function foldThin(thin) {
    const groups = new Map();
    for (const r of thin) {
      const horiz = r.w >= r.h;
      const key = (horiz ? 'h' : 'v') + Math.round((horiz ? r.y + r.h / 2 : r.x + r.w / 2) * 2) / 2 + (r.fill || '');
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(r);
    }
    const out = [];
    for (const [key, g] of groups) {
      const horiz = key[0] === 'h';
      const a = r => (horiz ? r.x : r.y), len = r => (horiz ? r.w : r.h);
      g.sort((p, q) => a(p) - a(q));
      let run = [g[0]];
      const flush = () => {
        const f = run[0], l = run[run.length - 1], start = a(f), end = a(l) + len(l);
        if (end - start < 4) return;
        const dashes = run.map(len), gaps = run.slice(1).map((r, i) => a(r) - (a(run[i]) + len(run[i])));
        const c = horiz ? f.y + f.h / 2 : f.x + f.w / 2;
        out.push({ kind: 'line', paint: 'fill', stroke: f.fill, lw: r1(horiz ? f.h : f.w),
          dash: run.length > 1 && median(gaps) > 0.3 ? [r1(median(dashes)), r1(median(gaps))] : null,
          pts: horiz ? [[r1(start), r1(c)], [r1(end), r1(c)]] : [[r1(c), r1(start)], [r1(c), r1(end)]], pieces: run.length });
      };
      for (let i = 1; i < g.length; i++) {
        const prev = run[run.length - 1], gap = a(g[i]) - (a(prev) + len(prev));
        if (gap <= Math.max(3, 2.5 * len(prev))) run.push(g[i]); else { flush(); run = [g[i]]; }
      }
      flush();
    }
    return out;
  }
  // four axis-aligned lines meeting at their corners make a rectangle (trust zones drawn as four dashed sides); a dashed
  // side stops where its last dash stops, up to a dash and a gap short of the corner
  function rectsFromLines(ls) {
    const H = ls.filter(l => Math.abs(l.pts[0][1] - l.pts[1][1]) < 0.5), V = ls.filter(l => Math.abs(l.pts[0][0] - l.pts[1][0]) < 0.5);
    const span = (l, i) => [Math.min(l.pts[0][i], l.pts[1][i]), Math.max(l.pts[0][i], l.pts[1][i])];
    const slack = l => (l.dash ? Math.max(2, 1.5 * (l.dash[0] + (l.dash[1] || l.dash[0]))) : 2);
    const out = [];
    for (const t of H) {
      for (const b of H) {
        const tol = Math.max(slack(t), slack(b));
        if (b === t || b.pts[0][1] <= t.pts[0][1] + 4) continue;
        const [tx1, tx2] = span(t, 0), [bx1, bx2] = span(b, 0);
        if (Math.abs(tx1 - bx1) > tol || Math.abs(tx2 - bx2) > tol) continue;
        const y1 = t.pts[0][1], y2 = b.pts[0][1];
        const x1 = Math.min(tx1, bx1), x2 = Math.max(tx2, bx2);
        const side = x => V.find(v => { const s = Math.max(tol, slack(v)); return Math.abs(v.pts[0][0] - x) <= s && Math.abs(span(v, 1)[0] - y1) <= s && Math.abs(span(v, 1)[1] - y2) <= s; });
        const L = side(x1), R = side(x2);
        if (!L || !R) continue;
        const X1 = L.pts[0][0], X2 = R.pts[0][0];   // the vertical sides give the exact x, the horizontal ones the exact y
        out.push({ kind: 'rect', paint: 'stroke', stroke: t.stroke, fill: null, lw: t.lw, dash: t.dash || L.dash, x: r1(X1), y: r1(y1), w: r1(X2 - X1), h: r1(y2 - y1),
          composed: true, closed: true, pts: [], parts: [t, b, L, R] });
      }
    }
    return out;
  }

  // ---------------------------------------------------------------- the operator walk

  /**
   * One page's operator list → raw geometry in viewport px at scale 1 (y down): rects, lines, curves, triangles, others,
   * images, and the text origins drawn invisibly (render mode 3, an OCR'd scan's text layer).
   */
  async function walk(ol, O, vpT, signal) {
    let ctm = vpT.slice(), dash = [], lw = 1, stroke = null, fill = null;
    let tmx = null, lx = 0, ly = 0, lead = 0, fsize = 0, rise = 0, mode = 0;
    const stack = [];
    const rects = [], lines = [], curves = [], triangles = [], others = [], images = [], textOps = [];
    const show = () => {
      const M = tmx ? mul(ctm, tmx) : ctm;
      const p = ap(M, lx, ly + rise);
      textOps.push({ x: p[0], y: p[1], size: Math.abs(fsize) * Math.hypot(M[2], M[3]), invisible: mode === 3 || mode === 7 });
    };
    const n = ol.fnArray.length;
    let work = 0;
    for (let i = 0; i < n; i++) {
      if (i && i % YIELD === 0) { await tick(); check(signal); }
      const fn = ol.fnArray[i], a = ol.argsArray[i];
      if (fn === O.constructPath && a && a[1] && a[1][0]) {
        work += a[1][0].length;
        if (work >= YIELD_PATH) { work = 0; await tick(); check(signal); }
      }
      switch (fn) {
        case O.save: stack.push({ ctm, dash, lw, stroke, fill, mode }); break;
        case O.restore: if (stack.length) ({ ctm, dash, lw, stroke, fill, mode } = stack.pop()); break;
        case O.transform: ctm = mul(ctm, a); break;
        case O.paintFormXObjectBegin: stack.push({ ctm, dash, lw, stroke, fill, mode }); if (a && a[0]) ctm = mul(ctm, a[0]); break;
        case O.paintFormXObjectEnd: if (stack.length) ({ ctm, dash, lw, stroke, fill, mode } = stack.pop()); break;
        case O.setLineWidth: lw = a[0]; break;
        case O.setDash: dash = (a[0] || []).slice(); break;
        case O.setStrokeRGBColor: stroke = rgb(a); break;
        case O.setFillRGBColor: fill = rgb(a); break;
        case O.setGState: for (const [k, v] of a[0] || []) { if (k === 'LW') lw = v; if (k === 'D') dash = (v && v[0]) || []; } break;
        case O.beginText: tmx = null; lx = ly = 0; break;
        case O.setTextMatrix: tmx = Array.isArray(a[0]) || ArrayBuffer.isView(a[0]) ? Array.from(a[0]) : Array.from(a).slice(0, 6); lx = ly = 0; break;
        case O.moveText: lx += a[0]; ly += a[1]; break;
        case O.setLeadingMoveText: lead = a[1]; lx += a[0]; ly += a[1]; break;
        case O.setLeading: lead = -a[0]; break;
        case O.nextLine: ly += lead; break;
        case O.setFont: fsize = a[1] || 0; break;
        case O.setTextRise: rise = a[0] || 0; break;
        case O.setTextRenderingMode: mode = a[0]; break;
        case O.showText: case O.showSpacedText: show(); break;
        case O.nextLineShowText: case O.nextLineSetSpacingShowText: ly += lead; show(); break;
        case O.paintImageXObject: case O.paintInlineImageXObject: case O.paintImageXObjectRepeat: {
          const q = [ap(ctm, 0, 0), ap(ctm, 1, 0), ap(ctm, 0, 1), ap(ctm, 1, 1)];
          const xs = q.map(p => p[0]), ys = q.map(p => p[1]);
          images.push({ x: r1(Math.min(...xs)), y: r1(Math.min(...ys)), w: r1(Math.max(...xs) - Math.min(...xs)), h: r1(Math.max(...ys) - Math.min(...ys)) });
          break;
        }
        case O.constructPath: {
          const op = a[0], buf = a[1] && a[1][0];
          if (!buf) break;
          const paint = op === O.stroke || op === O.closeStroke ? 'stroke'
            : op === O.fill || op === O.eoFill ? 'fill'
              : op === O.endPath ? 'none' : 'fillStroke';
          if (paint === 'none') break;   // clipping paths and the like
          const scale = Math.hypot(ctm[0], ctm[1]);
          const style = { paint, stroke: paint !== 'fill' ? stroke : null, fill: paint !== 'stroke' ? fill : null,
            lw: r1(lw * scale), dash: dash.length ? dash.map(d => r1(d * scale)) : null };
          for (const sp of subpaths(buf, ctm)) {
            const kind = classify(sp);
            const item = Object.assign({ kind, closed: sp.closed, curves: sp.curves }, style, sp.box, { pts: sp.pts.map(p => [r1(p[0]), r1(p[1])]) });
            if (kind === 'rect') rects.push(item);
            else if (kind === 'triangle') { if (paint !== 'stroke') { Object.assign(item, arrowOf(sp.pts)); triangles.push(item); } else others.push(item); }
            else if (kind === 'line' || kind === 'polyline') lines.push(item);
            else if (kind === 'curve' || kind === 'rounded') curves.push(item);
            else others.push(item);
          }
          break;
        }
        default: break;
      }
    }
    const thin = rects.filter(r => r.paint === 'fill' && Math.min(r.w, r.h) <= 3 && Math.max(r.w, r.h) > 0.5);
    const thinSet = new Set(thin);
    lines.push(...foldThin(thin));
    const composed = rectsFromLines(lines.filter(l => l.kind === 'line'));
    return { rects: rects.filter(r => !thinSet.has(r)).concat(composed), lines, curves, triangles, others, images, textOps, ops: n };
  }

  /**
   * What the page's paths would cost to read and to draw, before anything else is done with them: how many numbers they
   * hold (pdf.js puts a whole path, of any length, in one constructPath operator) and how long their lines run on the
   * page, in pt, and the most numbers one operator holds. pdf.js draws the page on its thread an operator at a time, so
   * one path of 100,000 points, or a few long zigzags, holds the page for a second or more: such a page is refused.
   */
  function pathCost(ol, O, vpT) {
    let ctm = vpT.slice(), numbers = 0, ink = 0, most = 0;
    const stack = [];
    for (let i = 0; i < ol.fnArray.length; i++) {
      const fn = ol.fnArray[i], a = ol.argsArray[i];
      if (fn === O.save || fn === O.paintFormXObjectBegin) { stack.push(ctm); if (fn === O.paintFormXObjectBegin && a && a[0]) ctm = mul(ctm, a[0]); }
      else if (fn === O.restore || fn === O.paintFormXObjectEnd) { if (stack.length) ctm = stack.pop(); }
      else if (fn === O.transform) ctm = mul(ctm, a);
      else if (fn === O.constructPath) {
        const buf = a && a[1] && a[1][0];
        if (!buf) continue;
        numbers += buf.length;
        most = Math.max(most, buf.length);
        let len = 0, x = 0, y = 0, x0 = 0, y0 = 0;
        const to = (nx, ny) => { len += Math.hypot(nx - x, ny - y); x = nx; y = ny; };
        for (let k = 0; k < buf.length;) {
          const op = buf[k++];
          if (op === 0) { x = x0 = buf[k]; y = y0 = buf[k + 1]; k += 2; }
          else if (op === 1) { to(buf[k], buf[k + 1]); k += 2; }
          else if (op === 2) { to(buf[k], buf[k + 1]); to(buf[k + 2], buf[k + 3]); to(buf[k + 4], buf[k + 5]); k += 6; }
          else if (op === 3) { to(buf[k], buf[k + 1]); to(buf[k + 2], buf[k + 3]); k += 4; }
          else if (op === 4) to(x0, y0);
          else break;
        }
        ink += len * Math.sqrt(Math.abs(ctm[0] * ctm[3] - ctm[1] * ctm[2]));
      }
    }
    return { numbers, ink: Math.round(ink), most };
  }

  /** The page's text, one item per run as pdf.js gives it; text drawn invisibly (an OCR'd scan's layer) is left out. */
  function wordsOf(tc, L, vp, textOps) {
    const hidden = textOps.some(t => t.invisible);
    const words = [];
    for (const it of tc.items) {
      if (!it.str || !it.str.trim()) continue;
      const m = L.Util.transform(vp.transform, it.transform);
      const fs = Math.hypot(m[2], m[3]);
      if (hidden) {   // the text operator this run starts with: the last one on its baseline at or before it
        let best = null;
        for (const t of textOps) {
          if (Math.abs(t.y - m[5]) > 0.3 * Math.max(fs, 1) || t.x > m[4] + 0.5 * Math.max(fs, 1)) continue;
          if (!best || t.x > best.x) best = t;
        }
        if (best && best.invisible) continue;
      }
      words.push({ text: it.str, x: r1(m[4]), y: r1(m[5] - fs * 0.8), w: r1(it.width * vp.scale), h: r1(fs), base: r1(m[5]), size: r1(fs) });
    }
    return words;
  }

  // ---------------------------------------------------------------- what a page holds (§3.9)

  const isWhite = c => !c || (/^#f[a-f0-9]f[a-f0-9]f[a-f0-9]$/i.test(c) && parseInt(c.slice(1, 3), 16) >= 0xfa && parseInt(c.slice(3, 5), 16) >= 0xfa && parseInt(c.slice(5, 7), 16) >= 0xfa);
  const inside = (b, o, t = 1) => b.x >= o.x - t && b.y >= o.y - t && b.x + b.w <= o.x + o.w + t && b.y + b.h <= o.y + o.h + t;
  const touch = (a, b, g) => !(a.x - g > b.x + b.w || b.x - g > a.x + a.w || a.y - g > b.y + b.h || b.y - g > a.y + a.h);
  const uni = (a, b) => { const x = Math.min(a.x, b.x), y = Math.min(a.y, b.y); return { x, y, w: Math.max(a.x + a.w, b.x + b.w) - x, h: Math.max(a.y + a.h, b.y + b.h) - y }; };
  const sameBox = (a, b, t = 1) => Math.abs(a.x - b.x) <= t && Math.abs(a.y - b.y) <= t && Math.abs(a.w - b.w) <= t && Math.abs(a.h - b.h) <= t;
  const boxOfPts = pts => { const xs = pts.map(p => p[0]), ys = pts.map(p => p[1]); const x = Math.min(...xs), y = Math.min(...ys); return { x, y, w: Math.max(...xs) - x, h: Math.max(...ys) - y }; };
  const satOf = c => { if (!c || c[0] !== '#') return 0; const v = [1, 3, 5].map(i => parseInt(c.slice(i, i + 2), 16) / 255); const mx = Math.max(...v), mn = Math.min(...v); return mx ? (mx - mn) / mx : 0; };
  const lumOf = c => { if (!c || c[0] !== '#') return 1; const v = [1, 3, 5].map(i => parseInt(c.slice(i, i + 2), 16) / 255); return 0.3 * v[0] + 0.59 * v[1] + 0.11 * v[2]; };
  const lenOf = pts => { let d = 0; for (let i = 1; i < pts.length; i++) d += Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]); return d; };
  const nearBorder = (p, b, t) => p[0] >= b.x - t && p[0] <= b.x + b.w + t && p[1] >= b.y - t && p[1] <= b.y + b.h + t
    && (Math.abs(p[0] - b.x) <= t || Math.abs(p[0] - b.x - b.w) <= t || Math.abs(p[1] - b.y) <= t || Math.abs(p[1] - b.y - b.h) <= t);
  const segPt = (p, a, b) => { const dx = b[0] - a[0], dy = b[1] - a[1], L = dx * dx + dy * dy; const t = L ? Math.max(0, Math.min(1, ((p[0] - a[0]) * dx + (p[1] - a[1]) * dy) / L)) : 0; return Math.hypot(p[0] - a[0] - t * dx, p[1] - a[1] - t * dy); };

  /**
   * The counts that say what a page holds, and its kind and score (§3.9): boxes, connector-like lines (open lines at
   * least 3 text heights long or ending at a box, not a box's own border, not a table's rule from side to side or onto
   * other rules), arrowheads, visible texts and the share of them inside a box, and the largest picture's share of the page.
   */
  function measure(raw) {
    const [PW, PH] = raw.size;
    const th = median((raw.words || []).map(w => w.size)) || 10;
    const big = b => b.w >= 0.95 * PW && b.h >= 0.95 * PH;
    const cands = raw.rects.concat(raw.curves.filter(c => c.closed))
      .filter(b => !big(b) && Math.min(b.w, b.h) >= 1.5 * th && !(b.paint === 'fill' && isWhite(b.fill)));
    const boxes = [];
    for (const b of cands) if (!boxes.some(o => sameBox(o, b, 1.5))) boxes.push(b);
    const tol = Math.max(1.5, 0.4 * th);
    const border = l => l.pts.every(p => boxes.some(b => nearBorder(p, b, 1.5)))
      && boxes.some(b => l.pts.every(p => nearBorder(p, b, 1.5)) && (l.pts.length === 2 ? (Math.abs(l.pts[0][0] - l.pts[1][0]) < 1 || Math.abs(l.pts[0][1] - l.pts[1][1]) < 1) : true));
    const composedParts = new Set();
    for (const r of raw.rects) if (r.parts) r.parts.forEach(p => composedParts.add(p));
    const lines = raw.lines.filter(l => !composedParts.has(l) && !(l.paint === 'fill' && isWhite(l.stroke)));
    const onRule = (p, self) => lines.some(o => o !== self && o.pts.some((q, i) => i > 0 && segPt(p, o.pts[i - 1], q) <= tol));
    let connectors = 0;
    for (const l of lines) {
      const a = l.pts[0], z = l.pts[l.pts.length - 1];
      const len = lenOf(l.pts);
      if (len < 0.8 * th || border(l)) continue;
      const atA = boxes.filter(b => nearBorder(a, b, tol)), atZ = boxes.filter(b => nearBorder(z, b, tol));
      if (atA.some(b => atZ.includes(b))) continue;                 // from side to side of one box: a divider, a table rule
      if (onRule(a, l) && onRule(z, l) && !atA.length && !atZ.length) continue;   // a grid drawn as separate rules
      if (len >= 3 * th || atA.length || atZ.length) connectors++;
    }
    const arrowheads = raw.triangles.filter(t => t.size <= 4 * th && !(isWhite(t.fill))).length;
    const words = raw.words || [];
    const inBox = words.filter(w => boxes.some(b => inside({ x: w.x + w.w / 2, y: w.y + w.h / 2, w: 0, h: 0 }, b, 0) && b.w * b.h < 0.5 * PW * PH)).length;
    const textInBoxes = words.length ? inBox / words.length : 0;
    const area = PW * PH || 1;
    const clip = b => Math.max(0, Math.min(b.x + b.w, PW) - Math.max(b.x, 0)) * Math.max(0, Math.min(b.y + b.h, PH) - Math.max(b.y, 0));
    const imageShare = Math.min(1, Math.max(0, ...(raw.images || []).map(clip)) / area);
    let kind;
    if (raw.ink > MAX_INK || raw.most > MAX_ONE_PATH) kind = 'dense';
    else if (raw.ops > MAX_OPS || raw.path > MAX_PATH) kind = 'complex';
    else if (imageShare >= 0.5) kind = boxes.length >= 5 || connectors >= 3 ? 'mixed' : 'picture';
    else if (boxes.length >= 3 && connectors >= 2) kind = 'shapes';
    else kind = 'empty';
    const score = kind === 'dense' ? 0 : kind === 'picture' || kind === 'complex' ? r1(Math.max(imageShare, kind === 'complex' ? 0.5 : 0) * 20)
      : r1(boxes.length + 2 * connectors + 3 * arrowheads + 10 * textInBoxes);
    return { kind, score, boxes: boxes.length, connectors, arrowheads, texts: words.length, textInBoxes: Math.round(textInBoxes * 100) / 100,
      imageShare: Math.round(imageShare * 100) / 100, ops: raw.ops, ink: raw.ink || 0 };
  }

  // ---------------------------------------------------------------- raw geometry → Scene (§2.1, §3.8)

  function toScene(raw, file, pageNo = 1) {
    const [PW, PH] = raw.size;
    const out = { page: { w: PW, h: PH }, source: { kind: 'pdf', file, page: pageNo, vector: true }, shapes: [], texts: [], lines: [], noise: [] };
    let n = 0;
    const id = () => 'v' + (++n);
    // texts: a text drawn twice (a white halo under the fill) is one text; runs on one baseline (± 0.2 size) with a
    // gap < 0.3 size are merged
    const ws = [];
    for (const w of raw.words) if (!ws.some(o => o.text === w.text && Math.abs(o.x - w.x) < 1 && Math.abs(o.base - w.base) < 1)) ws.push(w);
    ws.sort((a, b) => a.base - b.base || a.x - b.x);
    const runs = [];
    for (const w of ws) {
      const prev = runs.find(r => Math.abs(r.base - w.base) <= 0.2 * w.size && w.x - (r.x + r.w) < 0.3 * w.size && w.x - (r.x + r.w) > -0.5 * w.size);
      if (prev) { const gap = w.x - (prev.x + prev.w); prev.text += (gap > 0.1 * w.size ? ' ' : '') + w.text; prev.w = w.x + w.w - prev.x; continue; }
      runs.push({ text: w.text, x: w.x, y: w.y, w: w.w, h: w.h, base: w.base, size: w.size });
    }
    const th = median(runs.map(r => r.size)) || 10;
    for (const r of runs) out.texts.push({ id: id(), text: r.text.trim(), x: r.x, y: r.y, w: r.w, h: r.h * 1.25, size: r.size, bold: false, italic: false, color: null, conf: 1 });
    const textBoxes = out.texts;

    // closed filled or stroked pieces; the page background, label halos (white fill, no stroke) and specks are not shapes
    const pieces = [];
    const composedParts = new Set();
    for (const r of raw.rects) { if (r.parts) r.parts.forEach(p => composedParts.add(p)); pieces.push(Object.assign({ src: 'rect' }, r)); }
    for (const c of raw.curves) pieces.push(Object.assign({ src: 'curve' }, c));
    for (const o of raw.others) pieces.push(Object.assign({ src: 'other' }, o, o.w == null ? boxOfPts(o.pts) : {}));
    const visible = pieces.filter(p => !(p.paint === 'fill' && isWhite(p.fill)) && Math.max(p.w, p.h) >= 0.8 * th && !(p.w >= 0.95 * PW && p.h >= 0.95 * PH));

    // icons: touching pieces (gap ≤ 0.4 text heights) of at most 6 text heights, clustered; a cluster 2-6 text heights
    // square, coloured or of ≥ 3 pieces, with no text of more than 3 characters inside, is one picture; its pieces and
    // any glyph inside ("λ", "{ }") go with it
    const small = visible.filter(p => Math.max(p.w, p.h) <= 6 * th && !(p.paint === 'stroke' && p.src === 'rect' && Math.max(p.w, p.h) > 3 * th));
    const groups = [];
    for (const p of small) {
      const g = groups.find(G => touch(G.box, p, 0.4 * th));
      if (g) { g.items.push(p); g.box = uni(g.box, p); } else groups.push({ items: [p], box: { x: p.x, y: p.y, w: p.w, h: p.h } });
    }
    for (let again = true; again;) {   // groups that came to touch are one
      again = false;
      for (let i = 0; i < groups.length && !again; i++) {
        for (let j = i + 1; j < groups.length; j++) {
          if (!touch(groups[i].box, groups[j].box, 0.4 * th)) continue;
          groups[i].items.push(...groups[j].items);
          groups[i].box = uni(groups[i].box, groups[j].box);
          groups.splice(j, 1);
          again = true;
          break;
        }
      }
    }
    const icons = [];
    const absorbed = new Set();
    for (const g of groups) {
      const b = g.box, side = Math.max(b.w, b.h);
      if (side < 2 * th || side > 6 * th || b.w < 0.5 * b.h || b.h < 0.5 * b.w) continue;
      const within = textBoxes.filter(t => inside({ x: t.x + t.w / 2, y: t.y + t.h / 2, w: 0, h: 0 }, b, 0));
      if (within.some(t => t.text.replace(/\s/g, '').length > 3)) continue;
      const coloured = g.items.some(p => (p.fill && (satOf(p.fill) >= 0.25 || lumOf(p.fill) < 0.35)) || (p.stroke && satOf(p.stroke) >= 0.25));
      if (!coloured && g.items.length < 3 && !within.length) continue;
      icons.push(b);
      g.items.forEach(p => absorbed.add(p));
      for (const t of within) out.texts.splice(out.texts.indexOf(t), 1);
    }
    // a big glyph on its own (≤ 2 characters at ≥ 2 × the text size, or ≤ 3 non-alphanumerics at ≥ 1.5 ×) is a pictogram
    const glyph = t => { const c = t.text.replace(/\s/g, ''); return (c.length <= 2 && t.size >= 2 * th) || (c.length <= 3 && !/[A-Za-z0-9]/.test(c) && t.size >= 1.5 * th); };
    for (const t of out.texts.slice()) if (glyph(t) && !icons.some(b => inside(t, b, 2))) { icons.push({ x: t.x, y: t.y, w: t.w, h: t.h }); out.texts.splice(out.texts.indexOf(t), 1); }
    for (const b of icons) out.shapes.push({ id: id(), kind: 'image', x: b.x, y: b.y, w: b.w, h: b.h, dashed: false, filled: true, fill: null, stroke: null, sw: 0, icon: '', text: '', conf: 0.9 });
    // an embedded picture the size of an icon (1.5-8 text heights, not long and thin, holding no text) is a picture
    // element (a product icon, a logo); a bigger one is a fill painted as a bitmap (LibreOffice's shaded boxes)
    for (const im of raw.images || []) {
      const side = Math.max(im.w, im.h);
      if (side < 1.5 * th || side > 8 * th || Math.min(im.w, im.h) < side / 3 || icons.some(b => inside(im, b, 1.5))) continue;
      if (textBoxes.some(t => inside({ x: t.x + t.w / 2, y: t.y + t.h / 2, w: 0, h: 0 }, im, 0))) continue;
      icons.push(im);
      out.shapes.push({ id: id(), kind: 'image', x: im.x, y: im.y, w: im.w, h: im.h, dashed: false, filled: true, fill: null, stroke: null, sw: 0, icon: '', text: '', conf: 0.8 });
    }
    const inIcon = b => icons.some(ic => inside(b, ic, 1.5));

    // shapes: the fill and the stroke of one outline are one shape
    const kindOf = p => {
      if (p.src === 'rect') return 'rect';
      if (p.src === 'other') { const v = p.pts.length; return v === 6 ? 'hexagon' : v === 8 ? 'octagon' : v === 10 ? 'star' : 'other'; }
      if (p.kind === 'rounded') return 'roundrect';
      // a closed curve: an ellipse when its points lie on the fitted ellipse, else a rounded box
      const cx = p.x + p.w / 2, cy = p.y + p.h / 2, rx = p.w / 2 || 1, ry = p.h / 2 || 1;
      const dev = p.pts.reduce((a, q) => a + Math.abs(Math.hypot((q[0] - cx) / rx, (q[1] - cy) / ry) - 1), 0) / (p.pts.length || 1);
      return dev < 0.04 ? 'ellipse' : 'roundrect';
    };
    const shapes = [];
    for (const p of visible) {
      if (absorbed.has(p) || inIcon(p)) continue;
      shapes.push({ p, kind: p.src === 'curve' && !p.closed ? 'cylinder-body' : kindOf(p) });
    }
    // cylinders: an open body (sides and the bottom arc) with an ellipse on its top. A closed outline with an open arc
    // across its top, as wide as it (the front of the lid, drawn on its own), is a cylinder too. Any other open curve is
    // not a shape: it is never a component of its own
    for (const b of shapes.filter(s => s.kind === 'cylinder-body')) {
      const top = shapes.find(s => s.kind === 'ellipse' && Math.abs(s.p.x - b.p.x) < 1.5 && Math.abs(s.p.w - b.p.w) < 1.5 && Math.abs(s.p.y + s.p.h / 2 - b.p.y) < s.p.h);
      if (top) { b.kind = 'cylinder'; b.p = Object.assign({}, b.p, uni(b.p, top.p)); top.kind = 'drop'; continue; }
      const body = shapes.find(s => s !== b && s.p.closed !== false && ['roundrect', 'ellipse'].includes(s.kind) && s.p.src === 'curve'
        && Math.abs(s.p.x - b.p.x) < 1.5 && Math.abs(s.p.w - b.p.w) < 1.5 && b.p.y >= s.p.y - 1.5 && b.p.y + b.p.h <= s.p.y + 0.4 * s.p.h && b.p.h < 0.4 * s.p.h);
      if (body) {
        const was = body.kind, box = body.p;
        for (const s of shapes) if (s !== b && s.kind === was && sameBox(s.p, box, 1)) s.kind = 'cylinder';   // its fill and its stroke
      }
      b.kind = 'drop';
    }
    // a closed outline on the same sides and bottom as a cylinder is its fill (LibreOffice fills the body on its own)
    for (const c of shapes.filter(s => s.kind === 'cylinder')) {
      for (const s of shapes) {
        if (s === c || s.kind === 'drop' || s.kind === 'cylinder' || s.p.paint === 'stroke') continue;
        if (Math.abs(s.p.x - c.p.x) < 1.5 && Math.abs(s.p.w - c.p.w) < 1.5 && Math.abs(s.p.y + s.p.h - c.p.y - c.p.h) < 1.5 && s.p.y >= c.p.y - 1.5) {
          if (c.p.paint === 'stroke') c.p = Object.assign({}, c.p, { paint: 'fillStroke', fill: s.p.fill });
          s.kind = 'drop';
        }
      }
    }
    const merged = [];
    for (const s of shapes) {
      if (s.kind === 'drop') continue;
      const m = merged.find(o => o.kind === s.kind && sameBox(o, s.p, 1));
      const fill = s.p.paint !== 'stroke' ? s.p.fill : null, stroke = s.p.paint !== 'fill' ? s.p.stroke : null;
      if (m) {
        if (fill) { m.fill = fill; m.filled = true; }
        if (stroke) { m.stroke = stroke; m.sw = s.p.lw; m.dashed = m.dashed || !!s.p.dash; }
        continue;
      }
      merged.push({ kind: s.kind, x: s.p.x, y: s.p.y, w: s.p.w, h: s.p.h, filled: (!!fill && !isWhite(fill)) || (!!fill && !stroke), fill, stroke, sw: stroke ? s.p.lw : 0, dashed: !!(s.p.dash && stroke) });
    }
    for (const m of merged) out.shapes.push({ id: id(), kind: m.kind, x: m.x, y: m.y, w: m.w, h: m.h, dashed: m.dashed, filled: m.filled, fill: m.fill, stroke: m.stroke, sw: m.sw, icon: '', text: '', conf: 1 });
    // leaf shapes (holding no other shape): a stroke wholly inside one is part of its drawing (a queue's bars)
    const leaf = out.shapes.filter(s => s.kind !== 'image' && !out.shapes.some(o => o !== s && inside(o, s, 0.5)));

    // lines
    const ls = [];
    const frames = out.shapes.filter(sh => sh.kind !== 'image');
    const onBorder = q => frames.some(sh => ((Math.abs(q[0] - sh.x) < 1.5 || Math.abs(q[0] - sh.x - sh.w) < 1.5) && q[1] > sh.y - 1.5 && q[1] < sh.y + sh.h + 1.5)
      || ((Math.abs(q[1] - sh.y) < 1.5 || Math.abs(q[1] - sh.y - sh.h) < 1.5) && q[0] > sh.x - 1.5 && q[0] < sh.x + sh.w + 1.5));
    for (const l of raw.lines) {
      if (composedParts.has(l)) continue;
      // a stroke along a shape's border is that shape's outline (rectangles drawn as four sides, dashed or not)
      const along = l.pts.length === 2 && frames.some(sh => [0, 1].some(k => {
        const a = l.pts[0], b = l.pts[1];
        return (Math.abs(a[0] - b[0]) < 0.5 && Math.abs(a[0] - (k ? sh.x + sh.w : sh.x)) < 1.5 && Math.min(a[1], b[1]) > sh.y - 2 && Math.max(a[1], b[1]) < sh.y + sh.h + 2)
          || (Math.abs(a[1] - b[1]) < 0.5 && Math.abs(a[1] - (k ? sh.y + sh.h : sh.y)) < 1.5 && Math.min(a[0], b[0]) > sh.x - 2 && Math.max(a[0], b[0]) < sh.x + sh.w + 2);
      }));
      if (along && l.pts.every(onBorder)) continue;
      if (l.paint === 'fill' && isWhite(l.stroke)) continue;
      const b = boxOfPts(l.pts);
      if (inIcon(b)) continue;
      if (leaf.some(s => inside(b, s, 0.5) && Math.max(b.w, b.h) < Math.max(s.w, s.h))) continue;
      ls.push({ pts: l.pts.map(p => p.slice()), dashed: !!l.dash, color: l.stroke, width: l.lw });
    }
    // arrowheads: a filled triangle goes to the nearest line end within 1.5 × its size of its tip or centre
    const ends = [];
    ls.forEach((l, i) => { ends.push({ i, k: 0, p: l.pts[0] }); ends.push({ i, k: 1, p: l.pts[l.pts.length - 1] }); });
    const heads = raw.triangles.filter(t => !inIcon(t));
    const pairs = [];
    heads.forEach((t, hi) => {
      const cx = t.x + t.w / 2, cy = t.y + t.h / 2;
      for (const e of ends) {
        const d = Math.min(Math.hypot(e.p[0] - t.tip[0], e.p[1] - t.tip[1]), Math.hypot(e.p[0] - cx, e.p[1] - cy));
        if (d <= 1.5 * t.size) pairs.push({ hi, e, d });
      }
    });
    pairs.sort((a, b) => a.d - b.d);
    const used = new Set(), endUsed = new Set();
    for (const pr of pairs) {
      const key = pr.e.i + ':' + pr.e.k;
      if (used.has(pr.hi) || endUsed.has(key)) continue;
      used.add(pr.hi);
      endUsed.add(key);
      const l = ls[pr.e.i], t = heads[pr.hi];
      if (pr.e.k) { l.arrowEnd = true; l.pts[l.pts.length - 1] = t.tip.slice(); } else { l.arrowStart = true; l.pts[0] = t.tip.slice(); }
    }
    heads.forEach((t, hi) => { if (!used.has(hi)) out.noise.push({ id: id(), what: 'arrowhead-unused', x: t.x, y: t.y, w: t.w, h: t.h, conf: 0.95 }); });
    for (const l of ls) {
      out.lines.push({ id: id(), pts: l.pts, dashed: l.dashed, color: l.color, width: l.width, arrowStart: !!l.arrowStart, arrowEnd: !!l.arrowEnd,
        arrowStartConf: l.arrowStart ? 0.95 : 0.05, arrowEndConf: l.arrowEnd ? 0.95 : 0.05, glue: [null, null], text: '', conf: 1 });
    }
    return out;
  }

  // ---------------------------------------------------------------- the document

  let lib = null;
  async function pdfjs() {
    const L = global.TMLoad;
    if (!L) throw new Error('the PDF reader can’t be loaded here');
    if (!lib) lib = await L.loadModule('pdf');
    return lib;
  }

  let cur = null;   // the open document: {key, task, port, doc, info: Map(n → {m, raw}), closed, stops}

  /**
   * A pdf.js promise raced against Cancel and against the document closing. Destroying the loading task (Cancel closes
   * the document) leaves the promises of the page work under way unsettled for good, so a read awaiting one of them
   * would never end: this one settles as cancelled the moment the signal fires or the document is closed.
   */
  function guard(c, p, signal) {
    if ((signal && signal.aborted) || c.closed) { Promise.resolve(p).catch(() => {}); return Promise.reject(aborted()); }
    return new Promise((resolve, reject) => {
      const stop = () => { done(); reject(aborted()); };
      const done = () => { if (signal) signal.removeEventListener('abort', stop); c.stops.delete(stop); };
      if (signal) signal.addEventListener('abort', stop, { once: true });
      c.stops.add(stop);
      Promise.resolve(p).then(v => { done(); resolve(v); }, e => { done(); reject(e); });
    });
  }

  /** Close the open document (the next upload, pagehide, Cancel). */
  async function close() {
    const c = cur;
    cur = null;
    if (!c || c.closed) return;
    c.closed = true;
    for (const stop of [...c.stops]) stop();   // whatever awaits the document's work ends now, as cancelled
    // a destroy that never settles (the worker already gone) must not hold up the next upload
    try { await Promise.race([c.task.destroy(), new Promise(r => setTimeout(r, 1000))]); } catch (_) { /* gone */ }
    try { c.port.terminate(); } catch (_) { /* gone */ }
  }

  /** Open a PDF (bytes: a Uint8Array or ArrayBuffer). The same key (the file's hash) reuses the open document. */
  /** The message for a PDF of this many bytes when it is over the limit (checked before it is read), or null. */
  const tooLarge = size => (size > MAX_BYTES ? `This PDF is ${(size / 1048576).toFixed(1)} MB; the limit is 50 MB. Export the page with the diagram on its own.` : null);
  async function open(bytes, { key = null, signal } = {}) {
    check(signal);
    if (cur && key && cur.key === key && !cur.closed) return handle(cur);
    await close();
    const big = tooLarge(bytes.byteLength);
    if (big) throw plain(big);
    const L = global.TMLoad;
    const P = await pdfjs();
    check(signal);
    const V = L.abs(DIR);
    const port = L.startWorker(V + 'pdf.worker.min.js', { type: 'module', name: 'pdf' });
    P.GlobalWorkerOptions.workerPort = port;
    // pdf.js hands the bytes to its worker (the buffer is detached): give it a copy
    const data = new Uint8Array(bytes.buffer ? bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) : bytes.slice(0));
    const task = P.getDocument({ data, enableScripting: false, enableXfa: false, disableAutoFetch: true, isOffscreenCanvasSupported: true,
      standardFontDataUrl: V + 'standard_fonts/', wasmUrl: V + 'wasm/', iccUrl: V + 'iccs/' });
    const c = { key, task, port, doc: null, info: new Map(), closed: false, stops: new Set() };
    cur = c;
    const onAbort = () => { if (cur === c) close(); };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    try {
      c.doc = await guard(c, task.promise, signal);
    } catch (e) {
      if (cur === c) close();
      if (signal && signal.aborted) throw aborted();
      if (e && e.name === 'PasswordException') throw plain('This PDF is password-protected: open it and export the page as a picture or PDF without a password.', e);
      throw plain(`This PDF can’t be read (${String((e && e.message) || e).slice(0, 200)}).`, e);
    } finally {
      if (signal) signal.removeEventListener('abort', onAbort);
    }
    return handle(c);
  }

  function handle(c) {
    const P = lib;
    const live = signal => { check(signal); if (c.closed) throw aborted(); };
    /** The page's raw geometry and counts, once per page; the geometry is kept for the last few pages only. */
    async function analyse(n, signal) {
      const had = c.info.get(n);
      if (had && had.raw) return had;
      live(signal);
      const onAbort = () => { if (cur === c) close(); };
      if (signal) signal.addEventListener('abort', onAbort, { once: true });
      try {
        const page = await guard(c, c.doc.getPage(n), signal);
        live(signal);
        const vp = page.getViewport({ scale: 1 });
        const ol = await guard(c, page.getOperatorList(), signal);
        live(signal);
        let raw;
        const cost = pathCost(ol, P.OPS, vp.transform);
        if (ol.fnArray.length > MAX_OPS || cost.numbers > MAX_PATH || cost.ink > MAX_INK || cost.most > MAX_ONE_PATH) {
          raw = { size: [r1(vp.width), r1(vp.height)], rects: [], lines: [], curves: [], triangles: [], others: [], images: [], textOps: [], words: [], ops: ol.fnArray.length, path: cost.numbers, ink: cost.ink, most: cost.most };
        } else {
          raw = await walk(ol, P.OPS, vp.transform, signal);
          raw.path = cost.numbers; raw.ink = cost.ink; raw.most = cost.most;
          live(signal);
          const tc = await guard(c, page.getTextContent({ includeMarkedContent: false }), signal);
          live(signal);
          raw.words = wordsOf(tc, P, vp, raw.textOps);
          raw.size = [r1(vp.width), r1(vp.height)];
        }
        const m = measure(raw);
        const info = { n, m, raw, page };
        c.info.set(n, info);
        // keep the geometry of the last 3 pages read
        const withRaw = [...c.info.values()].filter(x => x.raw && x !== info);
        for (const x of withRaw.slice(0, Math.max(0, withRaw.length - 2))) { x.raw = null; try { x.page.cleanup(); } catch (_) { /* fine */ } x.page = null; }
        return info;
      } finally {
        if (signal) signal.removeEventListener('abort', onAbort);
      }
    }
    async function score(n, { signal } = {}) {
      const had = c.info.get(n);
      if (had) return Object.assign({ n }, had.m);
      return Object.assign({ n }, (await analyse(n, signal)).m);
    }
    /** The page rendered at ≤ 3 MP (long edge ≤ 8,000 px) on white, as a PNG. */
    async function render(n, { signal } = {}) {
      live(signal);
      const page = await guard(c, c.doc.getPage(n), signal);
      live(signal);
      const v1 = page.getViewport({ scale: 1 });
      const scale = Math.min(Math.sqrt(RENDER_PX / (v1.width * v1.height)), RENDER_EDGE / Math.max(v1.width, v1.height));
      const vp = page.getViewport({ scale });
      const W = Math.max(1, Math.floor(vp.width)), H = Math.max(1, Math.floor(vp.height));
      const canvas = new OffscreenCanvas(W, H);
      const ctx = canvas.getContext('2d');
      ctx.fillStyle = '#ffffff';
      ctx.fillRect(0, 0, W, H);
      const job = page.render({ canvas, canvasContext: ctx, viewport: vp });
      const onAbort = () => { try { job.cancel(); } catch (_) { /* done */ } };
      if (signal) signal.addEventListener('abort', onAbort, { once: true });
      try { await guard(c, job.promise, signal); } finally { if (signal) signal.removeEventListener('abort', onAbort); }
      live(signal);
      const blob = await canvas.convertToBlob({ type: 'image/png' });
      return { blob, size: [W, H], scale, pt: [r1(v1.width), r1(v1.height)] };
    }
    async function readPage(n, { signal, file = 'diagram.pdf' } = {}) {
      if (!(n >= 1 && n <= c.doc.numPages)) throw plain(`This PDF has no page ${n}.`);
      const info = await analyse(n, signal);
      if (info.m.kind === 'dense') {
        throw plain(`Page ${n} of this PDF is drawn with too many lines, or too long a line, to read in the browser. Export that page as a picture (PNG) and upload it, or decompose it by hand.`);
      }
      const rendered = await render(n, { signal });
      const k = info.m.kind;
      if (k === 'picture' || k === 'complex') return { vector: false, kind: k, blob: rendered.blob, size: rendered.size, render: rendered, measure: info.m };
      const scene = toScene(info.raw, file, n);
      if (k === 'mixed') scene.underPicture = { blob: rendered.blob, mediaType: 'image/png', name: `${file} (page ${n}, the picture under the shapes)`, page: n };
      return { vector: true, kind: k, scene, render: rendered, measure: info.m };
    }
    return { get pages() { return c.doc.numPages; }, score, readPage, render, close: () => (cur === c ? close() : Promise.resolve()) };
  }

  const api = { open, close, tooLarge, toScene, measure, walk, dropCollinear, MAX_OPS, MAX_PATH, MAX_INK };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.TMPdf = Object.freeze(api);
})(typeof globalThis !== 'undefined' ? globalThis : this);
