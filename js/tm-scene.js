/*
 * tm-scene.js — the reader-neutral geometry of a diagram (a Scene), and the readers that need no library.
 *
 * Global `TMScene` (pure, no network; only wireframe() touches a DOM). Loaded by threatmodel.html and by the build
 * worker (js/tm-build-worker.js). Every reader hands the rules (DfdBuild, tm-dfd-build.js) a Scene:
 *
 *   { page: {w, h}, source: {kind: 'drawio'|'pptx'|'pdf'|'raster', file, page?, slide?, work?},
 *     shapes: [{id, kind, x, y, w, h, dashed, filled, fill, stroke, sw, icon, text, container, parent, props, conf}],
 *     texts:  [{id, text, x, y, w, h, size, bold, italic, color, conf, words?}],
 *     lines:  [{id, pts: [[x, y]…], dashed, color, width, arrowStart, arrowEnd, glue: [shapeId|null, shapeId|null],
 *               text, conf, props?}],
 *     noise:  [{id, what, x, y, w, h, text?, conf}],  style?: {host, csa: {ellipses, csaStroke, csaActor}} }
 *
 * Ids are prefixed by reader: d… draw.io, p… PowerPoint (v… vector PDF, c… CV, o… OCR come from their readers).
 * Text in a diagram is data: it is copied as text, never run, and wireframe() writes it with textContent only.
 *
 * API:
 *   fromDrawioCells(cells, info)        draw.io cells (as TMParse.readPage collects them) → Scene
 *   fromSlide(shapes, slideW, slideH, slideNo, file)   TMParse slideShapes() output (EMU) → Scene (1/100 in)
 *   fromSkillModel(json)                → {skill} (the architecture-to-drawio-dfd skill's model.json, checked)
 *   wireframe(scene, {document, fates, overlay}) → SVGElement: what was read, for the comparison (§6.4); overlay: to
 *                                       lay over the page itself (outlines only, no texts)
 *   segDist, polyDist, boxPolyDist, segBox, rayHit, bboxOf, union, boxDist   geometry shared with DfdBuild
 *   hash(bytes)                         FNV-1a 64 of the bytes, with their size ('hhhhhhhhhhhhhhhh-<size>')
 *   dims(bytes)                         {w, h, type} of a PNG, JPEG, GIF or WebP from its header, or null
 */
(function (global) {
  'use strict';

  const KINDS = ['rect', 'roundrect', 'ellipse', 'doubleellipse', 'cylinder', 'actor', 'cloud', 'document', 'hexagon',
    'star', 'octagon', 'image', 'other'];
  const MAX_TEXT = 2000;   // one text or label, characters
  const MAX_PROPS = 40;    // properties kept per cell

  // ---------------------------------------------------------------- geometry (shared with DfdBuild)

  const P = a => ({ x: a[0], y: a[1] });
  const C = b => ({ x: b.x + b.w / 2, y: b.y + b.h / 2 });
  const boxDist = (b, p) => Math.hypot(Math.max(b.x - p.x, 0, p.x - b.x - b.w), Math.max(b.y - p.y, 0, p.y - b.y - b.h));
  /** Distance from point p to segment a-b (points as {x, y}). */
  function segDist(p, a, b) {
    const dx = b.x - a.x, dy = b.y - a.y, L = dx * dx + dy * dy;
    const t = L ? Math.max(0, Math.min(1, ((p.x - a.x) * dx + (p.y - a.y) * dy) / L)) : 0;
    return Math.hypot(p.x - a.x - t * dx, p.y - a.y - t * dy);
  }
  /** Distance from point p to a polyline ([[x, y]…]). */
  const polyDist = (pts, p) => { let d = Infinity; for (let i = 1; i < pts.length; i++) d = Math.min(d, segDist(p, P(pts[i - 1]), P(pts[i]))); return d; };
  /** Does segment a-c cross box b (Liang-Barsky)? */
  function segBox(a, c, b) {
    let t0 = 0, t1 = 1;
    const dx = c.x - a.x, dy = c.y - a.y;
    for (const [p, q] of [[-dx, a.x - b.x], [dx, b.x + b.w - a.x], [-dy, a.y - b.y], [dy, b.y + b.h - a.y]]) {
      if (p === 0) { if (q < 0) return false; continue; }
      const r = q / p;
      if (p < 0) { if (r > t1) return false; if (r > t0) t0 = r; } else { if (r < t0) return false; if (r < t1) t1 = r; }
    }
    return true;
  }
  /** Distance from a box to a polyline (0 when they touch). */
  function boxPolyDist(b, pts) {
    let d = Infinity;
    const corners = [{ x: b.x, y: b.y }, { x: b.x + b.w, y: b.y }, { x: b.x, y: b.y + b.h }, { x: b.x + b.w, y: b.y + b.h }, C(b)];
    for (let i = 1; i < pts.length; i++) {
      const a = P(pts[i - 1]), c = P(pts[i]);
      if (segBox(a, c, b)) return 0;
      for (const q of corners) d = Math.min(d, segDist(q, a, c));
      d = Math.min(d, boxDist(b, a), boxDist(b, c));
    }
    return d;
  }
  /** First box hit by a ray from p in direction (dx, dy), within maxLen: {box, t} or null. */
  function rayHit(p, dx, dy, boxes, maxLen) {
    const L = Math.hypot(dx, dy) || 1, ux = dx / L, uy = dy / L;
    let best = null;
    for (const b of boxes) {
      let t0 = 0, t1 = maxLen, ok = true;
      for (const [d, lo, hi, o] of [[ux, b.x, b.x + b.w, p.x], [uy, b.y, b.y + b.h, p.y]]) {
        if (Math.abs(d) < 1e-9) { if (o < lo || o > hi) ok = false; continue; }
        let a = (lo - o) / d, c = (hi - o) / d;
        if (a > c) [a, c] = [c, a];
        t0 = Math.max(t0, a); t1 = Math.min(t1, c);
      }
      if (ok && t0 <= t1 && (!best || t0 < best.t)) best = { box: b, t: t0 };
    }
    return best;
  }
  function bboxOf(pts) {
    const xs = pts.map(p => p[0]), ys = pts.map(p => p[1]);
    const x = Math.min(...xs), y = Math.min(...ys);
    return { x, y, w: Math.max(...xs) - x, h: Math.max(...ys) - y };
  }
  function union(a, b) { const x = Math.min(a.x, b.x), y = Math.min(a.y, b.y); return { x, y, w: Math.max(a.x + a.w, b.x + b.w) - x, h: Math.max(a.y + a.h, b.y + b.h) - y }; }

  // ---------------------------------------------------------------- draw.io

  const ENTITIES = { lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', amp: '&' };
  const decode = s => String(s || '').replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (whole, e) => {
    if (e[0] === '#') {
      const n = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : '';
    }
    const v = ENTITIES[e.toLowerCase()];
    return v == null ? whole : v;
  });
  /** An html=1 label as lines of plain text (draw.io's <br>, <div>, <p> make lines). Tags are dropped, never run. */
  function lines(value, st) {
    let v = String(value == null ? '' : value).slice(0, 20000);
    if (st.html === '1') v = decode(v.replace(/<br\s*\/?>|<\/(div|p|li)>/gi, '\n').replace(/<[^>]*>/g, ''));
    return v.split('\n').map(x => x.replace(/\s+/g, ' ').trim()).filter(Boolean).join('\n').slice(0, MAX_TEXT);
  }
  /** A cell's style (lower-cased keys) as a shape kind. */
  function kindOf(st) {
    const shape = (st.shape || '').toLowerCase();
    if (/cylinder|datastore|database/.test(shape)) return 'cylinder';
    if (shape === 'doubleellipse' || st.double === '1') return 'doubleellipse';
    if (shape === 'ellipse' || st.ellipse === '1') return 'ellipse';
    if (/umlactor|actor/.test(shape)) return 'actor';   // also the CSA entity stencil, shape=csaActor
    if (shape === 'cloud') return 'cloud';
    if (shape === 'document' || shape === 'note') return 'document';
    if (shape === 'hexagon') return 'hexagon';
    if (/star/.test(shape)) return 'star';
    if (shape.startsWith('mxgraph.') || shape === 'image' || 'image' in st) return 'image';
    if ('swimlane' in st || shape === 'swimlane') return 'rect';
    return st.rounded === '1' ? 'roundrect' : 'rect';
  }
  const num = v => { const n = +v; return Number.isFinite(n) ? n : 0; };
  /**
   * A repeated id gets a name of its own: the first repeat is 'id#dup', then 'id#dup2', 'id#dup3'… A count per id keeps
   * this linear however many cells share one id (a loop that grows the name is cubic in the repeats).
   */
  function uniqueIds(taken) {
    const next = new Map();
    return id => {
      if (!taken(id)) return id;
      let k = next.get(id) || 1, u;
      do { u = id + '#dup' + (k > 1 ? k : ''); k++; } while (taken(u));
      next.set(id, k);
      return u;
    };
  }

  /**
   * draw.io cells → Scene (ports df/rules/adapters/drawio2scene.js to the cells TMParse.readPage collects).
   * cells: [{id, attrs (the <object> wrapper's attributes), raw (label text), style (styleDict), parent, vertex, edge,
   *          source, target, x, y, w, h, sp, tp ({x, y} or null), pts ([{x, y}] waypoints), hidden}], in file order.
   * info: {file, page, host}. Geometry is absolute (parent offsets summed); ids get the 'd' prefix.
   */
  function fromDrawioCells(cells, info = {}) {
    const byId = new Map();
    const unique = uniqueIds(id => byId.has(id));
    for (const c of cells) {
      const id = unique(String(c.id));   // a file with a repeated id: keep both cells
      const props = {};
      let n = 0;
      for (const [k, v] of Object.entries(c.attrs || {})) {
        if (['id', 'label', 'placeholders'].includes(k) || ++n > MAX_PROPS) continue;
        props[k] = String(v).slice(0, MAX_TEXT);
      }
      byId.set(id, { id, st: c.style || {}, value: c.raw, parent: c.parent, vertex: !!c.vertex, edge: !!c.edge, hidden: !!c.hidden,
        x: num(c.x), y: num(c.y), w: num(c.w), h: num(c.h), pts: (c.pts || []).map(p => [num(p.x), num(p.y)]),
        sp: c.sp ? [num(c.sp.x), num(c.sp.y)] : null, tp: c.tp ? [num(c.tp.x), num(c.tp.y)] : null,
        source: c.source, target: c.target, props, wrapped: !!c.attrs && Object.keys(c.attrs).length > 0 });
    }
    const D = id => (id == null ? null : 'd' + id);
    const origin = c => { let x = 0, y = 0; for (let p = byId.get(c.parent), n = 0; p && p.vertex && n < 50; p = byId.get(p.parent), n++) { x += p.x; y += p.y; } return { x, y }; };
    const shapes = [], texts = [], lns = [];
    const edgeLabel = new Map();
    const csa = { ellipses: 0, csaStroke: 0, csaActor: 0 };
    for (const c of byId.values()) {
      if (!c.vertex || c.hidden) continue;
      const par = byId.get(c.parent);
      if (par && par.edge) { edgeLabel.set(par.id, [edgeLabel.get(par.id), lines(c.value, c.st)].filter(Boolean).join(' ')); continue; }
      const o = origin(c);
      const box = { x: o.x + c.x, y: o.y + c.y, w: c.w, h: c.h };
      const txt = lines(c.value, c.st);
      if ('text' in c.st || c.st.shape === 'text') { if (txt) texts.push(Object.assign({ id: D(c.id), text: txt.replace(/\n/g, ' '), size: +(c.st.fontsize || 12), bold: (+c.st.fontstyle & 1) === 1, color: c.st.fontcolor }, box)); continue; }
      if ('group' in c.st) continue;
      const shape = (c.st.shape || '').toLowerCase();
      const img = String(c.st.image || '');
      const icon = [shape.startsWith('mxgraph.') ? shape : '', c.st.resicon || '', c.st.gricon || '', /^data:/i.test(img) ? '' : img].filter(Boolean).join(' ').slice(0, 300);
      const swim = 'swimlane' in c.st || shape === 'swimlane';
      const s = Object.assign({ id: D(c.id), kind: kindOf(c.st), dashed: c.st.dashed === '1', filled: !!c.st.fillcolor && !/none|transparent/i.test(c.st.fillcolor),
        fill: c.st.fillcolor, stroke: c.st.strokecolor, sw: +(c.st.strokewidth || 1), icon, text: txt, container: c.st.container === '1' || swim,
        parent: par && par.vertex ? D(par.id) : null, props: c.props, conf: 1 }, box);
      if (s.kind === 'ellipse' || s.kind === 'doubleellipse') csa.ellipses++;
      if (/^#?41719c$/i.test(String(c.st.strokecolor || ''))) csa.csaStroke++;
      if (shape === 'csaactor') csa.csaActor++;
      if (swim) { const hh = +(c.st.startsize || 26); s.header = null; shapes.push(Object.assign({}, s, { id: D(c.id) + '#h', kind: 'rect', y: box.y, h: hh, text: '', container: false, filled: true })); s.text = ''; texts.push({ id: D(c.id) + '#t', text: txt.replace(/\n/g, ' '), x: box.x + 4, y: box.y + 4, w: box.w - 8, h: hh - 8, size: +(c.st.fontsize || 12), bold: true }); }
      // grIcon groups (AWS group boxes) are containers whose label is their title
      if (/mxgraph\.aws4\.group|groupcenter/.test(shape)) s.container = true;
      shapes.push(s);
    }
    const hiddenIds = new Set([...byId.values()].filter(c => c.hidden).map(c => c.id));
    const cellBox = id => { const c = byId.get(id); if (!c || !c.vertex) return null; const o = origin(c); return { x: o.x + c.x, y: o.y + c.y, w: c.w, h: c.h }; };
    const clip = (b, toward) => {
      const cx = b.x + b.w / 2, cy = b.y + b.h / 2, dx = toward[0] - cx, dy = toward[1] - cy;
      if (!dx && !dy) return [cx, cy];
      const k = Math.min(dx ? (b.w / 2) / Math.abs(dx) : Infinity, dy ? (b.h / 2) / Math.abs(dy) : Infinity);
      return [cx + dx * k, cy + dy * k];
    };
    for (const c of byId.values()) {
      if (!c.edge || c.hidden || [c.source, c.target].some(id => id && hiddenIds.has(id))) continue;
      const sb = c.source && cellBox(c.source), tb = c.target && cellBox(c.target);
      const o = origin(c);
      const way = c.pts.map(p => [p[0] + o.x, p[1] + o.y]);
      const ctr = b => [b.x + b.w / 2, b.y + b.h / 2];
      const firstAim = way[0] || (tb ? ctr(tb) : c.tp ? [c.tp[0] + o.x, c.tp[1] + o.y] : null);
      const lastAim = way[way.length - 1] || (sb ? ctr(sb) : c.sp ? [c.sp[0] + o.x, c.sp[1] + o.y] : null);
      const a = sb ? clip(sb, firstAim || ctr(sb)) : c.sp ? [c.sp[0] + o.x, c.sp[1] + o.y] : null;
      const z = tb ? clip(tb, lastAim || ctr(tb)) : c.tp ? [c.tp[0] + o.x, c.tp[1] + o.y] : null;
      if (!a || !z) continue;
      const ea = String(c.st.endarrow || 'classic').toLowerCase(), sa = String(c.st.startarrow || 'none').toLowerCase();
      const line = { id: D(c.id), pts: [a, ...way, z], dashed: c.st.dashed === '1', color: c.st.strokecolor, width: +(c.st.strokewidth || 1),
        arrowStart: sa !== 'none' && sa !== '', arrowEnd: ea !== 'none' && ea !== '', glue: [D(c.source || null), D(c.target || null)],
        text: [lines(c.value, c.st).replace(/\n/g, ' '), edgeLabel.get(c.id)].filter(Boolean).join(' '), conf: 1 };
      if (c.wrapped) line.props = c.props;   // <object direction="assumed" …><mxCell edge="1"/></object>
      lns.push(line);
    }
    const all = shapes.concat(texts);
    const W = all.length ? Math.max(...all.map(b => b.x + b.w), 1) : 1, H = all.length ? Math.max(...all.map(b => b.y + b.h), 1) : 1;
    const source = { kind: 'drawio', file: info.file || '' };
    if (info.page != null) source.page = info.page;
    return { page: { w: W, h: H }, source, shapes, texts, lines: lns, noise: [], style: { host: info.host || '', csa } };
  }

  // ---------------------------------------------------------------- PowerPoint

  const EMU = 9144;   // EMU per 1/100 inch, as TMParse keeps slide geometry
  const PT = 100 / 72;   // a point in 1/100 inch
  const PRST_KIND = {
    rect: 'rect', flowChartProcess: 'rect', roundRect: 'roundrect', ellipse: 'ellipse', flowChartConnector: 'ellipse',
    can: 'cylinder', flowChartMagneticDisk: 'cylinder', cloud: 'cloud', cloudCallout: 'cloud', flowChartDocument: 'document',
    hexagon: 'hexagon', star5: 'star', star4: 'star', octagon: 'octagon',
  };
  const PAPER = /^#(f[8-9a-f]){3}$/i;   // white or nearly (the slide's paper)
  const DEFAULT_PIC = /^\s*(picture|graphic|image|grafik|bild|imagen|immagine|afbeelding)\s*\d*\s*$/i;

  const DEFAULT_GROUP = /^\s*(group|grouped|gruppe|groupe|grupo|gruppo|groep|grupa|skupina|ryhmä)?\s*\d*\s*$/i;
  // a flow badge: a small round or rounded shape carrying one to three characters ("1", "12", "6a", "B")
  const BADGE_TEXT = /^[(#]?([A-Za-z]|[A-Za-z]?\d{1,2}[A-Za-z]?)[.)]?$/;
  const WEAK_MARK = /^[(#]?[A-Za-z]\d{1,2}[A-Za-z]?[.)]?$/;
  const BADGE_PRST = /^(ellipse|flowChartConnector|roundRect|flowChartAlternateProcess|octagon|rect|snip1Rect|round1Rect|round2SameRect)$/;
  const textOfShape = s => (s.paras && s.paras.length ? s.paras.map(p => p.text).join('\n') : s.text || '').slice(0, MAX_TEXT);
  /** Whether a slide shape is drawn (a fill or an outline of its own) rather than free text: a halo is not. */
  function drawnShape(s) {
    const text = textOfShape(s);
    const halo = !!text && s.fillDrawn && !s.lineDrawn && PAPER.test(String(s.fillColor || ''));
    return !halo && (s.fillDrawn != null ? s.fillDrawn || s.lineDrawn : s.visible);
  }
  const isLineShape = s => s.kind === 'line' || !!s.open;
  /** A flow badge (EMU): small, about as wide as tall, round or rounded, drawn, with a short mark as its only text. */
  function isBadge(s) {
    if (s.kind !== 'shape' || s.open || !BADGE_PRST.test(s.prst || '') || !drawnShape(s)) return false;
    const t = textOfShape(s).trim();
    if (!BADGE_TEXT.test(t)) return false;
    const size = ((s.paras && s.paras[0] && s.paras[0].size) || (s.font && s.font.size) || 10) * 12700;
    const w = s.box.w, h = s.box.h;
    return Math.max(w, h) <= Math.min(4 * size, 48 * 12700) && Math.max(w, h) <= 1.6 * Math.min(w, h);
  }
  /** The text lines of a free text shape laid out in its frame (1/100 in), one per paragraph. */
  function paraBoxes(s, box) {
    const text = textOfShape(s);
    const paras = s.paras && s.paras.length ? s.paras : [{ text, size: s.font && s.font.size }];
    const sizes = paras.map(p => (p.size || (s.font && s.font.size) || 12) * PT);
    const total = sizes.reduce((a, b) => a + b * 1.2, 0);
    const anchor = s.anchor || 't';
    let y = anchor === 'ctr' ? box.y + (box.h - total) / 2 : anchor === 'b' ? box.y + box.h - total : box.y;
    return paras.map((p, i) => {
      const h = sizes[i] * 1.2;
      const tw = Math.min(box.w, String(p.text).length * sizes[i] * 0.5);
      const algn = p.align || (s.font && s.font.align) || 'l';
      const x = algn === 'ctr' ? box.x + (box.w - tw) / 2 : algn === 'r' ? box.x + box.w - tw : box.x;
      const out = { p, x, y, w: tw, h, size: sizes[i] };
      y += h;
      return out;
    });
  }
  const unionAll = list => list.reduce((a, b) => (a ? union(a, b) : { x: b.x, y: b.y, w: b.w, h: b.h }), null);
  const enclosesBox = (a, b, pad = 0) => b.x >= a.x - pad && b.y >= a.y - pad && b.x + b.w <= a.x + a.w + pad && b.y + b.h <= a.y + a.h + pad;

  /**
   * Icon groups (SPEC4 R1): a group (at any depth) whose drawn content is one caption block (free text stacked as one
   * label) and drawing primitives with no text of their own (shapes, lines, pictures, groups of these) is one component.
   * The shallowest such group is taken; a group holding two captions, a texted box, a group that qualifies, a line
   * that is no icon's stroke (one line or an arrow with its label, a line glued outside the group), or a container (a
   * dashed or very large box round its caption, a box round shapes of the slide, two or more separate icons or members
   * joined by a line: a zone drawn as a group with its title) is looked into instead. A group of two or more captioned
   * icons with no sub-group each gives one component per icon (`<group id>s<k>`). A group of primitives only, small
   * and with every stroke inside its shapes, is one icon with no caption (the rules caption it as any icon).
   * Returns Map(group id -> {members, prims, caps, captionless, name, hint}), with `titles`: Map(zone box -> the title
   * texts grouped with it above it).
   */
  function iconGroups(shapes, g, slideW, slideH) {
    const groups = new Map();
    shapes.forEach(s => (s.groups || []).forEach((gid, depth) => {
      if (!groups.has(gid)) groups.set(gid, { gid, depth, name: (s.groupNames || [])[depth] || '', members: [], children: new Set(), parent: depth ? s.groups[depth - 1] : null });
      groups.get(gid).members.push(s);
      if (depth) groups.get(s.groups[depth - 1]).children.add(gid);
    }));
    const slideArea = (slideW / EMU) * (slideH / EMU);
    const content = grp => {
      if (grp.content) return grp.content;
      const caps = [], prims = [];
      let texted = 0;
      for (const s of grp.members) {
        const text = textOfShape(s).trim();
        if (isLineShape(s) || s.kind === 'picture') prims.push(s);
        else if (!text) { if (drawnShape(s)) prims.push(s); }
        else if (drawnShape(s)) texted++;
        else caps.push(s);
      }
      grp.content = { caps, prims, texted };
      return grp.content;
    };
    // one caption block: the free texts stacked under one another (each below the one before, not beside it),
    // overlapping across by a good part of the narrower, a short label in all
    const oneBlock = caps => {
      if (!caps.length) return false;
      const bs = caps.map(s => ({ s, b: g(s.box) })).sort((a, b) => a.b.y - b.b.y);
      for (let i = 1; i < bs.length; i++) {
        const a = bs[i - 1].b, b = bs[i].b;
        const lineH = ((bs[i - 1].s.font && bs[i - 1].s.font.size) || 10) * PT * 1.2;
        const across = Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x);
        if (b.y > a.y + a.h + 0.6 * lineH || b.y < a.y + Math.min(0.5 * a.h, lineH) || across < 0.3 * Math.min(a.w, b.w)) return false;
      }
      const paras = caps.flatMap(s => (s.paras && s.paras.length ? s.paras : [{ text: textOfShape(s) }]));
      return paras.length <= 6 && paras.reduce((n, p) => n + String(p.text).length, 0) <= 240;
    };
    const closedOf = prims => prims.filter(s => !isLineShape(s));
    // every stroke is the icon's: no longer than the icon and its caption, and ending close round them (a line that
    // leaves the group's drawing, as a flow grouped with its component would, keeps the group from being one icon)
    const strokesInside = (prims, around) => {
      const box = unionAll(around.map(s => g(s.box)));
      if (!box) return false;
      const side = Math.max(box.w, box.h), pad = 0.35 * side;
      return prims.filter(isLineShape).every(s => {
        const pts = (s.path && s.path.length >= 2 ? s.path : [s.start, s.end]).filter(Boolean).map(p => ({ x: p.x / EMU, y: p.y / EMU }));
        const b = pts.length ? bboxOf(pts.map(p => [p.x, p.y])) : null;
        return !!b && Math.max(b.w, b.h) <= side && pts.every(q => q.x >= box.x - pad && q.x <= box.x + box.w + pad && q.y >= box.y - pad && q.y <= box.y + box.h + pad);
      });
    };
    const overlaps = (a, b) => a.x <= b.x + b.w && b.x <= a.x + a.w && a.y <= b.y + b.h && b.y <= a.y + a.h;
    // what a box holds, as separate members: the group's own pictures and shapes and its sub-groups (each one unit), the
    // ones that overlap merged; a member counts as an icon when it has a picture or a sub-group in it. `joined`: a line
    // (of the group or of the slide) runs from one member to another (a flow inside the box, which no icon draws).
    const holds = (grp, box) => {
      const units = new Map();   // member (a shape, or a sub-group id) -> {b, icon, has}
      for (const s of grp.members) {
        const sub = (s.groups || [])[grp.depth + 1];
        if (!sub && (isLineShape(s) || !(s.kind === 'picture' || (!textOfShape(s).trim() && drawnShape(s))))) continue;
        if (s === box.s) continue;
        const k = sub || s, b = g(s.box);
        const u = units.get(k);
        units.set(k, { b: u ? union(u.b, b) : b, icon: !!sub || s.kind === 'picture' || (u && u.icon), has: u ? u.has.concat(s) : [s] });
      }
      let list = [...units.values()].filter(u => !u.has.includes(box.s) && enclosesBox(box, u.b, 0.02 * Math.max(box.w, box.h)) && u.b.w * u.b.h < 0.8 * box.w * box.h);
      for (let merged = true; merged;) {
        merged = false;
        for (let i = 0; i < list.length && !merged; i++) for (let j = i + 1; j < list.length && !merged; j++) {
          if (!overlaps(list[i].b, list[j].b)) continue;
          list[i] = { b: union(list[i].b, list[j].b), icon: list[i].icon || list[j].icon, has: list[i].has.concat(list[j].has) };
          list.splice(j, 1); merged = true;
        }
      }
      const near = (p, b) => { const pad = 0.15 * Math.max(b.w, b.h); return p.x >= b.x - pad && p.x <= b.x + b.w + pad && p.y >= b.y - pad && p.y <= b.y + b.h + pad; };
      const at = p => list.findIndex(u => near(p, u.b));
      const joined = list.length >= 2 && shapes.some(s => {
        if (!isLineShape(s)) return false;
        const pts = (s.path && s.path.length >= 2 ? [s.path[0], s.path[s.path.length - 1]] : [s.start, s.end]);
        if (!pts[0] || !pts[1]) return false;
        const a = at({ x: pts[0].x / EMU, y: pts[0].y / EMU }), b = at({ x: pts[1].x / EMU, y: pts[1].y / EMU });
        return a >= 0 && b >= 0 && a !== b;
      });
      return { n: list.length, icons: list.filter(u => u.icon).length, joined };
    };
    // a box of the group round a shape of the slide outside it (a component: a drawn or texted shape, a picture, a member
    // of another group; a flow badge or a speck is not one)
    const holdsOutside = (grp, box) => {
      const pad = 0.02 * Math.max(box.w, box.h), mine = new Set(grp.members);
      return shapes.some(o => {
        if (mine.has(o) || isLineShape(o) || !o.box || isBadge(o)) return false;
        if (!(o.kind === 'picture' || drawnShape(o) || textOfShape(o).trim() && (o.groups || []).length)) return false;
        const b = g(o.box);
        return enclosesBox(box, b, pad) && b.w * b.h < 0.6 * box.w * box.h && (o.kind === 'picture' || b.w * b.h >= 0.04 * box.w * box.h);
      });
    };
    // a line glued to a shape outside the group: a flow drawn with its label or its end, never an icon's stroke
    const gluedOut = grp => {
      const ids = new Set(grp.members.map(s => String(s.id)));
      return grp.members.some(s => isLineShape(s) && [s.stCxn, s.endCxn].some(c => c != null && c !== '' && !ids.has(String(c))));
    };
    // no closed shape: an icon drawn only in strokes (a signal or wifi glyph) is two or more short strokes with no
    // arrowhead in a compact box no bigger than a few caption lines or the caption's width; one line, an arrow or a
    // long stroke grouped with its text is a connector and its label, or a legend row (its sample line and its text)
    const strokeGlyph = (prims, caps) => {
      if (prims.length < 2 || prims.some(s => !isLineShape(s) || s.head || s.tail)) return false;
      const b = unionAll(prims.map(s => g(s.box)));
      const lineH = Math.max(...caps.map(s => ((s.paras && s.paras[0] && s.paras[0].size) || (s.font && s.font.size) || 10))) * PT * 1.2;
      const capW = unionAll(caps.map(s => g(s.box))).w;
      return Math.max(b.w, b.h) <= Math.max(5 * lineH, capW) && Math.max(b.w, b.h) <= 4 * Math.max(1e-6, Math.min(b.w, b.h));
    };
    // two or more components in one group (rows of icon and name, or icons side by side with no sub-group each): two
    // or more of its name boxes each sit closest to a different icon, the icons being separate (see `apart`). Icons:
    // each sub-group, and the group's own shapes and pictures (overlapping ones merged), the sizeable ones. Returns
    // the components ({prims, caps} each; the group's other shapes are left out: a line between two is a flow) or null.
    const severalComponents = (grp, caps, prims) => {
      if (grp.several !== undefined) return grp.several;
      grp.several = null;
      const named = caps.filter(s => !/^\(/.test(textOfShape(s).trim()));
      if (named.length < 2) return null;
      const subs = new Map(), own = [];
      for (const s of prims) {
        const sub = (s.groups || [])[grp.depth + 1], b = g(s.box);
        if (sub) { const u = subs.get(sub) || { b, has: [], sub: true }; u.b = union(u.b, b); u.has.push(s); subs.set(sub, u); }
        else if (!isLineShape(s)) own.push({ b, has: [s], sub: false });
      }
      for (let merged = true; merged;) {
        merged = false;
        for (let i = 0; i < own.length && !merged; i++) for (let j = i + 1; j < own.length && !merged; j++) {
          if (!overlaps(own[i].b, own[j].b)) continue;
          own[i] = { b: union(own[i].b, own[j].b), has: own[i].has.concat(own[j].has), sub: false }; own.splice(j, 1); merged = true;
        }
      }
      const all = [...subs.values(), ...own];
      if (all.length < 2) return null;
      const big = Math.max(...all.map(u => u.b.w * u.b.h));
      const icons = all.filter(u => u.b.w * u.b.h >= 0.25 * big);
      if (icons.length < 2) return null;
      const dist = (a, b) => Math.hypot(Math.max(0, a.x - b.x - b.w, b.x - a.x - a.w), Math.max(0, a.y - b.y - b.h, b.y - a.y - a.h));
      const cdist = (a, b) => Math.hypot(a.x + a.w / 2 - b.x - b.w / 2, a.y + a.h / 2 - b.y - b.h / 2);
      const nearest = (list, b) => list.slice().sort((u, v) => dist(u.b, b) - dist(v.b, b) || cdist(u.b, b) - cdist(v.b, b))[0];
      const owner = new Map(named.map(c => [c, nearest(icons, g(c.box))]));
      const owners = [...new Set(owner.values())];
      if (owners.length < 2) return null;
      // each component: its icon, the group's other shapes close to it (an icon's parts), its name boxes and the
      // sub-lines beside them, and the strokes lying on it
      const comps = owners.map(u => ({ u, prims: u.has.slice(), caps: [] }));
      for (const [c, u] of owner) comps.find(x => x.u === u).caps.push(c);
      for (const c of caps) if (!owner.has(c)) {
        const b = g(c.box), n = named.slice().sort((x, y) => dist(g(x.box), b) - dist(g(y.box), b))[0];
        comps.find(x => x.u === owner.get(n)).caps.push(c);
      }
      const box = new Map(owners.map(u => [u, u.b]));
      let orphans = 0;
      for (const u of all) {
        if (owners.includes(u)) continue;
        const o = nearest(owners, u.b);
        if (dist(o.b, u.b) <= 0.5 * Math.max(o.b.w, o.b.h)) { comps.find(y => y.u === o).prims.push(...u.has); box.set(o, union(box.get(o), u.b)); }
        else if (icons.includes(u)) orphans++;
      }
      // the icons are separate: sub-groups of their own, one name box for every icon, or icon drawings well apart
      // (two name boxes beside one icon of stacked parts are a name and a detail line, not two components)
      const apart = owners.every(u => owners.every(v => u === v || dist(box.get(u), box.get(v)) >= 0.5 * Math.min(Math.max(box.get(u).w, box.get(u).h), Math.max(box.get(v).w, box.get(v).h))));
      if (orphans || !(owners.every(u => u.sub) || icons.every(u => owners.includes(u)) || apart)) return null;
      for (const x of comps) x.u = { b: box.get(x.u) };
      for (const s of prims) {
        if (!isLineShape(s) || (s.groups || [])[grp.depth + 1]) continue;
        const b = g(s.box);
        const x = comps.find(y => { const pad = 0.15 * Math.max(y.u.b.w, y.u.b.h); return enclosesBox(y.u.b, b, pad); });
        if (x) x.prims.push(s);
      }
      grp.several = comps.map(x => ({ prims: x.prims, caps: x.caps }));
      return grp.several;
    };
    const qualifies = grp => {
      if (grp.q != null) return grp.q;
      const { caps, prims, texted } = content(grp);
      const closed = closedOf(prims);
      let q = !texted && prims.length > 0 && oneBlock(caps) && !gluedOut(grp) && (closed.length > 0 || strokeGlyph(prims, caps))
        && !(caps.length >= 2 && severalComponents(grp, caps, prims));
      if (q) {
        const capBox = unionAll(caps.map(s => g(s.box)));
        const cc = { x: capBox.x + capBox.w / 2, y: capBox.y + capBox.h / 2 };
        const iconBox = unionAll(prims.map(s => g(s.box)));
        // a container (a zone drawn as a group with its title): a dashed or very large box round its caption, a box
        // round shapes of the slide or two or more separate icons (pictures, sub-groups), or a box holding members
        // joined by a line, round its caption or, filled and sizeable, beside it
        const container = closed.find(s => {
          const b = Object.assign(g(s.box), { s });
          const round = cc.x >= b.x && cc.x <= b.x + b.w && cc.y >= b.y && cc.y <= b.y + b.h;
          if ((s.dashed && round) || b.w * b.h > slideArea / 12) return true;
          // a box drawn round shapes of the slide outside the group: a zone grouped with its title, its members ungrouped
          if (holdsOutside(grp, b)) return true;
          const h = holds(grp, b);
          // two or more separate icons (pictures, sub-groups) in one box: a zone, its title inside or above it
          if (h.n >= 2 && h.icons >= 2) return true;
          const filled = !!(s.fillDrawn != null ? s.fillDrawn : s.filled);
          if (!round && !(filled && b.w * b.h >= slideArea / 40)) return false;
          return h.n >= 2 && h.joined;
        });
        // the caption sits by its icon (within about an icon's size or two caption lines)
        const gap = Math.max(0, Math.max(iconBox.x - capBox.x - capBox.w, capBox.x - iconBox.x - iconBox.w), Math.max(iconBox.y - capBox.y - capBox.h, capBox.y - iconBox.y - iconBox.h));
        const near = gap <= Math.max(Math.max(iconBox.w, iconBox.h), 2 * capBox.h / Math.max(1, caps.length));
        grp.zoneBox = container || null;
        q = !container && near && strokesInside(prims, (closed.length ? closed : prims).concat(caps)) && ![...grp.children].some(c => deep(groups.get(c)));
      }
      grp.q = q;
      return q;
    };
    const deep = grp => (grp.d != null ? grp.d : (grp.d = qualifies(grp) || [...grp.children].some(c => deep(groups.get(c)))));
    const out = new Map(), titles = new Map();   // titles: a zone box -> the title texts grouped with it above it
    out.titles = titles;
    const hintOf = grp => {
      const names = [grp.name];
      for (const s of grp.members) for (const n of (s.groupNames || []).slice(grp.depth + 1)) names.push(n);
      return (names.find(n => n && !DEFAULT_GROUP.test(n)) || '').slice(0, 120);
    };
    // a group of two or more components with no sub-group of their own captions (SPEC4 R1): one component each
    const split = grp => {
      const { caps, prims, texted } = content(grp);
      if (texted || caps.length < 2 || [...grp.children].some(c => deep(groups.get(c)))) return null;
      const several = severalComponents(grp, caps, prims);
      if (!several || several.some(x => !oneBlock(x.caps))) return null;
      return several;
    };
    const visit = grp => {
      if (qualifies(grp)) { const c = content(grp); out.set(grp.gid, Object.assign({ name: grp.name, hint: hintOf(grp), captionless: false }, c, { members: grp.members })); return; }
      // a zone drawn as a group with its title above its box: the title is the box's (the rules look for it inside)
      const { caps } = content(grp);
      if (grp.zoneBox && caps.length) {
        const b = g(grp.zoneBox.box), t = unionAll(caps.map(s => g(s.box)));
        const lineH = ((caps[0].font && caps[0].font.size) || 10) * PT * 1.2;
        if (t.y + t.h <= b.y + 0.5 * lineH && b.y - (t.y + t.h) <= 2 * lineH && t.x < b.x + b.w && t.x + t.w > b.x) titles.set(grp.zoneBox, caps);
      }
      const several = split(grp);
      if (several) {
        several.forEach((x, k) => out.set(`${grp.gid}s${k}`, { name: '', hint: '', captionless: false, caps: x.caps, prims: x.prims, texted: 0, members: x.prims.concat(x.caps) }));
        return;
      }
      for (const c of grp.children) visit(groups.get(c));
    };
    for (const grp of groups.values()) if (grp.depth === 0) visit(grp);
    // captionless icons: a group of primitives only, small, its strokes inside its shapes, in no group taken above
    const taken = new Set([...out.values()].flatMap(x => x.members));
    const small = Math.min(slideW, slideH) / EMU * 0.15;
    const bare = grp => {
      if (grp.members.some(s => taken.has(s))) return false;
      const { caps, prims, texted } = content(grp);
      const closed = closedOf(prims);
      if (caps.length || texted || !closed.length) return false;
      const b = unionAll(prims.map(s => g(s.box)));
      return Math.max(b.w, b.h) <= small && strokesInside(prims, closed);
    };
    const visitBare = grp => {
      if (bare(grp)) { out.set(grp.gid, Object.assign({ name: grp.name, hint: '', captionless: true }, content(grp), { members: grp.members })); return; }
      for (const c of grp.children) visitBare(groups.get(c));
    };
    for (const grp of groups.values()) if (grp.depth === 0) visitBare(grp);
    return out;
  }

  /**
   * A person glyph: a round head over a wider body, centred under it (one or more such figures make the icon). The body
   * starts at the head's chin (the head sits on it, not into it: a padlock's shackle does) and is at least half as tall
   * as the head (a globe's stand is a thin foot).
   */
  function personGlyph(closed, g) {
    const bs = closed.map(s => ({ s, b: g(s.box) }));
    const heads = bs.filter(x => /^(ellipse|flowChartConnector)$/.test(x.s.prst) && x.b.w <= 1.35 * x.b.h && x.b.h <= 1.35 * x.b.w);
    const figures = [];
    for (const h of heads) {
      const hc = h.b.x + h.b.w / 2;
      const body = bs.find(o => o !== h && o.b.w >= 1.1 * h.b.w && o.b.w <= 4 * h.b.w && Math.abs(o.b.x + o.b.w / 2 - hc) <= 0.5 * h.b.w
        && o.b.y >= h.b.y + 0.8 * h.b.h && o.b.y <= h.b.y + h.b.h + 0.6 * h.b.h && o.b.h >= 0.5 * h.b.h);
      if (body) figures.push(union(h.b, body.b));
    }
    if (!figures.length) return false;
    const all = unionAll(bs.map(x => x.b)), fig = unionAll(figures);
    return fig.w * fig.h >= 0.6 * all.w * all.h;
  }

  /**
   * Lines that end at the same flow badge are one line through it (SPEC4 R2): chains of pieces, joined end to end.
   * Two ends at a badge are NOT one line when the badge is a component's (an end there is glued to a shape other than
   * the badge, or the badge sits on or touches a component's outline: the ends are that component's, as two flows
   * fanning out of one connection site or two arrows converging on one edge), when both pieces carry an arrowhead
   * into the badge (two flows that each end there), or when both leave it on the same side (a fan-out, not a line
   * passing through). `comps` are the component boxes (EMU): icon groups and drawn shapes that hold no other.
   * Three or more ends at a badge: pieces in straight pairs are lines crossing there (each pair one line); else one
   * piece with no arrowhead at its far end and the others with one (or the reverse) is a fan through the badge, one
   * line from that piece to each other; else the pieces are left as they are.
   * Returns {merged: Map(first piece -> [joined lines]), skip: Set(other pieces)}.
   */
  function badgeChains(lines, badges, comps = []) {
    const ends = new Map();   // line -> [link at end 0, link at end 1]: {line, end}
    const fans = [];          // {hub, others, out, badge}: one piece in (out) or out of the badge, the others on the other side
    const ptsOf = l => (l.path && l.path.length >= 2 ? l.path : [l.start, l.end]);
    // the direction a piece leaves the badge in: from its end there to the next point along it
    const away = ({ l, k }) => { const p = ptsOf(l), a = k ? p[p.length - 1] : p[0], n = k ? p[p.length - 2] : p[1]; return { x: n.x - a.x, y: n.y - a.y }; };
    const headAt = ({ l, k }) => !!(k ? l.tail : l.head);
    const glueAt = ({ l, k }) => (k ? l.endCxn : l.stCxn);
    const touches = (a, b, pad) => a.x - pad <= b.x + b.w && b.x <= a.x + a.w + pad && a.y - pad <= b.y + b.h && b.y <= a.y + a.h + pad;
    for (const b of badges) {
      const size = Math.max(b.box.w, b.box.h), pad = 0.3 * size;
      const at = [];
      for (const l of lines) {
        [l.start, l.end].forEach((p, k) => {
          if (p && p.x >= b.box.x - pad && p.x <= b.box.x + b.box.w + pad && p.y >= b.box.y - pad && p.y <= b.box.y + b.box.h + pad) at.push({ l, k });
        });
      }
      if (at.length < 2 || new Set(at.map(x => x.l)).size !== at.length) continue;
      // glued to a shape other than the badge: that shape's end, not a piece of a line through the badge
      if (at.some(x => glueAt(x) != null && glueAt(x) !== '' && String(glueAt(x)) !== String(b.id))) continue;
      // on or touching a component's outline (deep inside a big box with no outline near is not "on" it)
      const inner = c => b.box.x - pad > c.x + pad && b.box.y - pad > c.y + pad && b.box.x + b.box.w + pad < c.x + c.w - pad && b.box.y + b.box.h + pad < c.y + c.h - pad;
      if (comps.some(c => c !== b.box && touches(c, b.box, pad) && (!inner(c) || Math.max(c.w, c.h) <= 8 * size))) continue;
      const cos = (x, y) => { const u = away(x), v = away(y), nu = Math.hypot(u.x, u.y), nv = Math.hypot(v.x, v.y); return nu && nv ? (u.x * v.x + u.y * v.y) / (nu * nv) : 0; };
      let pairs = [];
      if (at.length === 2) pairs = [[at[0], at[1]]];
      else {
        // lines crossing at the badge: every piece has a partner leaving it the opposite way (within about 25 degrees)
        const cand = [];
        for (let i = 0; i < at.length; i++) for (let j = i + 1; j < at.length; j++) if (cos(at[i], at[j]) <= -0.9) cand.push([at[i], at[j], cos(at[i], at[j])]);
        const used = new Set();
        for (const [x, y] of cand.sort((p, q) => p[2] - q[2])) if (!used.has(x) && !used.has(y)) { used.add(x); used.add(y); pairs.push([x, y]); }
        if (used.size !== at.length) {
          // a fan through the badge: one piece that brings the flow in (no arrowhead at its far end) and the others
          // that take it on (an arrowhead at theirs), or the reverse
          pairs = [];
          const farHead = x => !!(x.k ? x.l.head : x.l.tail);
          const outs = at.filter(farHead), ins = at.filter(x => !farHead(x));
          const hub = ins.length === 1 && outs.length >= 2 ? ins[0] : outs.length === 1 && ins.length >= 2 ? outs[0] : null;
          if (hub && !at.some(x => ends.has(x.l) || fans.some(f => f.hub.l === x.l || f.others.some(o => o.l === x.l))) && !at.some(x => x !== hub && headAt(x) && headAt(hub))) {
            fans.push({ hub, others: at.filter(x => x !== hub), out: ins.length === 1, badge: b });
          }
          continue;
        }
      }
      for (const [p, q] of pairs) {
        // both arrowheads point into the badge: two flows that end there
        if (headAt(p) && headAt(q)) continue;
        // both pieces leave on the same side (under 80 degrees apart): a fan-out, not one line passing through
        if (cos(p, q) > Math.cos(80 * Math.PI / 180)) continue;
        for (const [x, y] of [[p, q], [q, p]]) {
          if (!ends.has(x.l)) ends.set(x.l, [null, null]);
          if (ends.get(x.l)[x.k]) return { merged: new Map(), skip: new Set() };   // an end at two badges: leave them all
          ends.get(x.l)[x.k] = { l: y.l, k: y.k, badge: b };
        }
      }
    }
    const merged = new Map(), skip = new Set(), seen = new Set();
    for (const l of ends.keys()) {
      if (seen.has(l)) continue;
      const links = ends.get(l);
      if (links[0] && links[1]) continue;   // the middle of a chain: started from one of its ends
      const start = links[0] ? 1 : 0;      // the free end of the chain's first piece
      const chain = [];
      let cur = l, from = start, guard = 0;
      while (cur && guard++ < 50) {
        seen.add(cur);
        const pts = cur.path && cur.path.length >= 2 ? cur.path : [cur.start, cur.end];
        const fwd = from === 0;
        chain.push({ l: cur, pts: fwd ? pts : pts.slice().reverse(), headStart: fwd ? !!cur.head : !!cur.tail, headEnd: fwd ? !!cur.tail : !!cur.head });
        const link = (ends.get(cur) || [null, null])[1 - from];
        if (!link || seen.has(link.l)) break;
        chain[chain.length - 1].badge = link.badge;
        cur = link.l; from = link.k;
      }
      if (chain.length < 2) continue;
      merged.set(chain[0].l, [chain]);
      for (const c of chain.slice(1)) skip.add(c.l);
    }
    // a fan: one line from the piece that brings the flow in to each piece that takes it on (or from each to the one)
    const piece = (x, toBadge) => {
      const pts = ptsOf(x.l), fwd = toBadge ? x.k === 1 : x.k === 0;   // toBadge: the piece runs to the badge
      return { l: x.l, pts: fwd ? pts : pts.slice().reverse(), headStart: fwd ? !!x.l.head : !!x.l.tail, headEnd: fwd ? !!x.l.tail : !!x.l.head };
    };
    for (const f of fans) {
      if (f.out) {
        merged.set(f.hub.l, f.others.map(o => [Object.assign(piece(f.hub, true), { badge: f.badge }), piece(o, false)]));
        for (const o of f.others) skip.add(o.l);
      } else {
        for (const o of f.others) merged.set(o.l, [[Object.assign(piece(o, true), { badge: f.badge }), piece(f.hub, false)]]);
        skip.add(f.hub.l);
      }
    }
    return { merged, skip };
  }

  /**
   * One slide's shapes (TMParse slideShapes(…, scene) output: EMU, flattened out of groups) → Scene in 1/100 in.
   * Open freeforms (an unfilled custom path with no close) are lines, with or without arrowheads. An icon group (an
   * icon drawn from primitives, grouped with its caption) is one shape carrying its caption as its text, with
   * `group: {name, parts, captionless}` (its strokes are the icon's, never lines); line pieces that meet at a flow
   * badge are one line through it, with `joined: [the other pieces' ids]` (SPEC4 R1, R2).
   */
  function fromSlide(shapes, slideW, slideH, slideNo, file) {
    const g = b => ({ x: b.x / EMU, y: b.y / EMU, w: b.w / EMU, h: b.h / EMU });
    const pt = p => [p.x / EMU, p.y / EMU];
    const P_ = id => (id == null || id === '' ? null : 'p' + id);
    const out = { page: { w: slideW / EMU, h: slideH / EMU }, source: { kind: 'pptx', file: file || '', slide: slideNo }, shapes: [], texts: [], lines: [], noise: [] };
    const seen = new Set();
    const unique = uniqueIds(u => seen.has(u));
    const uid = id => { const u = unique(P_(id) || 'p?'); seen.add(u); return u; };
    // icon groups, then the line pieces that meet at a badge (among the shapes no icon group took)
    const icons = iconGroups(shapes, g, slideW, slideH);
    const inIcon = new Map();
    for (const [gid, ig] of icons) for (const s of ig.members) inIcon.set(s, gid);
    const titled = new Map(), titleOf = new Set();   // a zone box -> its title above it, grouped with it
    for (const [box, caps] of icons.titles) { titled.set(box, caps); caps.forEach(c => titleOf.add(c)); }
    const loose = shapes.filter(s => !inIcon.has(s));
    // (a letter and a number, "R1", "S3", "C2", is as often a component's short name: a badge only when the slide
    // lists that mark elsewhere, a legend's sample or a row "R1  Web → App …")
    const markOf = t => String(t || '').trim().replace(/^[(#]|[.)]$/g, '').toLowerCase();
    const listed = (s, m) => shapes.some(o => o !== s && !isLineShape(o) && (markOf(textOfShape(o)) === m
      || (o.paras && o.paras.length ? o.paras.map(p => p.text) : [textOfShape(o)]).some(t => new RegExp(`^\\s*[(#]?${m}[.):]?\\s+\\S`, 'i').test(String(t)))));
    const badges = loose.filter(s => isBadge(s) && (!WEAK_MARK.test(textOfShape(s).trim()) || listed(s, markOf(textOfShape(s)))));
    // component boxes a badge may sit on: icon groups, and drawn shapes or pictures that hold no other (a zone does)
    const boxes = [...[...icons.values()].map(ig => unionAll(ig.members.map(s => s.box))),
      ...loose.filter(s => !isLineShape(s) && !badges.includes(s) && s.box && (s.kind === 'picture' || (s.kind === 'shape' && drawnShape(s)))).map(s => s.box)];
    const comps = boxes.filter(c => !boxes.some(o => o !== c && enclosesBox(c, o) && !enclosesBox(o, c)));
    const { merged, skip } = badgeChains(loose.filter(s => isLineShape(s) && (s.path && s.path.length >= 2 || (s.start && s.end))), badges, comps);
    const done = new Set();
    for (const s of shapes) {
      if (inIcon.has(s)) {
        const gid = inIcon.get(s);
        if (done.has(gid)) continue;
        done.add(gid);
        out.shapes.push(iconShape(icons.get(gid), uid(gid.replace(/^g/, ''))));
        continue;
      }
      if (skip.has(s) || titleOf.has(s)) continue;
      const box = g(s.box);
      const text = titled.has(s) ? titled.get(s).slice().sort((a, b) => a.box.y - b.box.y).map(textOfShape).join('\n').slice(0, MAX_TEXT) : textOfShape(s);
      if (merged.has(s)) {
        for (const chain of merged.get(s)) {
          const pts = chain.flatMap(c => c.pts.map(pt));
          const first = chain[0].l;
          const glueAt = (c, end) => { const fwd = c.pts[0] === (c.l.path && c.l.path.length >= 2 ? c.l.path : [c.l.start, c.l.end])[0]; return P_(end === 0 ? (fwd ? c.l.stCxn : c.l.endCxn) : (fwd ? c.l.endCxn : c.l.stCxn)); };
          out.lines.push({ id: uid(first.id), pts, dashed: chain.some(c => c.l.dashed), color: first.lineColor || null, width: first.lineW || 1,
            arrowStart: chain.some(c => c.headStart), arrowEnd: chain.some(c => c.headEnd), glue: [glueAt(chain[0], 0), glueAt(chain[chain.length - 1], 1)],
            text: chain.map(c => textOfShape(c.l)).filter(Boolean).join(' ').replace(/\n/g, ' ').slice(0, MAX_TEXT), conf: 1,
            joined: chain.slice(1).map(c => P_(c.l.id)), via: chain.filter(c => c.badge).map(c => P_(c.badge.id)) });
        }
        continue;
      }
      if (isLineShape(s)) {
        const path = s.path && s.path.length >= 2 ? s.path : [s.start, s.end].filter(Boolean);
        if (path.length < 2) continue;
        out.lines.push({ id: uid(s.id), pts: path.map(pt), dashed: !!s.dashed, color: s.lineColor || null, width: s.lineW || 1,
          arrowStart: !!s.head, arrowEnd: !!s.tail, glue: [P_(s.stCxn), P_(s.endCxn)], text: text.replace(/\n/g, ' '), conf: 1 });
        continue;
      }
      if (s.kind === 'picture') {
        const name = String(s.descr || s.name || '');
        out.shapes.push({ id: uid(s.id), kind: 'image', x: box.x, y: box.y, w: box.w, h: box.h, dashed: false, filled: false, fill: null, stroke: null, sw: 0,
          icon: DEFAULT_PIC.test(name) ? '' : name.slice(0, 300), text: '', container: false, parent: null, props: {}, conf: 1 });
        continue;
      }
      // A text box filled with paper white and no outline is a label's halo (a connector label drawn over its line):
      // free text on the slide, not a box.
      if (!drawnShape(s)) {
        // text with no fill and no outline (or a halo): free text, one per paragraph line
        if (!text) continue;
        const base = uid(s.id);
        const lines = paraBoxes(s, box);
        lines.forEach((L, i) => {
          const p = L.p;
          out.texts.push(Object.assign({ id: lines.length > 1 ? base + '.' + i : base, text: String(p.text).slice(0, MAX_TEXT), x: L.x, y: L.y, w: L.w, h: L.h, size: L.size,
            bold: p.bold != null ? !!p.bold : !!(s.font && s.font.bold), italic: !!p.italic, color: p.color || null, conf: 1 }, p.parts ? { parts: p.parts } : {}));
        });
        continue;
      }
      out.shapes.push(Object.assign({ id: uid(s.id), kind: PRST_KIND[s.prst] || 'other', x: box.x, y: box.y, w: box.w, h: box.h,
        dashed: !!s.dashed, filled: !!(s.fillDrawn != null ? s.fillDrawn : s.filled), fill: s.fillColor || null, stroke: s.lineColor || null,
        sw: s.lineW || 1, icon: '', text, container: false, parent: null, props: {}, conf: 1 }, badges.includes(s) ? { badge: true } : {}));
    }
    return out;

    // the one shape an icon group stands for: its box the icon and caption together, its kind the icon's, its text the caption
    function iconShape(ig, id) {
      const closed = ig.prims.filter(s => !isLineShape(s));
      const capLines = ig.caps.slice().sort((a, b) => a.box.y - b.box.y || a.box.x - b.box.x).flatMap(s => paraBoxes(s, g(s.box)));
      const box = unionAll(ig.prims.concat(ig.caps).map(s => g(s.box)));   // (lines may end at the icon or at the caption's frame)
      // (an icon drawn only in strokes, a signal or wifi glyph, has no shape to type it by)
      const big = closed.slice().sort((a, b) => b.box.w * b.box.h - a.box.w * a.box.h)[0] || {};
      const iconArea = (() => { const b = unionAll(ig.prims.map(s => g(s.box))); return b.w * b.h; })();
      const pic = closed.find(s => s.kind === 'picture' && g(s.box).w * g(s.box).h >= 0.5 * iconArea);
      const kind = pic ? 'image' : closed.length && personGlyph(closed.filter(s => s.kind !== 'picture'), g) ? 'actor' : PRST_KIND[big.prst] || 'other';
      // the caption: its first line is the name, the rest its description (the rules read the lines as a two-line label)
      const paras = capLines.map(L => L.p).filter(p => String(p.text).trim());
      const text = paras.map(p => String(p.text)).join('\n').slice(0, MAX_TEXT);
      const picName = pic ? String(pic.descr || pic.name || '') : '';
      const icon = pic && !DEFAULT_PIC.test(picName) ? picName.slice(0, 300) : ig.hint;
      return { id, kind, x: box.x, y: box.y, w: box.w, h: box.h, dashed: false, filled: !!(big.fillDrawn != null ? big.fillDrawn : big.filled),
        fill: big.fillColor || null, stroke: big.lineColor || null, sw: big.lineW || 1, icon: ig.captionless ? '' : icon, text: ig.captionless ? '' : text,
        container: false, parent: null, props: {}, conf: 1, group: { name: String(ig.name || '').slice(0, 120), parts: ig.members.length, captionless: !!ig.captionless } };
    }
  }

  // ---------------------------------------------------------------- the skill's model.json

  /** The architecture-to-drawio-dfd skill's model.json, checked and cut to size: {skill}. Throws a message. */
  function fromSkillModel(json) {
    const bad = why => { throw new Error(`This model.json can't be read: ${why}.`); };
    if (!json || typeof json !== 'object' || Array.isArray(json)) bad('it is not an object');
    const src = json.source && typeof json.source === 'object' ? json.source : null;
    if (!src || !Number.isFinite(src.width) || !Number.isFinite(src.height)) bad('source.width and source.height must be numbers');
    const str = (v, n = 300) => (v == null || typeof v === 'object' ? '' : String(v)).slice(0, n);
    const fin = v => (Number.isFinite(v) ? v : null);
    const list = (k, need) => {
      const a = json[k] == null && !need ? [] : json[k];
      if (!Array.isArray(a)) bad(`"${k}" must be a list`);
      if (a.length > 2000) bad(`"${k}" has more than 2,000 items`);
      return a;
    };
    const ids = new Set();
    const id = (v, k) => { if (typeof v !== 'string' || !v || v.length > 200) bad(`every item in "${k}" needs a text id`); return v; };
    const geo = (o, k) => {
      const g = { x: fin(o.x), y: fin(o.y), w: fin(o.w), h: fin(o.h) };
      if (Object.values(g).some(v => v === null)) bad(`every item in "${k}" needs numbers x, y, w and h`);
      return g;
    };
    const bool = v => (v === true || v === false ? v : null);
    const zones = list('zones').map(z => { if (!z || typeof z !== 'object') bad('a zone is not an object'); ids.add(id(z.id, 'zones')); return Object.assign({ id: z.id, label: str(z.label), parent: typeof z.parent === 'string' ? z.parent : null }, geo(z, 'zones')); });
    const elements = list('elements', true).map(e => {
      if (!e || typeof e !== 'object') bad('an element is not an object');
      return Object.assign({ id: id(e.id, 'elements'), label: str(e.label), type: str(e.type, 20), zone: typeof e.zone === 'string' ? e.zone : null }, geo(e, 'elements'), {
        purpose: str(e.purpose, 2000), sensitivity: str(e.sensitivity, 2000), auth: str(e.auth, 2000), trust: str(e.trust, 2000),
        crownJewel: bool(e.crownJewel), ai: bool(e.ai) });
    });
    const flows = list('flows').map(f => {
      if (!f || typeof f !== 'object') bad('a flow is not an object');
      const o = { id: id(f.id, 'flows'), source: str(f.source, 200), target: str(f.target, 200), label: str(f.label), bidirectional: f.bidirectional === true };
      if (f.directionAssumed === true) o.directionAssumed = true;
      return o;
    });
    const notes = (Array.isArray(json.notes) ? json.notes : []).slice(0, 100).map(n => str(n, 1000));
    return { skill: { name: str(json.name, 200), source: { file: str(src.file, 200), width: src.width, height: src.height, kind: str(src.kind, 20) },
      zones, elements, flows, notes } };
  }

  // ---------------------------------------------------------------- the "what was read" view

  const FATE_COLOUR = { element: '#1565C0', zone: '#C62828', grouping: '#6A1B9A', flow: '#2E7D32', bus: '#2E7D32',
    label: '#263238', caption: '#263238', purpose: '#546E7A', 'zone-title': '#C62828', 'flow-label': '#2E7D32' };
  /**
   * The Scene drawn as an SVG wireframe (draw.io, .xml and .pptx only): shapes by kind, icons as grey boxes, texts and
   * lines. No <image>, no foreignObject; text by textContent; every item has a <title> with its text and fate.
   * opts: {document, fates: {sceneId: fate}, highlight: Set|[ids]}.
   */
  function wireframe(scene, opts = {}) {
    const doc = opts.document || global.document;
    if (!doc) throw new Error('wireframe needs a document');
    const NS = 'http://www.w3.org/2000/svg';
    const mk = (name, attrs, parent) => { const n = doc.createElementNS(NS, name); for (const [k, v] of Object.entries(attrs || {})) if (v != null) n.setAttribute(k, String(v)); if (parent) parent.appendChild(n); return n; };
    const fates = opts.fates || {};
    const hi = new Set(opts.highlight || []);
    const overlay = !!opts.overlay;   // drawn over the page itself (a rendered PDF page): outlines only, no texts
    const W = (scene.page && scene.page.w) || 1, H = (scene.page && scene.page.h) || 1;
    const svg = mk('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', role: 'img', 'aria-label': 'What was read from the diagram' });
    const unit = Math.max(W, H) / 1600;
    const defs = mk('defs', {}, svg);
    const marker = mk('marker', { id: 'tmsArrow', viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto-start-reverse' }, defs);
    mk('path', { d: 'M0,0 L10,5 L0,10 z', fill: '#404040' }, marker);
    const title = (n, text, id) => { const t = mk('title', {}, n); t.textContent = [text, fates[id] ? `(${fates[id]})` : ''].filter(Boolean).join(' '); };
    const colour = id => (hi.has(id) ? '#FF6F00' : FATE_COLOUR[fates[id]] || '#78909C');
    const gShapes = mk('g', { 'data-layer': 'shapes' }, svg), gLines = mk('g', { 'data-layer': 'lines' }, svg), gTexts = mk('g', { 'data-layer': 'texts' }, svg);
    for (const s of scene.shapes || []) {
      const common = { 'data-id': s.id, fill: s.kind === 'image' && !overlay ? '#CFD8DC' : 'none', stroke: colour(s.id), 'stroke-width': (hi.has(s.id) ? 3 : 1.2) * unit, 'stroke-dasharray': s.dashed ? `${6 * unit} ${4 * unit}` : null };
      let n;
      if (['ellipse', 'doubleellipse', 'actor'].includes(s.kind)) n = mk('ellipse', Object.assign({ cx: s.x + s.w / 2, cy: s.y + s.h / 2, rx: s.w / 2, ry: s.h / 2 }, common), gShapes);
      else n = mk('rect', Object.assign({ x: s.x, y: s.y, width: s.w, height: s.h, rx: s.kind === 'image' || s.kind === 'roundrect' ? Math.min(s.w, s.h) * 0.15 : s.kind === 'cylinder' ? Math.min(s.w, s.h) * 0.3 : 0 }, common), gShapes);
      title(n, [s.text, s.icon].filter(Boolean).join(' — ') || s.kind, s.id);
      if (s.text && !overlay) {
        const t = mk('text', { x: s.x + s.w / 2, y: s.y + s.h / 2, 'text-anchor': 'middle', 'dominant-baseline': 'middle', 'font-size': 11 * unit, fill: '#263238', 'data-id': s.id }, gTexts);
        t.textContent = String(s.text).split('\n')[0];
      }
    }
    for (const l of scene.lines || []) {
      const n = mk('polyline', { 'data-id': l.id, points: l.pts.map(p => p.join(',')).join(' '), fill: 'none', stroke: colour(l.id), 'stroke-width': (hi.has(l.id) ? 3 : 1.5) * unit,
        'stroke-dasharray': l.dashed ? `${6 * unit} ${4 * unit}` : null, 'marker-end': l.arrowEnd ? 'url(#tmsArrow)' : null, 'marker-start': l.arrowStart ? 'url(#tmsArrow)' : null }, gLines);
      title(n, l.text || 'line', l.id);
    }
    // a picture's ink no item explains (§3.4.1), in magenta
    for (const r of scene.unexplained || []) {
      const n = mk('rect', { 'data-id': r.id, x: r.x, y: r.y, width: r.w, height: r.h, fill: 'none', stroke: '#D500F9', 'stroke-width': 2 * unit, 'stroke-dasharray': `${4 * unit} ${2 * unit}` }, gShapes);
      title(n, 'Drawn in the picture, but not explained by anything read', r.id);
    }
    for (const t of overlay ? [] : scene.texts || []) {
      const n = mk('text', { 'data-id': t.id, x: t.x, y: t.y + t.h * 0.8, 'font-size': Math.max(6 * unit, (t.size || t.h / 1.25)), fill: colour(t.id), 'font-weight': t.bold ? 700 : null }, gTexts);
      n.textContent = t.text;
      title(n, t.text, t.id);
    }
    return svg;
  }

  // ---------------------------------------------------------------- bytes

  const asBytes = b => (b instanceof Uint8Array ? b : ArrayBuffer.isView(b) ? new Uint8Array(b.buffer, b.byteOffset, b.byteLength) : new Uint8Array(b));
  /** FNV-1a 64 of the bytes, as 16 hex digits, then '-' and the size (crypto.subtle is missing on plain-http hosts). */
  function hash(bytes) {
    const b = asBytes(bytes);
    // the 64-bit state as four 16-bit limbs (h0 lowest); prime 0x100000001b3 = 2^40 + 0x1b3
    let h0 = 0x2325, h1 = 0x8422, h2 = 0x9ce4, h3 = 0xcbf2;
    for (let i = 0; i < b.length; i++) {
      h0 ^= b[i];
      let r0 = h0 * 0x1b3, r1 = h1 * 0x1b3, r2 = h2 * 0x1b3, r3 = h3 * 0x1b3;
      r2 += (h0 << 8) & 0xffff;
      r3 += (h0 >>> 8) + ((h1 & 0xff) << 8);
      r1 += r0 >>> 16; h0 = r0 & 0xffff;
      r2 += r1 >>> 16; h1 = r1 & 0xffff;
      r3 += r2 >>> 16; h2 = r2 & 0xffff;
      h3 = r3 & 0xffff;
    }
    const hex = v => v.toString(16).padStart(4, '0');
    return hex(h3) + hex(h2) + hex(h1) + hex(h0) + '-' + b.length;
  }

  /** A picture's size from its header, without decoding it: {w, h, type} or null when the header isn't recognised. */
  function dims(bytes) {
    const b = asBytes(bytes);
    const n = b.length;
    const be16 = i => (b[i] << 8) | b[i + 1], le16 = i => b[i] | (b[i + 1] << 8), le24 = i => b[i] | (b[i + 1] << 8) | (b[i + 2] << 16);
    const be32 = i => ((b[i] << 24) >>> 0) + (b[i + 1] << 16) + (b[i + 2] << 8) + b[i + 3];
    const ascii = (i, k) => String.fromCharCode(...b.subarray(i, i + k));
    const ok = (w, h, type) => (w > 0 && h > 0 ? { w, h, type } : null);
    if (n >= 24 && b[0] === 0x89 && ascii(1, 3) === 'PNG' && b[4] === 0x0d && b[5] === 0x0a && ascii(12, 4) === 'IHDR') return ok(be32(16), be32(20), 'png');
    if (n >= 10 && (ascii(0, 6) === 'GIF87a' || ascii(0, 6) === 'GIF89a')) {
      // The size a browser decodes is not always the logical screen's (bytes 6-9): Chromium takes the first frame's
      // size for a GIF87a, and when the first frame is larger than the screen. So the first image descriptor is read
      // too, and the size it would decode is given; null when the descriptor isn't in these bytes.
      let w = le16(6), h = le16(8);
      let i = 13;
      if (b[10] & 0x80) i += 3 * (1 << ((b[10] & 7) + 1));   // the global colour table
      while (i < n) {
        if (b[i] === 0x2c) {   // the first image descriptor: left, top, width, height
          if (i + 9 > n) return null;
          const fw = le16(i + 5), fh = le16(i + 7);
          if (ascii(0, 6) === 'GIF87a' || fw > w || fh > h) { w = fw; h = fh; }
          return ok(w, h, 'gif');
        }
        if (b[i] !== 0x21 || i + 2 >= n) return null;   // only extensions come before it
        i += 2;   // the introducer and label, then sub-blocks up to an empty one
        while (i < n && b[i] !== 0) i += b[i] + 1;
        i++;
      }
      return null;
    }
    if (n >= 4 && b[0] === 0xff && b[1] === 0xd8) {
      let i = 2;
      while (i + 3 < n) {
        if (b[i] !== 0xff) return null;
        let m = b[i + 1];
        while (m === 0xff && i + 2 < n) { i++; m = b[i + 1]; }   // fill bytes
        if (m === 0xd8 || m === 0x01 || (m >= 0xd0 && m <= 0xd7)) { i += 2; continue; }
        if (m === 0xd9 || m === 0xda) return null;   // end, or the scan, before a frame header
        if (i + 3 >= n) return null;
        const len = be16(i + 2);
        if (len < 2) return null;
        if ((m >= 0xc0 && m <= 0xc3) || (m >= 0xc5 && m <= 0xc7) || (m >= 0xc9 && m <= 0xcb) || (m >= 0xcd && m <= 0xcf)) {
          if (i + 8 >= n) return null;
          return ok(be16(i + 7), be16(i + 5), 'jpeg');
        }
        i += 2 + len;
      }
      return null;
    }
    if (n >= 16 && ascii(0, 4) === 'RIFF' && ascii(8, 4) === 'WEBP') {
      const chunk = ascii(12, 4);
      if (chunk === 'VP8 ' && n >= 30 && b[23] === 0x9d && b[24] === 0x01 && b[25] === 0x2a) return ok(le16(26) & 0x3fff, le16(28) & 0x3fff, 'webp');
      if (chunk === 'VP8L' && n >= 25 && b[20] === 0x2f) {
        const w = 1 + (b[21] | ((b[22] & 0x3f) << 8));
        const h = 1 + ((b[22] >> 6) | (b[23] << 2) | ((b[24] & 0x0f) << 10));
        return ok(w, h, 'webp');
      }
      if (chunk === 'VP8X' && n >= 30) return ok(1 + le24(24), 1 + le24(27), 'webp');
      return null;
    }
    return null;
  }

  const api = { KINDS, fromDrawioCells, fromSlide, fromSkillModel, wireframe, kindOf, lines,
    segDist, polyDist, boxPolyDist, segBox, rayHit, bboxOf, union, boxDist, hash, dims, EMU };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.TMScene = Object.freeze(api);
})(typeof globalThis !== 'undefined' ? globalThis : this);
