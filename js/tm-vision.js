/*
 * tm-vision.js — a picture of a diagram read in the browser: its text with Tesseract.js, its boxes, lines and
 * arrowheads with OpenCV.js (SPEC2 §3.7). Global `TMVision`.
 *
 *   read(blob, {signal, onStage, name}) → Scene (§2.1) in the picture's own pixels, source.kind 'raster'
 *     1. the size from the header, without decoding: an unknown header or more than 40 MP is refused, said plainly
 *     2. the reader's files fetched with real progress (first time only: the server lets the browser keep them)
 *     3. the vision worker (js/tm-vision-worker.js) decodes the picture at the work size and answers with a PNG of it;
 *        it then loads OpenCV while Tesseract reads the text here (in Tesseract's own worker)
 *     4. the worker finds the shapes, lines, arrowheads, icons and stars, and the ink nothing explains
 *     5. a node box the reading found no word in is read again on its own (a label on a tinted fill)
 *     6. the words become texts, everything is put back in the picture's pixels; both workers are ended
 *   toScene(words, det, src, work, file) → Scene   (pure: the OCR words and the worker's answer, as the tests use it)
 *   files(simd)                          → the URLs the reader needs (for the prefetch)
 *   stop()                               → end any reading under way (the page's Cancel and pagehide)
 *
 * Nothing leaves the browser: every file is the app's own, under js/vendor/, and the picture goes to no server. Text
 * read from the picture is data: it is only ever placed as text in the Scene. Timeouts are counted after the download:
 * OCR start 30 s, OCR 90 s, OpenCV start 30 s (in the worker), detection 60 s; a download fails only when nothing has
 * come for 30 s.
 */
(function (global) {
  'use strict';

  const MAX_MP = 40;
  const SHOW_LOAD_AFTER = 400;   // ms: on localhost or a warm cache the download stage is not shown
  const T_OCR_INIT = 30000, T_OCR = 90000, T_DECODE = 30000, T_DETECT = 60000 + 30000;   // detect waits ≤ 30 s for OpenCV
  const T_REREAD = 10000;   // all the second readings of empty boxes together
  const plain = msg => { const e = new Error(msg); e.plain = true; return e; };
  const aborted = () => { const e = new Error('Reading cancelled.'); e.name = 'AbortError'; return e; };
  const now = () => (global.performance ? global.performance.now() : Date.now());
  // WebAssembly SIMD: the prototype's v128 probe
  const SIMD = (() => {
    try { return WebAssembly.validate(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123, 3, 2, 1, 0, 10, 10, 1, 8, 0, 65, 0, 253, 15, 253, 98, 11])); } catch (_) { return false; }
  })();

  const L = () => {
    const l = global.TMLoad;
    if (!l) throw new Error('the loader (TMLoad) is missing');
    return l;
  };
  function files(simd = SIMD) {
    const l = L();
    return l.tesseract(simd).files.concat([l.abs('js/vendor/opencv-4.12.0/opencv.js'), l.abs('js/tm-vision-worker.js')]);
  }

  // ---------------------------------------------------------------- the readings under way (to end them on Cancel)

  const live = new Set();
  function stop() { for (const end of [...live]) end(); }

  /** What failed, as an Error: Tesseract rejects a failed job with its worker's message, a plain string. */
  const asError = e => (e instanceof Error ? e : new Error(`the text reader failed: ${String(e && e.message || e || 'no reason given').slice(0, 300)}`));

  /** A promise that also fails on abort and after ms (then `onFail` ends what it waits on). */
  function guard(p, { ms, what, signal, onFail }) {
    return new Promise((resolve, reject) => {
      let done = false;
      const finish = (fn, v) => { if (done) return; done = true; clearTimeout(timer); if (signal) signal.removeEventListener('abort', onAbort); fn(v); };
      const fail = e => { try { if (onFail) onFail(); } catch (_) { /* ended already */ } finish(reject, e); };
      const onAbort = () => fail(aborted());
      const timer = ms ? setTimeout(() => fail(Object.assign(new Error(`Reading the picture took too long (${what}).`), { timeout: true })), ms) : 0;
      if (signal) { if (signal.aborted) { onAbort(); return; } signal.addEventListener('abort', onAbort); }
      p.then(v => finish(resolve, v), e => fail(asError(e)));
    });
  }

  /** One request to the vision worker. */
  function ask(w, msg, transfer) {
    return new Promise((resolve, reject) => {
      const id = Math.random().toString(36).slice(2);
      const on = ev => {
        const d = ev.data || {};
        if (d.id !== id) return;
        w.removeEventListener('message', on);
        if (d.ok) resolve(d.result); else reject(new Error(d.error || 'the picture reader failed'));
      };
      w.addEventListener('message', on);
      w.addEventListener('error', e => { w.removeEventListener('message', on); reject(new Error(`the picture reader stopped${e && e.message ? `: ${e.message}` : ''}`)); }, { once: true });
      w.postMessage(Object.assign({ id }, msg), transfer || []);
    });
  }

  const MB = n => (n / 1048576).toFixed(1);

  // ---------------------------------------------------------------- read

  async function read(blob, opts = {}) {
    const { signal, onStage = () => {}, name = 'picture' } = opts;
    const simd = opts.simd === undefined ? SIMD : !!opts.simd;
    const T = {};
    let t0 = now();
    const lap = k => { const n = now(); T[k] = Math.round(n - t0); t0 = n; };
    if (signal && signal.aborted) throw aborted();
    // 1. the size, from the header
    let d = global.TMScene.dims(new Uint8Array(await blob.slice(0, 65536).arrayBuffer()));
    if (!d && blob.size > 65536) d = global.TMScene.dims(new Uint8Array(await blob.slice(0, 4 * 1048576).arrayBuffer()));   // a JPEG with a large header
    if (!d) throw plain('This picture can’t be read: it isn’t a PNG, JPEG, GIF or WebP.');
    const mp = d.w * d.h / 1e6;
    if (mp > MAX_MP) throw plain(`This picture is ${Math.round(mp)} MP; the limit is ${MAX_MP} MP. Export it at a smaller size.`);
    // 2. the files, fetched with progress (shown only when it takes a while)
    const l = L();
    const list = files(simd);
    let shown = false, last = null, lastAt = 0;
    const show = () => {
      if (!last) return;
      shown = true;
      const total = Math.max(last.total, last.loaded);
      onStage('load', `Loading the picture reader: ${MB(last.loaded)} of ${total ? MB(total) : '?'} MB (first time only; cached after)…`, { loaded: last.loaded, total });
    };
    const showTimer = setTimeout(show, SHOW_LOAD_AFTER);
    let fetched;
    try {
      fetched = await l.prefetch(list, { signal, onProgress: p => { last = p; if (shown && now() - lastAt > 100) { lastAt = now(); show(); } } });
    } catch (e) {
      if (e.name === 'AbortError' || (signal && signal.aborted)) throw aborted();
      throw Object.assign(new Error(`The picture reader isn’t in this browser yet and couldn’t be downloaded (${e.message}).`), { loader: true, stalled: /nothing arrived/.test(e.message) });
    } finally { clearTimeout(showTimer); }
    if (shown && last) onStage('load', `Loading the picture reader: ${MB(last.loaded)} of ${MB(Math.max(last.total, last.loaded))} MB (first time only; cached after)…`, { loaded: last.total, total: last.total });
    lap('load');
    // 3. decode in the vision worker
    onStage('decode', 'Preparing the picture…');
    let vw = null, ocr = null, tw = null;
    const end = () => {
      if (vw) { try { vw.terminate(); } catch (_) { /* gone */ } vw = null; }
      if (ocr) { const o = ocr; ocr = null; try { o.terminate(); } catch (_) { /* gone */ } }
      if (tw) { try { tw.terminate(); } catch (_) { /* gone */ } tw = null; }   // Tesseract's own worker, started or not
    };
    live.add(end);
    try {
      vw = l.startWorker(l.abs('js/tm-vision-worker.js'), { name: 'tm-vision' });
      const dec = await guard(ask(vw, { cmd: 'decode', blob, maxPx: MAX_MP * 1e6 }), { ms: T_DECODE, what: 'preparing the picture', signal, onFail: end });
      lap('decode');
      // 4. OCR here (Tesseract's worker), while the vision worker loads OpenCV
      onStage('ocr', 'Reading the text in the picture… 0 %', { ocr: 0 });
      await guard(l.loadScript('tesseract'), { ms: T_OCR_INIT, what: 'starting the text reader', signal, onFail: end });
      const Tess = global.Tesseract;
      const t = l.tesseract(simd);
      let pct = -1;
      const logger = m => {
        if (!m || m.status !== 'recognizing text') return;
        const p = Math.round((m.progress || 0) * 100);
        if (p !== pct && (p - pct >= 5 || p === 100)) { pct = p; onStage('ocr', `Reading the text in the picture… ${p} %`, { ocr: p }); }
      };
      // Tesseract reports a failed job to errorHandler (without one it throws it, uncaught, on the page), and its
      // createWorker settles only when the failure is in its first step: a language file that fails to load (a 401
      // after the session ended, a 404) leaves it waiting for ever. So a failure before the worker is ready fails the
      // start here, and the Worker Tesseract creates (synchronously, inside createWorker) is kept to be ended with the
      // read even when createWorker never hands it over.
      let startFailed;
      const failed = new Promise((_, reject) => { startFailed = reject; });
      failed.catch(() => {});
      const errorHandler = e => { if (!ocr) startFailed(asError(e)); };
      const W = global.Worker;
      let made;
      try {
        global.Worker = function Worker(url, o) { const w = new W(url, o); if (!tw) tw = w; return w; };
        global.Worker.prototype = W.prototype;
        made = Tess.createWorker('eng', Tess.OEM.LSTM_ONLY, Object.assign({}, t.options, { logger, errorHandler }));
      } finally { global.Worker = W; }
      made.then(w => { if (!live.has(end)) { try { w.terminate(); } catch (_) { /* gone */ } } else ocr = w; }, () => {});
      ocr = await guard(Promise.race([made, failed]), { ms: T_OCR_INIT, what: 'starting the text reader', signal, onFail: end });
      await guard(ocr.setParameters({ tessedit_pageseg_mode: '11', preserve_interword_spaces: '1', user_defined_dpi: '150', debug_file: '/dev/null' }), { ms: T_OCR_INIT, what: 'starting the text reader', signal, onFail: end });
      lap('ocrInit');
      const { data } = await guard(ocr.recognize(dec.png, {}, { blocks: true, text: true }), { ms: T_OCR, what: 'reading the text', signal, onFail: end });
      lap('ocr');
      const words = wordsOf(data);
      // a "word" a large part of the picture high or wide is the layout gone wrong (a grid or a shaded page taken for
      // one glyph), never text: kept as noise, and neither text nor a mark for the shape finder
      for (const w of words) if (w.bbox.y1 - w.bbox.y0 > 0.12 * dec.work.h || w.bbox.x1 - w.bbox.x0 > 0.6 * dec.work.w) w.junk = true;
      // almost no text read (a picture the page reader cannot lay out): its boxes are read one by one below, on the
      // picture with each fill, shade and texture taken away
      const few = textWords(words).length < 3;
      // 5. detect in the vision worker
      onStage('cv', 'Finding boxes, lines and arrowheads…');
      const started = now();
      const tick = setInterval(() => {
        const s = Math.round((now() - started) / 1000);
        if (s >= 5) onStage('cv', `Finding boxes, lines and arrowheads… ${s} s`);
      }, 1000);
      let det;
      try {
        det = await guard(ask(vw, { cmd: 'detect', ...detectInput(words) }), { ms: T_DETECT, what: 'finding the shapes', signal, onFail: end });
      } finally { clearInterval(tick); }
      lap('detect');
      // 6. a box with nothing read inside it (a label on a tinted fill the sparse reading passed over) is read again,
      //    on its own, as one block of text
      const empty = emptyBoxes(det, words, { few });
      let flat = null;
      if (empty.length) {
        onStage('cv', 'Reading the text inside the boxes…');
        await guard(ocr.setParameters({ tessedit_pageseg_mode: '6' }), { ms: T_OCR_INIT, what: 'reading the text', signal, onFail: end });
        let line = words.reduce((m, w) => Math.max(m, w.line || 0), 0);
        const until = now() + T_REREAD;
        for (const r of empty) {
          if (now() > until) break;
          let got = [];
          // the picture as it is first; then (or at once, when the page reading failed) the picture flattened: each
          // pixel against the lightest near it, so a gradient fill, a shade or a heavy border is not taken for ink
          if (!few) {
            const { data: dd } = await guard(ocr.recognize(dec.png, { rectangle: r }, { blocks: true, text: false }), { ms: T_REREAD, what: 'reading the text', signal, onFail: end });
            got = wordsOf(dd).filter(w => w.conf >= 60);
          }
          if (!got.length && vw) {
            if (!flat) flat = (await guard(ask(vw, { cmd: 'flat' }), { ms: T_REREAD, what: 'reading the text', signal, onFail: end })).png;
            const { data: dd } = await guard(ocr.recognize(flat, { rectangle: r }, { blocks: true, text: false }), { ms: T_REREAD, what: 'reading the text', signal, onFail: end });
            got = wordsOf(dd).filter(w => w.conf >= 60);
          }
          if (r.sure) got = got.filter(w => w.conf >= 85 && (w.text.match(/[A-Za-z]/g) || []).length >= 3);
          const base = line;
          for (const w of got) { w.line += base; w.reread = r.shape; line = Math.max(line, w.line); words.push(w); }
        }
      }
      lap('reread');
      end();
      // the page is the picture as decoded (as the browser shows it): a JPEG's EXIF orientation turns it, and the header
      // gives the size before the turn
      const scene = toScene(words, det, dec.src && dec.src.w ? { w: dec.src.w, h: dec.src.h } : { w: d.w, h: d.h }, dec.work, name);
      scene.source.timings = Object.assign(T, { cv: det.timings }, { bytes: fetched.bytes });
      scene.source.simd = simd;
      scene.source.stroke = det.stroke ? +(det.stroke / dec.work.scale).toFixed(2) : null;
      scene.source.u = det.u;
      scene.source.counts = det.counts;
      if (dec.paper && (dec.paper.inverted || dec.paper.faint)) scene.source.paper = { inverted: !!dec.paper.inverted, texture: !!dec.paper.faint };
      return scene;
    } finally {
      end();
      live.delete(end);
    }
  }

  /**
   * The node boxes (box, rounded box, data store; not a container) the first reading found no word in, as Tesseract
   * rectangles inside their outline (below a data store's lid), at most 16, the largest first.
   */
  function emptyBoxes(det, words, { few = false } = {}) {
    const u = det.u || 1, ui = 48 * u;
    const real = w => isText(w) && (w.text.match(/[A-Za-z0-9]/g) || []).length >= 2;
    const tw = words.filter(w => !w.junk && (!few || real(w)));   // (after a failed reading, only real words say a box is read)
    const mh = few || !tw.length ? 12 * u : medianH(tw);
    const cx = w => (w.bbox.x0 + w.bbox.x1) / 2, cy = w => (w.bbox.y0 + w.bbox.y1) / 2;
    const out = [];
    // a colour tile shaped like a box (wider than tall by half again, two icons wide) may be a filled box: read too
    // (or one at least 1.8 icons across both ways: a filled shape, a hand-drawn store)
    const boxLike = b => b.kind === 'image' && ((b.w >= 1.5 * b.h && b.w >= 2 * ui) || Math.min(b.w, b.h) >= 1.8 * ui) && b.h >= 2 * mh;
    for (const b of det.shapes) {
      if (!(['rect', 'roundrect', 'cylinder'].includes(b.kind) || boxLike(b)) || b.w * b.h > 16 * ui * ui || Math.min(b.w, b.h) < 2 * mh || b.w > 8 * ui) continue;
      // (a box holding another shape is a container, read through its title)
      if (det.shapes.some(o => o !== b && o.x >= b.x && o.y >= b.y && o.x + o.w <= b.x + b.w && o.y + o.h <= b.y + b.h && o.kind !== 'star')) continue;
      // (a tile counts as read only when a real word was read in it: a pictogram's strokes are often read as marks)
      if (tw.some(w => (b.kind !== 'image' || real(w)) && cx(w) >= b.x && cx(w) <= b.x + b.w && cy(w) >= b.y && cy(w) <= b.y + b.h)) continue;
      const top = b.kind === 'cylinder' ? b.y + 0.25 * b.h : b.y + 3 * u, g = 3 * u;
      const r = { left: Math.round(b.x + g), top: Math.round(top), width: Math.round(b.w - 2 * g), height: Math.round(b.y + b.h - g - top) };
      // (a squarish tile is more often an icon: only a sure word of three letters or more names it, below)
      if (r.width >= 2 * mh && r.height >= mh) out.push(Object.defineProperties(r, { shape: { value: b.id, enumerable: false }, sure: { value: b.kind === 'image' && b.w < 1.5 * b.h, enumerable: false } }));
    }
    return out.sort((a, b) => b.width * b.height - a.width * a.height).slice(0, few ? 32 : 16);
  }

  // ---------------------------------------------------------------- words → texts, the worker's answer → Scene

  /** Tesseract's blocks → words with their line number. */
  function wordsOf(data) {
    const out = [];
    let li = 0;
    for (const b of (data && data.blocks) || []) for (const p of b.paragraphs || []) for (const l of p.lines || []) {
      li++;
      for (const w of l.words || []) if (w.text && w.text.trim()) out.push({ text: w.text, conf: Math.round(w.confidence), bbox: w.bbox, line: li });
    }
    return out;
  }
  // (a lone small letter is a piece of a dashed corner, not a label)
  const isText = w => { if (w.junk) return false; const n = (w.text.match(/[A-Za-z0-9]/g) || []).length; return w.conf >= 40 && (n >= 2 || (n === 1 && w.conf >= 80 && !/^[a-z]$/.test(w.text))) && n / w.text.length >= 0.5; };
  const STAR_TOKEN = /^[*✱☆★k%]$/;
  const MARK = /^\/$/, CAPS = /^[A-Z0-9]{2,6}$/;
  const medianH = words => { const hs = words.filter(w => !w.junk).map(w => w.bbox.y1 - w.bbox.y0).sort((a, b) => a - b); return hs[hs.length >> 1] || 1; };
  /**
   * The words taken as text: a "word" taller than 2.5 × the median is ink (it would mask whole connectors), and one
   * lower than 0.4 × the median is a dashed side read as letters.
   */
  const sized = (w, mh) => w.bbox.y1 - w.bbox.y0 <= 2.5 * mh && w.bbox.y1 - w.bbox.y0 >= 0.4 * mh;
  // a word read with high confidence whose box ran on into a line through it (a caption a connector crosses) is still
  // text for the reading; for the shape finder it is only a mark (its box would hide the connector)
  const tallSure = (w, mh) => isText(w) && w.conf >= 60 && w.bbox.y1 - w.bbox.y0 > 2.5 * mh && w.bbox.y1 - w.bbox.y0 <= 4 * mh;
  function textWords(words) {
    const mh = medianH(words);
    return words.filter(w => isText(w) && sized(w, mh));
  }

  /** What the vision worker is given: the words taken as text, and the other words' boxes (text-like ink). */
  function detectInput(words) {
    const mh = medianH(words), text = new Set(textWords(words));
    return { words: [...text].map(w => ({ text: w.text, bbox: w.bbox })),
      opts: { marks: words.filter(w => !text.has(w) && !w.junk && (w.bbox.y1 - w.bbox.y0 <= 2.5 * mh || tallSure(w, mh))).map(w => ({ text: w.text, bbox: w.bbox })) } };
  }

  function toScene(words, det, src, work, file) {
    const s = work.scale || 1;
    const S = v => v / s;
    const box = o => ({ x: S(o.x), y: S(o.y), w: S(o.w), h: S(o.h) });
    const out = { page: { w: src.w, h: src.h }, source: { kind: 'raster', file, work: { w: work.w, h: work.h, scale: s } }, shapes: [], texts: [], lines: [], noise: [] };
    let no = 0;
    const oid = () => 'o' + (++no);
    // texts: words grouped by Tesseract line, split where the gap exceeds 1.2 × the line height
    const mh = medianH(words);
    const textLike = w => (isText(w) && sized(w, mh)) || tallSure(w, mh);
    const byLine = new Map();
    for (const w of words) { if (!byLine.has(w.line)) byLine.set(w.line, []); byLine.get(w.line).push(w); }
    for (const ws of byLine.values()) {
      ws.sort((a, b) => a.bbox.x0 - b.bbox.x0);
      // a slash between two words of a name ("WAF / CDN") is part of it; and a capitalised word the reader
      // was unsure of ("API", "ISO") is taken next to a word it was sure of
      const between = i => i > 0 && i < ws.length - 1 && textLike(ws[i - 1]) && textLike(ws[i + 1]);
      const next = (i, j) => j >= 0 && j < ws.length && textLike(ws[j]) && ws[j].conf >= 80 && Math.max(ws[j].bbox.x0 - ws[i].bbox.x1, ws[i].bbox.x0 - ws[j].bbox.x1) <= 1.2 * (ws[i].bbox.y1 - ws[i].bbox.y0);
      const kept = ws.filter((w, i) => textLike(w) || (STAR_TOKEN.test(w.text) && i > 0 && textLike(ws[i - 1]))
        || (MARK.test(w.text) && w.conf >= 60 && w.bbox.x1 - w.bbox.x0 <= 0.8 * (w.bbox.y1 - w.bbox.y0) && between(i))
        || (CAPS.test(w.text) && w.conf >= 25 && w.bbox.y1 - w.bbox.y0 <= 2.5 * mh && (next(i, i - 1) || next(i, i + 1))));
      for (const w of ws) {
        if (!kept.includes(w)) out.noise.push({ id: oid(), what: 'ocr-word', x: S(w.bbox.x0), y: S(w.bbox.y0), w: S(w.bbox.x1 - w.bbox.x0), h: S(w.bbox.y1 - w.bbox.y0), text: String(w.text).slice(0, 200), conf: w.conf / 100 });
      }
      let run = [];
      const flush = () => {
        if (!run.length) return;
        const x0 = Math.min(...run.map(w => w.bbox.x0)), y0 = Math.min(...run.map(w => w.bbox.y0)), x1 = Math.max(...run.map(w => w.bbox.x1)), y1 = Math.max(...run.map(w => w.bbox.y1));
        const conf = run.reduce((a, w) => a + w.conf, 0) / run.length / 100;
        out.texts.push({ id: oid(), text: run.map(w => w.text).join(' ').slice(0, 300), x: S(x0), y: S(y0), w: S(x1 - x0), h: S(y1 - y0), size: S((y1 - y0) / 0.95), bold: false, italic: false, color: null,
          conf: +conf.toFixed(2), words: run.map(w => ({ text: w.text, conf: w.conf, x: S(w.bbox.x0), y: S(w.bbox.y0), w: S(w.bbox.x1 - w.bbox.x0), h: S(w.bbox.y1 - w.bbox.y0) })) });
        run = [];
      };
      const lh = Math.max(...kept.map(w => w.bbox.y1 - w.bbox.y0), 1);
      for (const w of kept) {
        if (run.length && w.bbox.x0 - run[run.length - 1].bbox.x1 > 1.2 * lh) flush();
        run.push(w);
      }
      flush();
    }
    // a colour tile whose label was read inside it on its own (the second reading) is a filled box, not an icon
    const labelled = new Set(words.filter(w => w.reread && isText(w)).map(w => w.reread));
    for (const sh of det.shapes) {
      const o = Object.assign({}, sh, box(sh));
      if (sh.kind === 'image' && labelled.has(sh.id)) Object.assign(o, { kind: 'roundrect', icon: '', filled: true });
      out.shapes.push(o);
    }
    for (const l of det.lines) out.lines.push(Object.assign({}, l, { pts: l.pts.map(p => [S(p[0]), S(p[1])]) }));
    for (const n of det.noise) out.noise.push(Object.assign({}, n, box(n)));
    out.unexplained = (det.unexplained || []).map((r, i) => Object.assign({ id: 'u' + (i + 1), ink: r.ink }, box(r)));
    out.inkCoverage = det.inkCoverage == null ? null : det.inkCoverage;
    return out;
  }

  global.TMVision = Object.freeze({ read, toScene, files, stop, wordsOf, textWords, detectInput, emptyBoxes, SIMD, MAX_MP });
})(globalThis);
