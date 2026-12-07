/*
 * threatmodel.js — the Threat Modeling tab: upload a diagram, check its decomposition (CSA §3.2), run
 * STRIDE-LM through the threat profile built on the Hunt Planning tab (§3.3), and download the register and the DFD.
 *
 * As soon as a decomposition is read, the DFD check (js/tm-dfdcheck.js, the architecture-to-drawio-dfd skill's method)
 * puts each element in the zone its position is drawn in and redraws the layout in CSA notation, and lists what is
 * left for the user to look at; it is checked again as the user edits.
 *
 * Reads the signed-in user's Hunt Planning profile from their browser namespace and the MITRE data in AttackDB.
 * Claude is used only when the server says it has an API key (api/tm/status) and the user asks for it: to
 * read a picture of a diagram, to write the threat events in more detail, and to review the threat model (its
 * proposals change nothing until the analyst accepts them, and then go through TMEngine). Everything else runs in
 * this browser. The decomposition being worked on is kept in this browser for the user who made it.
 */
(function () {
  'use strict';

  const SIM_KEY = window.HuntVisionStorage.key('threatsim.sim.v1');
  const TM_KEY_OLD = 'threatsim.tm.v1';           // before decompositions were kept per user
  const CLAUDE_KEY_OLD = 'threatsim.tm.claude';   // before the answer to "Have Claude write…" was kept per user
  const JOB_KEY = 'threatsim.tm.job';             // sessionStorage: the Claude job this tab is waiting for
  const RUN_DB = 'threatsim-tm';                  // IndexedDB: each user's last run, kept in this browser
  const EXAMPLE = 'examples/sovereign-ai-architecture.drawio';
  /** The review-list tiers whose open items are readings to check (step 3): the reading's questions and beta's checks. */
  const TO_CHECK = ['model', 'beta'];
  // Libraries loaded only when needed. Tesseract is a <script> (global Tesseract); pdf.js is an ES module (import()).
  // OpenCV is never loaded on the page: the picture worker loads it. Versioned folders are cached for good (server.py).
  const VENDOR = {
    excel: 'js/vendor/exceljs.min.js', pptx: 'js/vendor/pptxgen.bundle.js',
    tesseract: 'js/vendor/tesseract-7.0.0/tesseract.min.js',
    pdf: 'js/vendor/pdfjs-6.5.438/pdf.min.js',
  };
  // What Claude takes in one picture: 2576 px on the long edge and 3.75 megapixels. Larger pictures are made
  // smaller here, so the positions Claude reads are in the size the page tells it.
  const MAX_IMAGE_EDGE = 2576;
  const MAX_IMAGE_PIXELS = 3750000;
  const MAX_IMAGE_BYTES = 3.5 * 1024 * 1024;
  const JOB_WAIT = 20 * 60 * 1000;                // the longest the page waits for a Claude job
  const STOP_WAIT = 15 * 1000;                    // after Cancel, how long to wait for what the job has done
  // The most one enrichment request may hold (the server refuses more). The server's own figures, which
  // api/tm/status gives, take precedence; these are its defaults.
  const ENRICH_LIMITS = { events: 400, sequences: 50, lenses: 30, software: 100, campaigns: 50, techniques: 30, steps: 12,
    path: 30, flows: 40, context: 12, text: 2000, bytes: 2 * 1024 * 1024 };
  // The most one review request may hold (api/tm/status's reviewLimits take precedence).
  const REVIEW_LIMITS = { rows: 1000, elements: 200, flows: 600, omitted: 1400, catalogue: 1200, stp: 30, lenses: 30, techniques: 12,
    context: 12, text: 2000, bytes: 2 * 1024 * 1024 };
  const KINDS = { groups: 'Group', software: 'Software', campaigns: 'Campaign', caseStudies: 'Case study', entities: 'Entity', atlasSoftware: 'Software' };
  const FLAG = [['', 'Work it out'], ['yes', 'Yes'], ['no', 'No']];
  const STALE = 'The decomposition has changed since the last run. Run the model again to update the results and downloads.';
  // what reading a picture with Claude sends, where the analyst decides whether to ask for it
  const CLAUDE_SENDS = 'the picture, enlarged parts of it and Claude’s reading drawn over it are sent to Anthropic’s API';
  const CLAUDE_NOTE = 'Claude is available on this server when you ask for it: reading a picture of a diagram sends the picture, '
    + 'enlarged parts of it and Claude\'s reading drawn over it to Anthropic\'s API; having it write the threat events in more detail sends element names, their context and the '
    + 'draft register; and having it review the threat model sends the decomposition, the Sectorial Threat Profile and the '
    + 'draft register. Its review only proposes: nothing changes until you accept it.';

  const $ = sel => document.querySelector(sel);
  const USER = (window.Auth && window.Auth.user()) || '';
  const TM_KEY = USER ? `${TM_KEY_OLD}:${USER}` : '';   // the decomposition being worked on (not the picture)
  // this user's answer to "Have Claude write…" in this browser, 'on' or 'off': another user of the browser has their own
  const CLAUDE_KEY = USER ? `${CLAUDE_KEY_OLD}:${USER}` : '';
  // this user's Sectorial Threat Profile (the text written on the page) and the shorter-register choice ('on' or 'off')
  const STP_KEY = USER ? `threatsim.tm.stp:${USER}` : '';
  const SHORT_KEY = USER ? `threatsim.tm.short:${USER}` : '';
  // this user's answer to "Have Claude review the threat model", 'on' or 'off'
  const REVIEW_KEY = USER ? `threatsim.tm.review:${USER}` : '';
  const state = {
    models: {}, metas: [], loaded: false, dataError: '',
    selection: null, opts: { viaSoftware: true, viaCampaigns: true },
    stp: '',            // the Sectorial Threat Profile written on the page, one threat per line
    shorter: false,     // the shorter register: today's per-element cap, one lens per category
    claude: { available: false, model: '', limits: null, reviewLimits: null },
    model: null,
    gen: '',            // which decomposition this is: new when one is loaded or started, the same through its edits
    saved: { gen: '', rev: 0 },   // the copy kept in this browser that this tab last saved or took up
    // a picture just uploaded, waiting to be read by Claude or by hand; or (source: true) the picture the decomposition
    // was read from in this browser, kept for the optional Claude reading (§7) until the next upload
    image: null,
    modelImage: null,   // the picture the decomposition was made from, shown beside the editor
    result: null, stale: false, busy: false, running: false, tab: 'events',
    // the CISA KEV index the attack-sequence steps cite their catalogue examples from ({ key: the MITRE data it was
    // built against, index: AttackSurface's KEV index, or null when the CTID KEV mapping isn't pulled in this browser})
    kev: null,
    marks: { events: new Map(), sequences: new Map() },   // what Claude wrote in the results: 'all' of it, or 'part'
    // Claude's review of the last run: the draft it reviewed (base, baseMarks), its proposals and notes, the analyst's
    // decisions (id -> 'accepted' | 'rejected'), and the catalogue it was given; null when the run wasn't reviewed
    review: null,
    lastRun: null,      // what the last run was made from (gen, snapshot, profile, data, text, kind), to keep it again
    rev: 0,             // counts the changes the results depend on: the decomposition, its name, the profile
    undo: [],           // the decomposition before each of the last changes that can be undone, the latest last
    open: {},           // editor section -> open (remembered across re-renders)
    // the DFD check: read, the decomposition as it was read, kept while its fixes can be undone; fixes, the fixes made
    // to it then; result, the last check of the decomposition as it stands
    dfd: { read: null, fixes: [], result: null },
    // the reconstruction (tm-reconstruct.js): its record (kept with the decomposition), and in memory only: what was read
    // (the Scene), each scene item's fate, the .drawio last written and read back, the file uploaded and the page chosen
    recon: null, original: null, fates: null, drawio: null, file: null, page: null, underPicture: null, reach: null, crownTicks: null,
    // the in-browser draft as it was when Claude was asked to read its picture (model, record, edits), in memory only:
    // "Back to the in-browser draft" puts it back (§7)
    draftSnapshot: null,
  };
  // Where the source diagram put each zone and element: id -> { geometry, parent } or { geometry, zone }.
  let home = new Map();

  // ---------------------------------------------------------------- small helpers

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') node.className = v;
      else if (k === 'text') node.textContent = v;
      else if (k === 'on') for (const [ev, fn] of Object.entries(v)) node.addEventListener(ev, fn);
      else if (k === 'value' || (k in node && typeof v !== 'string')) node[k] = v;   // a textarea's value is a property
      else node.setAttribute(k, v === true ? '' : v);
    }
    for (const c of children.flat()) if (c !== null && c !== undefined && c !== false) node.append(c instanceof Node ? c : String(c));
    return node;
  }

  /** A status line: text (and any controls after it), with a spinner while busy, or as an error, warning or success. */
  function say(node, text, kind, ...extra) {
    // a control kept from the line before (a reading's Cancel, put back at every progress step) keeps keyboard focus
    const had = document.activeElement;
    const keep = had && had !== node && node.contains(had) ? had : null;
    node.classList.add('busy-line');
    for (const k of ['err', 'warn', 'ok']) node.classList.toggle(k, kind === k);
    node.replaceChildren(...(kind === 'busy' ? [el('span', { class: 'spinner', 'aria-hidden': 'true' })] : []),
      ...(text && text.length ? [el('span', {}, text)] : []), ...extra);
    if (keep && keep.isConnected && document.activeElement !== keep) keep.focus({ preventScroll: true });
  }

  /**
   * A select that acts when a choice is made (a rebuild, a crown jewel added, another page read). Chromium on Windows
   * and Linux fires `change` for every option an arrow key passes on a closed select, so a choice made by arrowing
   * through the options acts on Enter, or when the select is left (Escape puts it back); a choice from the open list
   * (mouse, or the keyboard in the list) acts at once.
   */
  function onPick(sel, fn) {
    let stepping = false, pending = false, was = sel.value;
    const act = () => { pending = false; was = sel.value; fn(sel.value); };
    sel.addEventListener('focus', () => { if (!pending) was = sel.value; });
    sel.addEventListener('keydown', e => {
      if (e.key === 'Enter' && pending) { e.preventDefault(); act(); return; }
      if (e.key === 'Escape' && pending) { e.preventDefault(); pending = false; sel.value = was; return; }   // not chosen after all
      stepping = /^(Arrow(Up|Down|Left|Right)|Page(Up|Down)|Home|End)$/.test(e.key) || (e.key.length === 1 && e.key !== ' ' && !e.altKey && !e.ctrlKey && !e.metaKey);
    });
    sel.addEventListener('mousedown', () => { stepping = false; });
    sel.addEventListener('change', () => { if (stepping) { stepping = false; pending = true; return; } act(); });
    sel.addEventListener('blur', () => { stepping = false; if (pending) act(); });
    return sel;
  }

  /**
   * Keyboard focus through a redraw of box (its controls are made anew): returns the function to call after it, which
   * puts focus back on the same control (by id, its row's action, crown-jewel tick or zone tick), else on its row
   * (a question answered loses its buttons), else on box, never leaving it on the page body. A control in a closed list
   * hands focus to that list's summary.
   */
  function focusKeep(box) {
    const a = document.activeElement;
    if (!box || !a || a === document.body || a === box || !box.contains(a)) return () => {};
    const row = a.closest('[data-n]');
    const k = { id: a.id, act: a.getAttribute('data-act'), cj: a.getAttribute('data-cj'), zone: a.getAttribute('data-zone-tick'),
      n: row && box.contains(row) ? row.getAttribute('data-n') : null, sum: a.tagName === 'SUMMARY' && a.parentElement ? a.parentElement : null };
    const sumKey = k.sum ? (k.sum.getAttribute('data-tier') ? `details[data-tier="${k.sum.getAttribute('data-tier')}"] > summary` : k.sum.getAttribute('data-under') ? `details[data-under="${k.sum.getAttribute('data-under')}"] > summary` : null) : null;
    return () => {
      const now = document.activeElement;
      if (now && now !== document.body && now.isConnected) return;   // focus is somewhere already (the redraw kept it)
      const q = sel => { try { return box.querySelector(sel); } catch (_) { return null; } };
      const scope = k.n ? q(`.rrow[data-n="${CSS.escape(k.n)}"]`) : null;
      let t = (k.id && box.querySelector(`#${CSS.escape(k.id)}`))
        || (scope && k.act && scope.querySelector(`:scope > .dfd-go [data-act="${CSS.escape(k.act)}"], :scope [data-act="${CSS.escape(k.act)}"]`))
        || (k.cj && q(`[data-cj="${CSS.escape(k.cj)}"]`))
        || (k.zone && q(`[data-zone-tick="${CSS.escape(k.zone)}"]`))
        || (sumKey && q(sumKey))
        || (!k.n && k.act && q(`[data-act="${CSS.escape(k.act)}"]`))
        || scope;
      if (t && t.disabled) t = scope || null;
      const shut = t && t.closest('details:not([open])');
      if (shut && !(t.tagName === 'SUMMARY' && t.parentElement === shut)) t = shut.querySelector(':scope > summary');
      if (!t || box.hidden) {
        t = box.hidden ? null : box;
        if (t && !t.hasAttribute('tabindex')) t.setAttribute('tabindex', '-1');
      }
      if (t) t.focus({ preventScroll: true });
    };
  }

  let noteTimer = 0;
  /**
   * Say what an edit did in the editor's status bar, kept in view while editing; a plain success clears itself.
   * While a change can still be undone, the bar goes on offering Undo, and says what it would put back.
   */
  function editNote(text, kind, ...extra) {
    clearTimeout(noteTimer);
    if (text) quiet();   // what the edit did is said here: the DFD check's live region keeps still this turn
    const line = $('#editStatus');
    if (!extra.length && state.undo.length) {
      say(line, text, kind === 'ok' ? '' : kind, ...undoControls(`Undo puts back ${state.undo[state.undo.length - 1].what}.`));
      return;
    }
    say(line, text, kind, ...extra);
    if (kind === 'ok') noteTimer = setTimeout(() => { if (line.classList.contains('ok')) say(line, ''); }, 12000);
  }

  // The status bar is the decomposition card's own foot (the card's see-through background) while it rests there, and
  // opaque only while it is stuck to the foot of the window with the rows scrolling under it. bottom: -1px in the CSS:
  // a stuck bar is never wholly in view, a resting one is.
  if ('IntersectionObserver' in window) {
    const bar = $('#editStatus');
    if (bar) new IntersectionObserver(([e]) => bar.classList.toggle('at-rest', e.intersectionRatio >= 1), { threshold: 1 }).observe(bar);
  }

  const READY = { excel: () => window.ExcelJS, pptx: () => window.PptxGenJS && window.JSZip, tesseract: () => window.Tesseract };
  const loading = {};
  function loadScript(key) {
    const src = VENDOR[key];
    const ready = READY[key];
    if (ready()) return Promise.resolve();
    if (!loading[key]) {
      loading[key] = new Promise((resolve, reject) => {
        const s = document.createElement('script');
        s.src = src;
        s.onload = () => (ready() ? resolve() : reject(new Error(src + ' loaded but did not register')));
        s.onerror = () => { s.remove(); reject(new Error('Could not load ' + src)); };
        document.head.append(s);
      }).catch(e => { loading[key] = null; throw e; });
    }
    return loading[key];
  }

  // Everything a worker is given is an absolute URL: a worker started from a blob: URL resolves relative URLs
  // against the blob, which leads nowhere.
  const abs = rel => new URL(rel, location.href).href;

  const modules = {};
  function loadModule(key) {
    if (!modules[key]) modules[key] = import(abs(VENDOR[key])).catch(e => { modules[key] = null; throw e; });
    return modules[key];
  }

  // A worker started from a blob: URL has the page's origin and policy, so the server's own policy for script files
  // (a sandbox) never applies to it: it sends the session cookie on its same-origin requests and can compile its
  // WebAssembly. A classic worker is told the app's address as self.TV_BASE; a module worker imports its script.
  function startWorker(absUrl, { type = 'classic', name } = {}) {
    const base = abs('./');
    const code = type === 'module'
      ? `import ${JSON.stringify(absUrl)};`
      : `self.TV_BASE=${JSON.stringify(base)};importScripts(${JSON.stringify(absUrl)});`;
    const url = URL.createObjectURL(new Blob([code], { type: 'text/javascript' }));
    let worker;
    try {
      worker = new Worker(url, type === 'module' ? { type: 'module', name } : { name });
    } catch (e) {
      URL.revokeObjectURL(url);
      throw e;
    }
    // the blob is no longer needed once the worker has its script; revoke it when the worker first answers or fails
    let timer = null;
    const done = () => {
      if (timer === null) return;
      clearTimeout(timer);
      timer = null;
      URL.revokeObjectURL(url);
      worker.removeEventListener('message', done);
      worker.removeEventListener('error', done);
    };
    timer = setTimeout(done, 60000);
    worker.addEventListener('message', done);
    worker.addEventListener('error', done);
    return worker;
  }

  // Tesseract's worker, started from a blob: URL of ours. Tesseract's own blob worker (workerBlobURL: true) cannot use
  // the split core: the core looks for its .wasm beside the worker's address, a blob: URL, and finds nothing. Ours
  // catches the core's factory as it is defined and gives it a locateFile that points at the vendored core folder, then
  // loads Tesseract's worker script. No vendor file is changed and the server's policy stays as it is.
  // tesseract(simd) → {options, files}: options for Tesseract.createWorker (add a logger), files for prefetch.
  const TESS = 'js/vendor/tesseract-7.0.0/';
  const tessWorker = {};
  function tesseract(simd) {
    const v = abs(TESS);
    const core = 'core/' + (simd ? 'tesseract-core-simd-lstm' : 'tesseract-core-lstm');
    if (!tessWorker[v]) {   // one blob URL per page (a few hundred bytes), kept: Tesseract starts a worker per read
      const code = `self.TV_BASE=${JSON.stringify(abs('./'))};(function(){` +
        `var dir=${JSON.stringify(v + 'core/')},made;` +
        `Object.defineProperty(self,'TesseractCore',{configurable:true,get:function(){return made},set:function(f){` +
        `made=typeof f!=='function'?f:function(m){m=m||{};if(!m.locateFile)m.locateFile=function(p){return dir+p};return f(m)}}})` +
        `})();importScripts(${JSON.stringify(v + 'worker.min.js')});`;
      tessWorker[v] = URL.createObjectURL(new Blob([code], { type: 'text/javascript' }));
    }
    return {
      options: {
        workerPath: tessWorker[v], workerBlobURL: false, corePath: v + core + '.js', langPath: v + 'lang',
        cacheMethod: 'none', gzip: true,
      },
      files: ['tesseract.min.js', 'worker.min.js', core + '.js', core + '.wasm', 'lang/eng.traineddata.gz'].map(f => v + f),
    };
  }

  // Fetch files ahead of a worker that needs them, reading each body so the progress is real; the worker then finds
  // them in the HTTP cache. No overall time limit: it fails only when no byte has come for stallMs.
  // onProgress({loaded, total, done, files}): total counts the sizes known so far (Content-Length).
  function prefetch(urls, { signal, onProgress, stallMs = 30000 } = {}) {
    const ctl = new AbortController();
    const files = urls.map(u => ({ url: abs(u), loaded: 0, total: 0, done: false }));
    let stalled = null;
    let timer = null;
    const report = () => {
      if (!onProgress) return;
      const sum = k => files.reduce((n, f) => n + f[k], 0);
      try { onProgress({ loaded: sum('loaded'), total: sum('total'), done: files.filter(f => f.done).length, files: files.length }); }
      catch (e) { /* a progress display that fails never stops the download */ }
    };
    const alive = () => {
      clearTimeout(timer);
      timer = setTimeout(() => { stalled = new Error(`nothing arrived for ${Math.round(stallMs / 1000)} s`); ctl.abort(); }, stallMs);
    };
    const onAbort = () => ctl.abort();
    if (signal) {
      if (signal.aborted) ctl.abort();
      else signal.addEventListener('abort', onAbort);
    }
    alive();
    const one = async f => {
      const name = f.url.split('/').pop();
      let r;
      try {
        r = await fetch(f.url, { credentials: 'same-origin', signal: ctl.signal });
      } catch (e) {
        throw stalled || (signal && signal.aborted ? e : new Error(`${name}: ${e.message}`));
      }
      if (!r.ok) {
        const e = new Error(r.status === 401 ? 'your session has ended: sign in again' : `${name}: HTTP ${r.status}`);
        e.status = r.status;
        throw e;
      }
      f.total = Number(r.headers.get('Content-Length')) || 0;
      alive();
      report();
      if (r.body && r.body.getReader) {
        const reader = r.body.getReader();
        try {
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            f.loaded += value.byteLength;
            alive();
            report();
          }
        } catch (e) {
          throw stalled || (signal && signal.aborted ? e : new Error(`${name}: ${e.message}`));
        }
      } else {
        f.loaded = (await r.arrayBuffer()).byteLength;
      }
      if (!f.total) f.total = f.loaded;
      f.done = true;
      report();
    };
    report();
    return Promise.all(files.map(one))
      .then(() => ({ bytes: files.reduce((n, f) => n + f.loaded, 0), files: files.length }))
      .catch(e => { ctl.abort(); throw e; })
      .finally(() => { clearTimeout(timer); if (signal) signal.removeEventListener('abort', onAbort); });
  }

  // For the readers in tm-pdf.js and tm-vision.js, which load before this file and call these when they run.
  globalThis.TMLoad = Object.freeze({ VENDOR: Object.freeze(Object.assign({}, VENDOR)), abs, loadScript, loadModule, startWorker, tesseract, prefetch });

  function save(blob, name) {
    const url = URL.createObjectURL(blob);
    const a = el('a', { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const clone = v => JSON.parse(JSON.stringify(v));
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + 's'}`;
  const paint = () => new Promise(r => setTimeout(r, 30));   // let a status line show before heavy work

  function storage(name) {
    return {
      get(key) { try { return JSON.parse(window[name].getItem(key)); } catch (_) { return null; } },
      set(key, value) { try { window[name].setItem(key, JSON.stringify(value)); return true; } catch (_) { return false; } },
      remove(key) { try { window[name].removeItem(key); } catch (_) { /* storage blocked */ } },
    };
  }
  const store = storage('localStorage');
  const session = storage('sessionStorage');

  /** An id for a new decomposition, so tabs (and a kept run) can tell it from another one. */
  function newGen() {
    try { return Array.from(crypto.getRandomValues(new Uint8Array(9)), b => b.toString(16).padStart(2, '0')).join(''); } catch (_) {
      return Date.now().toString(36) + Math.random().toString(36).slice(2);
    }
  }

  // How the page was opened: what it says about a Claude job that leaving the page stopped, and it picks up.
  const RELOADED = (() => { try { return performance.getEntriesByType('navigation')[0].type === 'reload'; } catch (_) { return false; } })();
  const WHEN_LEFT = RELOADED ? 'the page was reloaded' : 'you left the page';

  /*
   * The last run, kept for the user who ran it in this browser's IndexedDB (a register is too large for
   * localStorage), with what it was made from: leaving the page, reloading it or signing out doesn't lose it,
   * and Claude's part of it isn't paid for twice. It is shown again on the next visit, marked out of date if the
   * decomposition, the profile or the MITRE data has changed since, and dropped when the decomposition is
   * replaced or cleared. Without IndexedDB nothing is kept, as before.
   */
  let runDb = null;
  function runStore(mode, fn) {
    if (!runDb) {
      runDb = new Promise((resolve, reject) => {
        const q = indexedDB.open(RUN_DB, 1);
        q.onupgradeneeded = () => q.result.createObjectStore('runs');
        q.onsuccess = () => {
          q.result.onversionchange = () => { q.result.close(); runDb = null; };
          resolve(q.result);
        };
        q.onerror = () => reject(q.error);
        q.onblocked = () => reject(new Error('blocked'));
      }).catch(e => { runDb = null; throw e; });
    }
    return runDb.then(db => new Promise((resolve, reject) => {
      const tx = db.transaction('runs', mode);
      const q = fn(tx.objectStore('runs'));
      tx.oncomplete = () => resolve(q.result);
      tx.onerror = tx.onabort = () => reject(tx.error);
    }));
  }
  const keepRun = rec => (USER ? runStore('readwrite', s => s.put(rec, USER)).catch(() => {}) : Promise.resolve());
  const lastRun = () => (USER ? runStore('readonly', s => s.get(USER)).catch(() => null) : Promise.resolve(null));
  const dropRun = () => (USER ? runStore('readwrite', s => s.delete(USER)).catch(() => {}) : Promise.resolve());

  /**
   * Call the server's threat-modelling API. A failure rejects with an Error carrying the HTTP status (0 when
   * the server couldn't be reached) and the answer; a 401 means the session ended, which auth.js handles.
   */
  async function api(path, body) {
    let res;
    try {
      res = await fetch(path, {
        method: body ? 'POST' : 'GET', credentials: 'same-origin', cache: 'no-store',
        headers: Object.assign({ Accept: 'application/json' }, body ? { 'Content-Type': 'application/json' } : {}),
        body: body ? JSON.stringify(body) : undefined,
      });
    } catch (_) {
      throw Object.assign(new Error('The server couldn’t be reached.'), { status: 0 });
    }
    let data = null;
    try { data = await res.json(); } catch (_) { /* not JSON, or cut short */ }
    if (res.status === 401 && window.Auth) window.Auth.check();
    if (!res.ok || !data || data.ok === false) {
      throw Object.assign(new Error(data && data.error ? data.error : `The server answered ${res.status}.`), { status: res.status, data });
    }
    return data;
  }
  // A poll that may well work next time: no answer, a gateway or server error, or an answer cut short.
  const transient = e => e.status === 0 || e.status >= 500 || e.status === 408 || (e.status >= 200 && e.status < 300 && !e.data);

  /**
   * Whether keyboard focus has nowhere useful to be: on the page itself, or on a control just disabled or hidden,
   * or still in a dialog that has just closed (the browser moves it to the page a moment later).
   */
  function focusLost() {
    const a = document.activeElement;
    return !a || a === document.body || !a.isConnected || a.disabled === true || !!a.closest('[hidden], dialog:not([open])');
  }
  function focusTo(target) {
    const n = typeof target === 'string' ? $(target) : target;
    if (n && !n.disabled && !n.closest('[hidden]')) n.focus();
  }

  // ---------------------------------------------------------------- MITRE data and the profile

  /**
   * The CISA KEV index for the attack-sequence steps: the CTID KEV ↔ ATT&CK mapping pulled on the Threat Library page, read and
   * indexed against the stored Enterprise ATT&CK release by the Cyber Simulation's own loader (CyberLoad.
   * buildMappingIndex, the same SimEngine.indexMappings the Cyber Simulation uses) and turned into AttackSurface's KEV
   * index, so both tabs cite the same CVEs. null when the mapping isn't pulled or can't be read: the steps then carry no
   * CVE and the Attack sequences tab says why. Built once per MITRE data set. Never throws.
   */
  async function kevIndex() {
    const key = dataKey();
    if (state.kev && state.kev.key === key) return state.kev.index;
    let index = null;
    const ent = state.models['enterprise-attack'];
    try {
      if (ent && window.CyberLoad && window.AttackSurface && typeof MappingsDB !== 'undefined') {
        const ix = (await CyberLoad.buildMappingIndex({ 'enterprise-attack': ent }))('kev', 'enterprise-attack');
        if (ix) index = AttackSurface.kevIndexFromCtid(ix, ent);
      }
    } catch (e) {
      console.error(e);
      index = null;
    }
    state.kev = { key, index };
    return index;
  }
  /** The KEV index already built for the MITRE data as it stands (null if none yet): what a review settles with. */
  const kevNow = () => (state.kev && state.kev.key === dataKey() ? state.kev.index : null);

  async function loadData() {
    state.metas = await AttackDB.getAllMeta();
    for (const m of state.metas) state.models[m.domain] = await SimEngine.loadModel(m.domain);
    state.loaded = true;
  }

  function readProfile() {
    const s = store.get(SIM_KEY);
    const selection = {};
    for (const k of Object.keys(KINDS)) selection[k] = new Set((s && s.selection && s.selection[k]) || []);
    state.selection = selection;
    state.opts = s && s.opts
      ? { viaSoftware: s.opts.viaSoftware !== false, viaCampaigns: s.opts.viaCampaigns !== false }
      : { viaSoftware: true, viaCampaigns: true };
  }
  // what the threat model depends on in the Hunt Planning tab's saved state (it also keeps its own view settings there)
  const profileKey = () => JSON.stringify([Object.keys(KINDS).map(k => [...state.selection[k]].sort()), state.opts,
    TMEngine.stpLenses(state.stp).map(l => l.threat), state.shorter]);

  /**
   * The Hunt Planning tab's scope settings that the threat model doesn't follow, as [platforms, domains switched off]:
   * its platform filter, and the knowledge bases switched off there (as the Hunt Planning tab reads its saved state).
   */
  function simScope() {
    const s = store.get(SIM_KEY);
    const platforms = s && s.opts && Array.isArray(s.opts.platforms) ? s.opts.platforms.filter(p => typeof p === 'string').sort() : [];
    const on = s && Array.isArray(s.domains) ? s.domains : null;
    const known = s && Array.isArray(s.known) ? s.known : ['enterprise-attack', 'ics-attack', 'mobile-attack'];
    const off = on ? state.metas.map(m => m.domain).filter(d => known.includes(d) && !on.includes(d)).sort() : [];
    return JSON.stringify([platforms, off]);
  }
  const listOf = a => (a.length > 1 ? `${a.slice(0, -1).join(', ')} and ${a[a.length - 1]}` : a.join(''));
  const domainTitle = d => (AttackDB.DOMAINS.find(x => x.id === d) || {}).title || d;

  let shownScope = '';   // the Hunt Planning scope the card last spoke of
  /** Why the counts here can differ from the Hunt Planning tab's: the scope settings there that don't apply here, said plainly. */
  function scopeNote() {
    const [platforms, off] = JSON.parse(shownScope || simScope());
    if (!platforms.length && !off.length) return null;
    const there = [platforms.length ? `the profile is narrowed by its platform filter (${listOf(platforms)})` : '',
      off.length ? `${listOf(off.map(domainTitle))} ${off.length === 1 ? 'is' : 'are'} switched off` : ''].filter(Boolean);
    const how = platforms.length
      ? `it matches each element to the techniques of the platforms it runs on, worked out from its context${off.length ? ', and uses every knowledge base pulled in this browser' : ''}`
      : 'it uses every knowledge base pulled in this browser, for the elements each applies to';
    return el('p', { class: 'note', id: 'scopeNote', style: 'margin:6px 0 0' },
      `On the Hunt Planning tab, ${there.join(', and ')}. The threat model doesn’t use ${there.length > 1 ? 'either' : platforms.length ? 'that filter' : 'that setting'}: `
      + `${how}, so the counts here can differ from the Hunt Planning tab’s.`);
  }

  function profileSummary() {
    const roots = new Map();
    const techniques = { attack: new Set(), atlas: new Set() };
    for (const [domain, m] of Object.entries(state.models)) {
      if (!m) continue;
      const r = SimEngine.analyzeDomain(m, state.selection, Object.assign({}, state.opts, { platforms: new Set() }));
      for (const root of r.roots) roots.set(root.id, root);
      for (const t of r.techniques.values()) (domain === 'atlas' ? techniques.atlas : techniques.attack).add(t.tech.attackId);
    }
    return { roots: [...roots.values()], techniques };
  }

  function renderProfile() {
    const body = $('#profileBody');
    shownScope = simScope();
    if (!state.metas.length) {
      body.replaceChildren(el('p', {},
        'There is no MITRE data in this browser yet. ', el('a', { href: 'index.html', text: 'Pull it on the Threat Library page' }),
        ', then come back here.'));
      return;
    }
    const { roots, techniques } = profileSummary();
    const versions = state.metas.map(m => `${(AttackDB.DOMAINS.find(d => d.id === m.domain) || {}).title || m.domain} ${m.version || ''}`.trim());
    const parts = [];
    if (roots.length) {
      parts.push(el('p', { class: 'lead' }, 'The threat model is driven by the profile you built on the ',
        el('a', { href: 'simulator.html', text: 'Hunt Planning tab' }), ':'));
      parts.push(el('div', { class: 'chips' }, roots.map(r => el('span', { class: 'chip', title: KINDS_LABEL(r) }, `${r.name} (${r.attackId})`))));
      parts.push(el('p', { class: 'note', style: 'margin:8px 0 0' },
        `${techniques.attack.size} ATT&CK technique${techniques.attack.size === 1 ? '' : 's'}`
        + (techniques.atlas.size ? ` and ${techniques.atlas.size} ATLAS technique${techniques.atlas.size === 1 ? '' : 's'}` : '')
        + ` · MITRE data: ${versions.join(', ')}`));
      parts.push(el('p', { class: 'note', style: 'margin:6px 0 0' }, 'With a Sectorial Threat Profile written in step 4, its threats are the lenses and '
        + 'these techniques are cited first where they fit (◆); without one, the profile’s themes are the lenses. It never removes a threat.'));
      parts.push(scopeNote());
    } else {
      parts.push(el('p', {}, 'No threat profile yet. ', el('a', { href: 'simulator.html', text: 'Build one on the Hunt Planning tab' }),
        ' — pick the groups, software, campaigns or ATLAS case studies the sector faces. Without one, the model uses the Sectorial Threat Profile written in step 4, or else assumes a generic external attacker.'));
      parts.push(el('p', { class: 'note' }, `MITRE data: ${versions.join(', ')}`));
    }
    if (!state.models['enterprise-attack']) {
      parts.push(el('p', { class: 'note' }, 'ATT&CK Enterprise isn’t pulled yet; the model needs it. ',
        el('a', { href: 'index.html', text: 'Pull it on the Threat Library page' }), '.'));
    }
    body.replaceChildren(...parts.filter(Boolean));
  }
  const KINDS_LABEL = o => ({ group: 'ATT&CK group', software: 'Software', campaign: 'ATT&CK campaign', 'case-study': 'ATLAS case study', entity: 'ATLAS entity' })[o.kind] || o.kind;

  // ---------------------------------------------------------------- the Sectorial Threat Profile and the run's options

  const hasProfile = () => !!state.selection && Object.values(state.selection).some(set => set.size > 0);
  function readText(key) {
    if (!key) return '';
    try { return localStorage.getItem(key) || ''; } catch (_) { return ''; }
  }
  function writeText(key, value) {
    if (!key) return;
    try { localStorage.setItem(key, value); } catch (_) { /* not remembered */ }
  }

  /** Under the STP box: the lens each threat selects, or what the run does without one. */
  function renderStp() {
    const read = TMEngine.stpLenses(state.stp);
    const out = $('#stpRead');
    if (!read.length) {
      out.replaceChildren(el('p', { class: 'note' }, hasProfile()
        ? 'No STP written: the lenses come from the themes of the threat profile (step 1). Writing the sector’s threats here gives sharper lenses.'
        : 'No STP written and no threat profile built: the model assumes a generic external attacker. Writing the sector’s threats here gives better results.'));
      return;
    }
    out.replaceChildren(
      el('p', { class: 'note' }, `${plural(read.length, 'threat')}, each a lens over every element`
        + (read.length > TMEngine.STP_MAX ? ` (the first ${TMEngine.STP_MAX} are used)` : '')
        + (hasProfile() ? '; the threat profile’s techniques are cited first where they fit (◆):' : ':')),
      el('ol', { class: 'stp-lenses' }, read.slice(0, TMEngine.STP_MAX).map(l => el('li', {},
        el('span', { class: 'stp-threat', text: l.threat }), ' — ',
        el('span', { class: 'note', text: l.key === 'default' ? 'no lens matches it: the default lens (an opportunistic external attacker)'
          : `${l.short} lens: ${l.actor}; emphasises ${l.emphasises.join(', ')}` })))));
  }

  let stpTimer = 0;
  function flushStp() {
    if (!stpTimer) return;
    clearTimeout(stpTimer);
    stpTimer = 0;
    writeText(STP_KEY, state.stp);
    renderStp();
  }
  function stpEdited() {
    state.stp = $('#stpText').value;
    clearTimeout(stpTimer);
    stpTimer = setTimeout(flushStp, 300);
    state.rev++;
    markStale('The Sectorial Threat Profile has changed since the last run. Run the model again to update the results and downloads.');
  }
  function shorterChanged(on) {
    state.shorter = on;
    state.rev++;
    markStale('The register’s length has changed since the last run. Run the model again to update the results and downloads.');
  }

  // ---------------------------------------------------------------- the diagram

  const canRun = () => !!(state.model && state.model.elements.length && state.models['enterprise-attack']);
  // accepting Claude's review needs the MITRE data loaded, as a run does: an accepted add or technique replacement is
  // applied against the real data (techniques re-validated, mitigations and detections looked up), not refused in silence.
  const reviewReady = () => !!state.models['enterprise-attack'];
  const REVIEW_NO_DATA = 'The MITRE data isn’t loaded in this browser, so Claude’s proposals can’t be applied against the real data. '
    + 'Reload the page, or pull the data again on the Threat Library page, then accept or reject each.';

  function setBusy(on) {
    state.busy = on;
    for (const b of ['#exampleBtn', '#scratchBtn', '#claudeReadBtn', '#handBtn', '#keepBtn', '#pageSel', '#dfdPng', '#dfdSkill', '#dfdCopy', '#claudeUpgradeBtn', '#draftBackBtn']) $(b).disabled = on;
    for (const b of document.querySelectorAll('#review button, #review select, #review input, #crownConfirm button, #reconActions button, #runHint button')) b.disabled = on;
    $('#fileInput').disabled = on;
    $('#drop').classList.toggle('busy', on);
    for (const b of document.querySelectorAll('#editor [data-idle], #dfdCheck [data-idle]')) b.disabled = on;   // Load context, Clear, the fixes
    updateRun();
  }

  /** The Run button, and next to it why it can't be pressed yet. */
  function updateRun() {
    $('#runBtn').disabled = state.busy || !canRun();
    const m = state.model;
    const link = text => el('a', { href: 'index.html', text });
    let why = null;
    if (!m || !m.elements.length) why = 'Add at least one element to the decomposition to run the model.';
    else if (state.dataError) why = ['The MITRE data couldn’t be loaded in this browser, so the model can’t run. Reload the page, or pull the data again on the ', link('Threat Library page'), '.'];
    else if (!state.loaded) why = 'Loading the MITRE data in this browser…';
    else if (!state.models['enterprise-attack']) why = ['The model needs MITRE ATT&CK Enterprise in this browser: ', link('pull it on the Threat Library page'), ', then come back here.'];
    // what the DFD check still lists never stops the run: said plainly
    const r = m && state.dfd.result;
    const left = r ? r.counts.errors + r.counts.warnings : 0;
    const open = !why && left
      ? `${listOf([r.counts.errors ? plural(r.counts.errors, 'error') : '', r.counts.warnings ? plural(r.counts.warnings, 'warning') : ''].filter(Boolean))} from the DFD check (step 3) `
        + `${left === 1 ? 'is' : 'are'} still open. ${left === 1 ? 'It doesn’t' : 'They don’t'} stop the run: the threat model and its deliverables use the decomposition as it stands.`
      : null;
    // a rebuilt diagram waits for its crown jewels (§5.2): without one there are no attack sequences
    let gate = null;
    if (m && needsCrownConfirm()) {
      $('#runBtn').disabled = true;
      const r = state.recon;
      const pre = ((r.crown && r.crown.candidates) || []).filter(c => c.preticked && m.elements.some(e => e.id === c.id));
      gate = ['Confirm the crown jewels first: without one there are no attack sequences. ',
        pre.length ? el('span', {}, `Confirm the proposed crown jewels: ${listOf(pre.map(c => nameOf(m.elements.find(e => e.id === c.id))))} `,
          el('button', { type: 'button', id: 'runHintConfirm', text: 'Confirm', disabled: state.busy, on: { click: () => confirmCrown(pre.map(c => c.id)) } }), ' ') : '',
        el('a', { href: '#crownConfirm', text: 'Go to the crown jewels', on: { click: e => { e.preventDefault(); $('#crownConfirm').scrollIntoView({ block: 'center' }); focusTo('#crownConfirm'); } } })];
    }
    const toCheck = m && state.recon ? state.recon.uncertainties.filter(u => TO_CHECK.includes(u.tier) && u.state === 'open').length : 0;
    // a direction nobody drew (Open question 1): the sequences over it are rated "possible" until it is confirmed
    const assumedDir = m && !why ? m.flows.filter(f => f.bidirectional && f.directionAssumed === true).length : 0;
    const extra = (toCheck && !why ? ` ${plural(toCheck, 'reading')} to check (step 3).` : '')
      + (assumedDir ? ` ${plural(assumedDir, 'data flow')} ${assumedDir === 1 ? 'has' : 'have'} no drawn direction: an attack sequence along ${assumedDir === 1 ? 'it' : 'one'} is rated Possible until you confirm the direction (step 3).` : '');
    const hint = $('#runHint');
    hint.replaceChildren(...[].concat(why || gate || open || []), extra);
    hint.hidden = !(why || gate || open || extra);
  }

  /**
   * After a load, keyboard focus goes where the user can go on from, not to the page (going busy disabled the
   * control they were on): to the picture's actions for a picture, else back to the control they used.
   */
  function refocus(focused, opener, picture) {
    if (!focused || !focusLost()) return;
    if (drawing()) { setTimeout(() => refocus(focused, opener, picture), 20); return; }   // after the last turn of drawing
    if (picture && state.image) focusTo('#handBtn');   // never the Claude button: nothing leaves the browser by default (§7)
    else if (translated()) focusTo($('#review .rrow[data-n] button') ? '#review .dfd-item button' : '#crownConfirm');
    else if (opener && opener.isConnected && opener !== document.body) focusTo(opener);
    if (focusLost()) focusTo('#fileInput');
  }

  /** The picture waiting to be read (by Claude or by hand), not the one the decomposition was read from: or null. */
  const waiting = () => (state.image && !state.image.source ? state.image : null);

  /** A picture uploaded earlier still waits to be read: say so after something else was tried, so its buttons are clear. */
  function stillWaiting() {
    const img = waiting();
    if (!img) return '';
    const ways = [state.claude.available ? 'read it with Claude' : '', 'decompose it by hand', state.model ? 'keep the decomposition you were working on' : ''].filter(Boolean);
    return ` ${img.name} is still waiting: ${ways.length > 2 ? `${ways.slice(0, -1).join(', ')} or ${ways[ways.length - 1]}` : ways.join(' or ')}.`;
  }

  async function openFile(file, how = {}) {
    if (!file || state.busy) return;
    const focused = !focusLost(), opener = document.activeElement;
    let picture = false;
    setBusy(true);
    const status = $('#diagramStatus');
    say(status, `Reading ${file.name}…`, 'busy');
    try {
      if (/\.(pptx|potx)$/i.test(file.name)) await loadScript('pptx');
      // a diagram: rebuilt as a data-flow diagram, or read as drawn when it is one already; a picture (or a PDF page,
      // slide or draw.io page that is only a picture) is read in the browser and rebuilt too (tm-reconstruct.js). A
      // picture the browser can't read waits, as before, to be decomposed by hand or read by Claude.
      const prev = state.recon && state.recon.input && state.recon.input.file === file.name ? state.recon : null;
      const sameFile = prev && prev.method !== 'as-drawn' && !how.asDrawn && !how.rebuild ? prev : null;
      const asDrawn = how.asDrawn || (!how.rebuild && asDrawnNames().includes(file.name));
      const out = await reconstruct(file, { page: how.page, asDrawn, rebuild: how.rebuild,
        overrides: sameFile ? clone(sameFile.overrides || {}) : undefined, prev: sameFile || undefined });
      if (out && out.failedPicture) {   // the picture reader couldn't read it: the picture waits for the hand or Claude
        const img = out.failedPicture;
        const size = img.width && img.height ? { width: img.width, height: img.height } : await pictureSize(img.blob);
        if (size) {
          setImage(Object.assign({}, img, size), { keepStatus: true });
          state.file = file;
          picture = true;
        }
        return;
      }
      if (!out) return;
      // the same file again: the analyst's decisions were replayed; said only when its bytes are the same
      // (and the same page or slide: decisions are kept by scene id, which another page reuses for other items)
      const at = x => `${(x && x.page) || ''}|${(x && x.slide) || ''}`;
      const same = sameFile && sameFile.input && out.recon.input && sameFile.input.hash === out.recon.input.hash && at(sameFile.input) === at(out.recon.input);
      const reapplied = same ? Object.values(sameFile.overrides || {}).reduce((n, v) => n + (Array.isArray(v) ? v.length : v && typeof v === 'object' ? Object.keys(v).length : v ? 1 : 0), 0) : 0;
      if (!same && sameFile) { out.recon.zonesChecked = []; }
      if (!(await confirmReplace('file', file.name))) {
        say(status, `${file.name} wasn’t loaded: the decomposition you were working on is unchanged.${stillWaiting()}`);
        return;
      }
      if (large(out.model)) await pause();   // (the read ends in a turn of its own, and the drawing starts in the next: §10.1)
      clearImage();
      state.file = file;
      state.page = how.page || null;
      state.underPicture = out.underPicture || null;
      if (out.kind === 'as-drawn') setModel(out.model, { recon: out.recon, original: out.original });
      else {
        if (same && sameFile.crown && sameFile.crown.confirmed) out.recon.crown.confirmed = out.model.elements.some(e => e.crownJewel === true);
        setModel(out.model, { dfd: { read: null, fixes: [] }, recon: out.recon, original: out.original, fates: out.fates, drawio: out.drawio });
      }
      // a picture read in the browser (the image, a PDF page as rendered, a slide's picture): kept as the source picture,
      // for the optional Claude reading (§7) and its comparison, until the next upload
      if (out.image && out.image.blob && out.original && out.original.kind === 'picture') keepSource(out.image, out.recon.input);
      renderPages(out.candidates);
      say(status, doneText(out, file, reapplied ? plural(reapplied, 'decision') : '', { remembered: asDrawn && !how.asDrawn }), out.nothing ? 'warn' : 'ok');
      renderUpgrade();
    } catch (e) {
      say(status, `${e.message}${stillWaiting()}`, 'err');
    } finally {
      setBusy(false);
      // a page or slide chosen but not read (Keep in the replace dialog, Cancel, a failure): the select names the one
      // on show again
      if (how.page != null && $('#pageSel').dataset.shown) $('#pageSel').value = $('#pageSel').dataset.shown;
      refocus(focused, opener, picture);
    }
  }

  const readSummary = m => `Read ${m.source.file || 'the diagram'}: ${plural(m.elements.length, 'element')}, `
    + `${plural(m.flows.length, 'data flow')}, ${plural(m.zones.length, 'trust zone')}.`;

  /** The picture's size in pixels, or null when the browser can't open it. */
  async function pictureSize(blob) {
    try {
      const b = await createImageBitmap(blob);
      const size = { width: b.width, height: b.height };
      b.close();
      return size.width && size.height ? size : null;
    } catch (_) {
      return null;
    }
  }

  /** A picture was uploaded: it has nothing to read, so the decomposition on the page (another diagram's) is put out of the way. */
  function setImage(image, { keepStatus = false } = {}) {
    clearImage();
    state.image = Object.assign({}, image, { url: URL.createObjectURL(image.blob) });
    $('#stepDecomp').hidden = true;
    $('#stepRun').hidden = true;
    $('#imageActions').hidden = false;
    $('#claudeReadBtn').hidden = !state.claude.available;
    $('#keepBtn').hidden = !state.model;
    if (!keepStatus) say($('#diagramStatus'), (state.claude.available
      ? `${image.name} is a picture. Claude can read the elements, flows and trust zones from it (${CLAUDE_SENDS}), or you can decompose it by hand.`
      : `${image.name} is a picture, so there are no shapes to read. Decompose it by hand, or export the diagram from draw.io as XML.`)
      + (state.model ? ' The decomposition you were working on is put aside meanwhile.' : ''));
  }

  /** The picture a decomposition was just read from, kept (state.image, source: true) and shown with Claude's reading. */
  function keepSource(image, input) {
    state.image = Object.assign({}, image, { url: URL.createObjectURL(image.blob), source: true, hash: (input && input.hash) || null });
    setModelImage(state.image);
  }

  /** Put the uploaded picture away (it stays on show if the decomposition was made from it). */
  function clearImage() {
    const img = state.image;
    if (img && !(state.modelImage && state.modelImage.url === img.url)) URL.revokeObjectURL(img.url);
    state.image = null;
    $('#imageActions').hidden = true;
  }

  /** The picture the decomposition was made from, shown beside the editor. */
  function setModelImage(image) {
    const old = state.modelImage;
    if (old && (!image || old.url !== image.url) && !(state.image && state.image.url === old.url)) URL.revokeObjectURL(old.url);
    state.modelImage = image || null;
    if (image) {
      $('#pictureImg').src = image.url;
      // a picture just read: shown, and (Claude's reading) compared in the preview, whatever was chosen for the last one
      $('#pictureBox').open = true;
      delete state.open.preview;
    } else $('#pictureImg').removeAttribute('src');
    $('#pictureFrame').classList.remove('full');
    $('#pictureZoom').setAttribute('aria-pressed', 'false');
  }

  function keepCurrent() {
    if (state.busy) return;
    clearImage();
    $('#stepDecomp').hidden = !state.model;
    $('#stepRun').hidden = !state.model;
    say($('#diagramStatus'), 'Kept the decomposition you were working on, and put the picture aside.');
    focusTo('#systemName');
  }

  async function exampleDiagram() {
    if (state.busy) return;
    const status = $('#diagramStatus');
    // asked before going busy, so that closing the question gives focus back to the button
    if (!(await confirmReplace('example'))) {
      say(status, `The example wasn’t loaded: the decomposition you were working on is unchanged.${stillWaiting()}`);
      return;
    }
    const focused = !focusLost(), opener = document.activeElement;
    setBusy(true);
    say(status, 'Loading the example…', 'busy');
    try {
      const res = await fetch(EXAMPLE, { credentials: 'same-origin' });
      if (!res.ok) throw new Error(`The example could not be loaded (${res.status}).`);
      const model = await TMParse.parseDrawio(await res.text(), 'sovereign-ai-architecture.drawio');
      clearImage();
      setModel(model);
      say(status, readSummary(model) + ' This is the Sovereign AI reference architecture re-modelled as a draw.io DFD, with the component context filled in.' + checkSaid(), 'ok');
    } catch (e) {
      say(status, `${e.message}${stillWaiting()}`, 'err');
    } finally {
      setBusy(false);
      refocus(focused, opener);
    }
  }

  const blankModel = file => TMParse.finish({
    name: '', source: { kind: file ? 'image' : 'manual', file: file || '', method: 'manual' },
    zones: [], elements: [], flows: [], notes: [],
  });

  async function startBlank() {
    if (state.busy || !(await confirmReplace('blank'))) return;
    clearImage();
    setModel(blankModel(''));
    say($('#diagramStatus'), 'Blank decomposition: add the zones, elements and data flows below.');
  }

  async function byHand() {
    const image = waiting();
    if (!image || state.busy || !(await confirmReplace('hand', image.name))) return;
    setModel(blankModel(image.name), { image });
    clearImage();
    say($('#diagramStatus'), 'Add the zones, elements and data flows you see in the picture.');
    focusTo('#systemName');
  }

  /**
   * The picture as Claude takes it for the first reading (SPEC3): the whole picture with a labelled coordinate grid, and
   * enlarged overlapping parts of it with the same grid, each redrawn onto white (so the bytes are the type they are sent
   * as, whatever the file's name says, and carry none of the file's metadata). The image work is TMClaudeRead's.
   */
  async function imageForClaude(image) {
    const prep = await TMClaudeRead.prepare(image.blob);
    const sent = i => Object.assign({ role: i.role }, i.box ? { box: i.box } : {}, { data: i.data, mediaType: i.mediaType, width: i.width, height: i.height });
    return { prep, width: prep.width, height: prep.height, images: [prep.overview, ...prep.tiles].map(sent), sent };
  }

  const PASS_LINE = {
    1: 'Claude is reading the picture (1 of up to 3)…',
    2: 'Claude is checking its reading against the picture (2 of up to 3)…',
    3: 'Claude is checking its reading against the picture (3 of up to 3)…',
  };

  /** A reading's zones, elements and flows as sent back to Claude (not its notes or changes): to tell whether a pass changed it. */
  const readingOf = result => { const r = TMClaudeRead.asSent(result); return JSON.stringify([r.name, r.zones, r.elements, r.flows]); };

  /** Of a reading's passes, the one to keep: the fewest errors from the check, the latest of those. */
  const bestPass = passes => passes.reduce((b, p) => (!b || p.errors <= b.errors ? p : b), null);

  /**
   * Have Claude read the uploaded picture into a decomposition, in up to three passes as the DFD skill reads one (SPEC3):
   * pass 1 reads the gridded picture and its enlarged parts; the page checks the reading (TMClaudeRead.check) and draws
   * it over the picture; pass 2 has Claude check its reading against the picture, given that overlay and the checker's
   * findings, and return it corrected; pass 3 only when pass 2 changed something and the checker still finds errors. Each
   * pass is a job of its own (progress, Cancel, the job limits); a cancel or failure in a check pass keeps the best
   * reading so far. Given the record kept over a reload, the pass that was running is picked up (the picture isn't
   * kept, so no later pass runs). upgrade: the in-browser draft of the same picture as it is now (§7: "Draft not good
   * enough?"), put back by "Back to the in-browser draft". Claude's reading goes through steps 4 to 6 as the draft did
   * (TMReconstruct.fromModel).
   */
  async function claudeRead(rec, { upgrade = null } = {}) {
    const resume = rec && rec.kind === 'decompose' ? rec : null;
    if (state.busy || (!resume && !state.image)) return;
    const image = resume ? null : state.image;
    const name = resume ? String(rec.name || 'the picture') : image.name;
    // the untouched draft of this very picture gives way without asking (nothing of the analyst's is lost: it can be put back)
    const untouched = !!(upgrade && image && image.source && state.recon && state.recon.rev === state.rev
      && state.recon.input && image.hash && state.recon.input.hash === image.hash);
    if (!resume && !untouched && !(await confirmReplace('claude', name))) return;
    const focused = !focusLost();
    setBusy(true);
    const status = $('#diagramStatus');
    const step = $('#stepDecomp');
    let read = false, pic = null;
    let pending = null;   // the last pass that finished: its job (and this tab's record of it) is let go once the next starts
    try {
      let sent, src;
      const passes = [];   // {pass, result, rows, errors}: each pass that finished
      let pass = 1, of = null, kept = '', checked = false;   // checked: a check pass (with the overlay) was taken by the server
      if (resume) {
        pass = rec.pass >= 1 && rec.pass <= 3 ? rec.pass : 1;
        of = typeof rec.of === 'string' ? rec.of : null;
        src = rec.sourceWidth > 0 && rec.sourceHeight > 0 ? { w: rec.sourceWidth, h: rec.sourceHeight } : { w: rec.width, h: rec.height };
        sent = { w: rec.width, h: rec.height };
        const prev = rec.prev && rec.prev.result && typeof rec.prev.result === 'object' ? rec.prev : null;   // the best pass before this one
        if (prev) passes.push({ pass: prev.pass || 1, result: prev.result, rows: TMClaudeRead.check(prev.result), errors: 0, changed: true });
        for (const p of passes) p.errors = TMClaudeRead.errors(p.rows);
        // the picture isn't kept over a reload; what the page shows now gives way to Claude's reading
        $('#stepDecomp').hidden = true;
        $('#stepRun').hidden = true;
      } else {
        say(status, 'Preparing the picture for Claude…', 'busy');
        try {
          pic = await imageForClaude(image);
        } catch (e) {
          say(status, `The picture couldn’t be prepared for Claude: ${e.message}`, 'err');
          return;
        }
        src = sent = { w: pic.width, h: pic.height };   // every position Claude gives is in the picture's own pixels
      }
      // (the draft stays on show while Claude reads, not to be changed meanwhile: its snapshot is what Back puts back)
      if (upgrade) step.inert = true;
      let body = resume ? null : { pass: 1, width: pic.width, height: pic.height, images: pic.images };
      for (;;) {
        const picked = resume && !passes.some(p => p.pass >= pass) && !body;
        const j = newJob('decompose', status, {
          // (no pass number: the job kept over the reload may be the pass that had finished as the next was starting)
          busy: picked ? `Picking up Claude’s reading of ${name}, which was under way when ${WHEN_LEFT}…` : PASS_LINE[pass],
          progress: p => `${PASS_LINE[pass]} ${p}.`,
        });
        if (picked) Object.assign(j, { id: rec.id, started: rec.started || Date.now() });
        // what is said to have gone to Anthropic: a check pass's overlay and reading only once the server took the pass
        // (refused, or stopped while waiting behind another request, it never left this page)
        if (pass > 1 && picked) checked = true;
        if (focused && focusLost()) j.cancel.focus();
        const best = bestPass(passes);
        let out;
        try {
          out = await runJob(j, { path: 'api/tm/decompose' + (pass > 1 && body ? `?pass=${pass}` : ''), body,
            meta: { name, pass, of, width: sent.w, height: sent.h, sourceWidth: src.w, sourceHeight: src.h }, extra: best ? { prev: { pass: best.pass, result: best.result } } : null,
            // a reload before the next pass has started picks up the last one that finished, with its result
            onStart: () => { if (pass > 1) checked = true; if (pending) release(pending.j, pending.out); pending = null; } });
        } catch (e) {
          if (jobs.leaving) return;   // the request broke off as the page went away: the next page picks the last pass up
          if (!passes.length) {
            say(status, `Claude couldn’t read the diagram: ${e.message}`, 'err');
            return;
          }
          kept = `the check pass couldn’t start (${e.message.replace(/\.$/, '')})`;
          break;
        }
        if (out.status === 'done' && out.result) {
          if (pass === 1) of = j.id;
          const rows = TMClaudeRead.check(out.result);
          const prior = passes[passes.length - 1];
          // a check pass changed the reading when its zones, elements or flows differ from the reading it checked (what
          // it wrote in changes doesn't make it so: "No change: …" is not a change)
          passes.push({ pass, result: out.result, rows, errors: TMClaudeRead.errors(rows), changed: pass === 1 || !prior || readingOf(prior.result) !== readingOf(out.result) });
          pending = { j, out };
        } else {
          release(j, out);
          if (!passes.length) {
            // a read picked up after leaving the page has no picture here any more (it isn't kept): say how to go on
            if (out.status === 'cancelled') say(status, `Claude was stopped before it finished, so nothing was read.${resume ? ' Choose the picture again to have it read.' : upgrade ? ' The in-browser draft is unchanged.' : ''}`);
            else say(status, `Claude couldn’t read the diagram: ${out.error || 'the request failed.'}${upgrade ? ' The in-browser draft is unchanged.' : ''}`, 'err');
            return;
          }
          kept = out.status === 'cancelled' ? 'the check pass was stopped' : `the check pass failed (${String(out.error || 'the request failed').replace(/\.$/, '')})`;
          break;
        }
        // the next pass: always one check (the skill's step 5: "do not skip"); a second only when the first changed
        // something and the checker still finds errors
        const last = passes[passes.length - 1];
        if (pass >= 3 || (pass === 2 && !(last.changed && last.errors > 0))) break;
        if (!pic) {
          if (pass === 1) kept = 'the check pass needs the picture, which isn’t kept when you leave the page. For a checked reading, choose the picture again and have Claude read it (a new reading)';
          break;
        }
        j.say('Checking Claude’s reading…');
        let overlay;
        try {
          overlay = await TMClaudeRead.overlay(pic.prep, last.result);
        } catch (e) {
          kept = `the check pass couldn’t be prepared (${e.message.replace(/\.$/, '')})`;
          break;
        }
        if (j.stopping) { kept = 'the check pass was stopped'; break; }
        pass++;
        body = { pass, of, width: pic.width, height: pic.height, images: [...pic.images, pic.sent(overlay)],
          model: TMClaudeRead.asSent(last.result), checks: last.rows.map(r => ({ level: r.level, text: r.text })) };
      }
      const best = bestPass(passes);
      const result = best.result;
      const passed = passes.map(p => p.pass);
      // what the check passes changed, up to the one kept (a pass that left the reading as it was changed nothing)
      const changes = passes.filter(p => p.pass > 1 && p.pass <= best.pass && p.changed).flatMap(p => (Array.isArray(p.result.changes) ? p.result.changes : []).filter(c => typeof c === 'string'));
      // a reading of the gridded picture gives positions in the picture's own pixels; the earlier single image, in its own
      const at = result.coordinates === 'source' ? src : sent;
      const input = upgrade && state.recon && state.recon.input ? clone(state.recon.input) : { kind: 'picture', file: name, hash: (image && image.hash) || null };
      let o;
      try {
        o = await TMReconstruct.fromModel(result, { sent: { w: at.w, h: at.h }, source: src, file: name, input, changes,
          passes: { run: passed, kept: best.pass, errors: passes.map(p => p.errors), stopped: kept || null },
          original: image ? { kind: 'picture', blob: image.blob, mediaType: image.mediaType || image.blob.type, name, size: [src.w, src.h] } : null,
          draft: upgrade ? { model: upgrade.model, skill: upgrade.recon && upgrade.recon.skill } : null });
      } catch (e) {
        console.error(e);
        say(status, `Claude’s reading couldn’t be checked: ${e.message}`, 'err');
        return;
      }
      // the picture read is now the source of the decomposition (the one waiting, when the browser couldn't read it)
      if (image && !image.source) { image.source = true; $('#imageActions').hidden = true; }
      setModel(o.model, { image, dfd: { read: null, fixes: [] }, recon: o.recon, original: o.original, drawio: o.drawio });
      if (upgrade) state.draftSnapshot = upgrade;
      persist(true);
      read = true;
      const m = state.model;
      const open = state.recon.uncertainties.filter(u => TO_CHECK.includes(u.tier) && u.state === 'open').length;
      const assumed = m.flows.filter(f => f.directionAssumed).length;
      const diffs = state.recon.claude && state.recon.claude.differences;
      const which = best.pass === 1 ? 'Claude’s first reading' : best.pass === 2 ? 'Claude’s checked reading' : 'Claude’s twice-checked reading';
      const how = passed.length > 1 ? ` in ${passed.length} passes (it checked its reading against the picture${passed.length > 2 ? ' twice' : ''})` : '';
      say(status, `Claude read ${name}${how}; the picture${checked ? ', enlarged parts of it and Claude’s reading drawn over it' : ' and enlarged parts of it'} were sent to Anthropic’s API. `
        + (kept ? `${which} is kept: ${kept}. ` : '')
        + `The reading was checked and written as a draw.io file: `
        + `${plural(m.elements.length, 'element')}, ${plural(m.flows.length, 'data flow')}${assumed ? ` (${assumed} with an assumed direction)` : ''}, ${plural(m.zones.length, 'trust zone')}.`
        + (upgrade ? ` Compared with the in-browser draft: ${plural(diffs || 0, 'difference')} to check.` : '')
        + ` ${plural(open, 'reading')} to check${needsCrownConfirm() ? '; confirm the crown jewels (step 3)' : ''}.`
        + (upgrade ? ' “Back to the in-browser draft” puts the draft back.' : '')
        + (resume && !/isn’t kept when you leave/.test(kept) ? ' (The picture isn’t kept when you leave the page.)' : ''), kept ? 'warn' : 'ok');
    } catch (e) {
      console.error(e);
      say(status, `Claude couldn’t read the diagram: ${e.message}`, 'err');
      forgetJob('decompose');
    } finally {
      if (pending && !jobs.leaving) release(pending.j, pending.out);   // (leaving: kept for the next page to pick up)
      if (pic) pic.prep.close();
      step.inert = false;
      setBusy(false);
      if (!read && !waiting() && state.model) {
        // nothing replaced what was on the page, and there is no picture waiting: show it again
        $('#stepDecomp').hidden = false;
        $('#stepRun').hidden = false;
      }
      renderUpgrade();
      if (read && upgrade) refocus(focused, null, false);
      else if (focused && focusLost()) focusTo(read ? '#systemName' : waiting() ? '#claudeReadBtn' : '#fileInput');
    }
  }

  // ---------------------------------------------------------------- the optional Claude reading of a picture (§7)

  // localStorage: "Don't ask again in this browser". A new key since the question names the enlarged parts and the
  // overlay too: a browser that agreed to the earlier wording (the picture only) is asked once more.
  const CLAUDE_PICTURE_KEY = 'threatsim.tm.claudePictureParts';
  /** Is the decomposition one the browser read from a picture it still has (the image, a PDF page, a slide's picture)? */
  const pictureDraft = () => !!(state.model && state.recon && state.recon.method === 'rules' && state.model.source && state.model.source.kind === 'raster'
    && state.image && state.image.source && state.original && state.original.kind === 'picture');

  /** The upgrade row in the comparison's head: the Claude button for a picture's draft, or the way back to the draft. */
  function renderUpgrade() {
    const row = $('#claudeUpgrade');
    const offer = !!(state.claude.available && pictureDraft());
    const back = !!(state.draftSnapshot && state.recon && state.recon.method === 'claude');
    $('#claudeUpgradeBtn').hidden = !offer;
    $('#draftBackBtn').hidden = !back;
    $('#claudeUpgradeNote').textContent = offer
      ? 'Sends the picture, enlarged parts of it and Claude’s reading drawn over it (for Claude to check its reading) to Anthropic’s API, and uses one of today’s Claude jobs. The in-browser draft stays available.'
      : back ? 'Claude’s reading is on show. The in-browser draft, with your changes to it, can be put back (Undo then brings Claude’s reading back).' : '';
    row.hidden = !(offer || back);
    betaClaudeHint(offer);
  }

  /** "Don't ask again in this browser" was ticked before. */
  function claudePictureOk() {
    try { return localStorage.getItem(CLAUDE_PICTURE_KEY) === 'yes'; } catch (_) { return false; }
  }
  /** The one-time question before a picture is first sent from this browser. Resolves to true to send it. */
  function confirmClaudePicture() {
    if (claudePictureOk()) return Promise.resolve(true);
    const d = $('#claudeDialog');
    if (d.open) return Promise.resolve(false);
    $('#claudeDialogRemember').checked = false;
    return new Promise(resolve => {
      d.returnValue = '';
      d.addEventListener('close', () => {
        const ok = d.returnValue === 'ok';
        if (ok && $('#claudeDialogRemember').checked) { try { localStorage.setItem(CLAUDE_PICTURE_KEY, 'yes'); } catch (_) { /* asked again next time */ } }
        resolve(ok);
      }, { once: true });
      d.showModal();
      $('#claudeDialogCancel').focus();
    });
  }

  /** "Read it with Claude" for a picture waiting to be read: the same one-time question first, as for the upgrade (§7). */
  async function readWithClaude() {
    if (state.busy || !state.image) return;
    if (!(await confirmClaudePicture())) { focusTo('#claudeReadBtn'); return; }
    await claudeRead();
  }

  /** "Draft not good enough? Read the picture with Claude": the draft as it is now kept in memory, then Claude reads the picture. */
  async function upgradeToClaude() {
    if (state.busy || !state.claude.available || !pictureDraft()) return;
    if (!(await confirmClaudePicture())) { focusTo('#claudeUpgradeBtn'); return; }
    if (state.busy || !pictureDraft()) return;
    const snapshot = {
      model: clone(state.model), recon: clone(state.recon), home: clone([...home]), original: state.original, fates: state.fates,
      drawio: state.drawio, fresh: !!(state.drawio && state.recon.rev === state.rev), dfd: { read: state.dfd.read, fixes: state.dfd.fixes },
      file: state.file, page: state.page, underPicture: state.underPicture,
    };
    await claudeRead(null, { upgrade: snapshot });
  }

  /** "Back to the in-browser draft": the draft as it was when Claude was asked (with the analyst's edits), one undoable step. */
  function backToDraft() {
    const snap = state.draftSnapshot;
    if (state.busy || !snap || !state.recon || state.recon.method !== 'claude') return;
    undoable({
      what: 'Claude’s reading',
      mutate: () => {
        state.model = clone(snap.model);
        state.recon = clone(snap.recon);
        state.original = snap.original;
        state.fates = snap.fates;
        state.drawio = null;
        state.crownTicks = null;
        home = new Map(clone(snap.home));
        return 'Back to the in-browser draft, as it was when Claude was asked (with your changes to it).';
      },
    });
    // the .drawio written for the draft stands for it again when the draft was unchanged since it was written
    if (snap.fresh) { state.drawio = snap.drawio; state.recon.rev = state.rev; } else state.recon.rev = null;
    persist();
    renderRecon();
    say($('#diagramStatus'), `Back to the in-browser draft of ${(state.recon.input && state.recon.input.file) || 'the picture'}. Undo puts Claude’s reading back.`, 'ok');
    focusTo('#review .dfd-item button');
    if (focusLost()) focusTo('#dfdPreview summary');
  }

  // ---------------------------------------------------------------- replacing or clearing a decomposition

  /** Ask before a decomposition with anything in it is replaced or cleared. Resolves to true to go ahead. */
  function confirmReplace(what, file) {
    const m = state.model;
    if (!m || !(m.elements.length || m.zones.length || m.flows.length || String(m.name || '').trim())) return Promise.resolve(true);
    const d = $('#replaceDialog');
    if (d.open) return Promise.resolve(false);
    const clear = what === 'clear';
    const typed = m.elements.some(e => !missingContext(e)) ? ', with the context filled in' : '';
    const has = `${plural(m.elements.length, 'element')}, ${plural(m.flows.length, 'data flow')} and ${plural(m.zones.length, 'trust zone')}${typed}`;
    const by = {
      file: `with the one read from ${file}`, example: 'with the example', blank: 'with a blank one',
      hand: `with a blank one, to fill in from the picture ${file}`, claude: `with Claude’s reading of the picture ${file}`,
    }[what];
    $('#replaceTitle').textContent = clear ? 'Clear the decomposition?' : 'Replace the current decomposition?';
    $('#replaceText').textContent = (clear
      ? `This removes the decomposition you are working on (${has}) from this page and from this browser.`
      : `This replaces the decomposition you are working on (${has}) ${by}.`)
      + ' It is kept only in this browser, so it can’t be brought back: save a copy first if you may need it.';
    $('#replaceOk').textContent = clear ? 'Clear it' : 'Replace it';
    say($('#replaceSaved'), '');
    return new Promise(resolve => {
      d.returnValue = '';
      d.addEventListener('close', () => resolve(d.returnValue === 'ok'), { once: true });
      d.showModal();
      $('#replaceCancel').focus();
    });
  }

  async function clearDecomposition() {
    if (state.busy || !(await confirmReplace('clear'))) return;
    if (TM_KEY) store.remove(TM_KEY);
    dropRun();
    clearImage();
    forgetModel();
    say($('#diagramStatus'), 'Cleared. Choose a diagram to start again.');
    $('#fileInput').focus();
  }

  /** The page without a decomposition, here or because another tab cleared it (a picture waiting to be read stays). */
  function forgetModel() {
    clearTimeout(saveTimer);
    saveTimer = 0;
    state.model = null;
    state.gen = '';
    state.saved = { gen: '', rev: 0 };
    state.result = null;
    state.marks = { events: new Map(), sequences: new Map() };
    state.review = null;
    state.lastRun = null;
    state.stale = false;
    state.undo = [];
    state.dfd = { read: null, fixes: [], result: null };
    if (state.image && state.image.source) clearImage();
    Object.assign(state, { recon: null, original: null, fates: null, drawio: null, file: null, page: null, underPicture: null, reach: null, crownTicks: null, draftSnapshot: null });
    renderPages(null);
    state.rev++;
    home = new Map();
    setModelImage(null);
    $('#dfdCheck').hidden = true;
    say($('#dfdStatus'), '');
    $('#keepBtn').hidden = true;
    $('#stepDecomp').hidden = true;
    if (!state.running) $('#stepRun').hidden = true;
    clearResults();
    say($('#editStatus'), '');
    updateRun();
  }

  /** Hide the results and their status lines; a run under way (another tab replaced the decomposition) keeps its own. */
  function clearResults() {
    if (state.running) return;
    $('#results').hidden = true;
    say($('#runStatus'), '');
    say($('#dlStatus'), '');
  }

  // ---------------------------------------------------------------- the decomposition

  /**
   * Show a decomposition. A new one gets an id of its own (and the run kept for the one it replaces goes); one
   * taken up again, restored or saved by another tab, keeps its id (gen). write false: it is kept as it is already.
   * show false: steps 3 and 4 stay as they are (a picture waiting to be read keeps them out of the way).
   * dfd: the DFD check's state kept with it (restored, or another tab's); without one the decomposition has just been
   * read, so the check runs on it and makes its fixes, which can be undone.
   */
  function setModel(model, { image = null, savedHome = null, gen = '', write = true, show = true, dfd, recon = null, original = null, fates = null, drawio = null } = {}) {
    if (dfd === undefined) {
      const r = fixed(model);
      if (r.fixes.length) {
        model = r.model;
        savedHome = null;   // where the fixed decomposition puts things
        write = true;
      } else if (r.changed) {   // tidied without a fix to undo (the ★ of an element marked as a crown jewel already)
        model = r.model;
        write = true;
      }
      state.dfd = { read: r.fixes.length ? clone(r.read) : null, fixes: r.fixes, result: null };
    } else {
      state.dfd = Object.assign(dfdOf(dfd), { result: null });
    }
    // a picture kept as the source of the decomposition before goes with it (unless this is a reading of it)
    if (state.image && state.image.source && (!image || image !== state.image)) clearImage();
    state.draftSnapshot = null;
    state.model = model;
    state.recon = recon || null;
    state.original = original || null;
    state.fates = fates || null;
    state.drawio = drawio || null;
    state.crownTicks = null;
    if (!recon) { state.file = null; state.underPicture = null; renderPages(null); }
    if (!gen) dropRun();
    state.gen = gen || newGen();
    state.result = null;
    state.marks = { events: new Map(), sequences: new Map() };
    state.review = null;
    state.lastRun = null;
    state.stale = false;
    state.undo = [];
    state.rev++;
    // the .drawio written for this model stands for it until the model changes (as-drawn: once its check's fixes are made)
    if (state.recon) state.recon.rev = state.drawio ? state.rev : null;
    if (state.recon && state.recon.method !== 'as-drawn') delete state.open.preview;   // the comparison opens after every new read
    setHome(model, savedHome);
    setModelImage(image);
    clearResults();
    say($('#editStatus'), '');
    say($('#dfdStatus'), '');
    if (write) persist();
    if (show) {
      $('#stepDecomp').hidden = false;
      $('#stepRun').hidden = false;
    }
    if (waiting()) $('#keepBtn').hidden = false;
    // a large decomposition is drawn in turns, so the page never stops answering for long (§10.1)
    renderDecomposition(undefined, { later: large(model) });
  }

  let saveTimer = 0;
  /** Keep the decomposition in this browser for this user: soon, or now. */
  function persist(now) {
    clearTimeout(saveTimer);
    saveTimer = 0;
    if (now) writeModel(); else saveTimer = setTimeout(writeModel, 300);
  }
  function writeModel() {
    saveTimer = 0;
    // signed in as someone else since this page opened (in another tab): don't file this decomposition under them
    if (!state.model || !TM_KEY || (window.Auth && window.Auth.user() !== USER)) return;
    // each save of a decomposition has the next number after the last one kept, whichever tab saved that
    const kept = store.get(TM_KEY);
    const last = n => (Number.isInteger(n) && n > 0 ? n : 0);
    const rev = Math.max(state.saved.gen === state.gen ? last(state.saved.rev) : 0,
      kept && kept.user === USER && kept.gen === state.gen ? last(kept.rev) : 0) + 1;
    const dfd = { read: state.dfd.read, fixes: state.dfd.read ? state.dfd.fixes : [] };
    if (state.recon) dfd.recon = TMReconstruct.forStorage(state.recon);
    if (!store.set(TM_KEY, { user: USER, gen: state.gen, rev, model: state.model, home: [...home], dfd })) {
      editNote('This browser won’t keep the decomposition between visits (storage is full or blocked). Save it as a file.', 'err');
      return;
    }
    state.saved = { gen: state.gen, rev };
  }

  // ---- other tabs of this page

  /** The id of the decomposition kept in this browser for this user (whichever tab saved it). */
  function keptGen() {
    const kept = TM_KEY ? store.get(TM_KEY) : null;
    return kept && kept.user === USER && typeof kept.gen === 'string' ? kept.gen : '';
  }

  let followLater = false;
  /**
   * Another tab of this page (the same user, the same browser) saved or cleared the decomposition: take that
   * up here, so this tab never saves an older copy over it. A tab out of sight does it when it is next shown.
   * An edit made in this tab that is about to be saved goes first (the other tabs then take it up), but a
   * decomposition replaced in another tab replaces this one, as was asked for there.
   */
  function follow() {
    if (!TM_KEY) return;
    if (document.hidden) { followLater = true; return; }
    followLater = false;
    const rec = store.get(TM_KEY);
    if (!rec) {
      if (state.model && state.saved.gen && state.saved.gen === state.gen) clearedElsewhere();
      return;
    }
    if (rec.user !== USER || !rec.model || !Array.isArray(rec.model.elements)) return;
    const gen = typeof rec.gen === 'string' ? rec.gen : '';
    const rev = Number.isInteger(rec.rev) ? rec.rev : 0;
    if (gen && gen === state.saved.gen && rev === state.saved.rev) return;   // the copy this tab has
    // a copy saved by an earlier version of this page has no id: take it as an edit of this decomposition
    const replaced = !!gen && gen !== state.gen;
    if (!replaced && saveTimer) return;
    let model;
    try { model = TMParse.finish(rec.model); } catch (_) { return; }
    clearTimeout(saveTimer);
    saveTimer = 0;
    if (replaced) {
      setModel(model, { savedHome: rec.home, gen, write: false, show: !waiting() && !state.busy, dfd: rec.dfd || null, recon: reconOf(rec.dfd) });
      state.saved = { gen, rev };
      if (!diagramBusy()) {
        say($('#diagramStatus'), waiting() ? `The decomposition was replaced in another tab of this page.${stillWaiting()}`
          : 'The decomposition was replaced in another tab of this page, so this tab shows the new one too.');
      }
      return;
    }
    state.saved = { gen: gen || state.gen, rev };
    state.model = model;
    state.dfd = Object.assign(dfdOf(rec.dfd), { result: null });
    state.recon = reconOf(rec.dfd);
    state.drawio = null;
    setHome(model, rec.home);
    dropUndo();
    state.rev++;
    renderDecomposition();
    markStale();
    editNote('Updated with the changes made in another tab of this page.');
  }

  // a diagram is being read here (its status line, with a Cancel, is in use)
  const diagramBusy = () => state.busy && !state.running;

  function clearedElsewhere() {
    forgetModel();
    if (!diagramBusy()) {
      say($('#diagramStatus'), waiting() ? `The decomposition was cleared in another tab of this page.${stillWaiting()}`
        : 'The decomposition was cleared in another tab of this page. Choose a diagram to start again.');
    }
  }

  /** The decomposition changed: keep it, check it again, and mark the results out of date until the next run. */
  function changed({ soon = false, keepUndo = false } = {}) {
    state.rev++;
    if (!keepUndo) dropUndo();
    persist();
    if (soon) scheduleCheck(); else renderCheck();
    markStale();
    if (state.recon) scheduleReach();
  }

  function markStale(text) {
    if (!state.result) return;
    const first = !state.stale;
    state.stale = true;
    if (!state.busy && (first || text)) say($('#runStatus'), text || STALE, 'warn');
  }

  // ---- the source layout

  const box = g => (g && [g.x, g.y, g.w, g.h].every(Number.isFinite) && g.w > 0 && g.h > 0 ? { x: g.x, y: g.y, w: g.w, h: g.h } : null);

  /** Note where the diagram put every zone and element, or take the note kept with a saved decomposition. */
  function setHome(model, saved) {
    home = new Map();
    if (Array.isArray(saved)) {
      const ids = new Set([...model.zones, ...model.elements].map(x => x.id));
      for (const [id, h] of saved.filter(Array.isArray)) {
        if (ids.has(id) && h && typeof h === 'object') home.set(id, { geometry: box(h.geometry), parent: h.parent || null, zone: h.zone || null });
      }
      return;
    }
    for (const z of model.zones) home.set(z.id, { geometry: box(z.geometry), parent: z.parent || null });
    for (const e of model.elements) home.set(e.id, { geometry: box(e.geometry), zone: e.zone || null });
  }

  /**
   * The DFD keeps the diagram's own layout while every element is where the diagram drew it. An element moved
   * to another zone, or in a zone moved into another, loses its position (so the DFD is laid out
   * automatically) until it is back, or in the zone its position is drawn in (where the DFD check would put it);
   * the rest of the layout is kept meanwhile.
   */
  function applyLayout() {
    const m = state.model;
    const zoneById = new Map(m.zones.map(z => [z.id, z]));
    const placed = new Map();
    const zoneInPlace = id => {
      if (!id) return true;
      if (placed.has(id)) return placed.get(id);
      placed.set(id, false);   // guards a parent cycle
      const z = zoneById.get(id), h = home.get(id);
      const ok = !!z && !!h && (z.parent || null) === (h.parent || null) && zoneInPlace(z.parent);
      placed.set(id, ok);
      return ok;
    };
    for (const z of m.zones) {
      const h = home.get(z.id);
      if (h) z.geometry = zoneInPlace(z.id) ? box(h.geometry) : null;
    }
    // the innermost zone in place whose box holds a point
    const sized = m.zones.filter(z => z.geometry).sort((a, b) => a.geometry.w * a.geometry.h - b.geometry.w * b.geometry.h);
    const drawnIn = g => {
      if (!g) return undefined;
      const c = { x: g.x + g.w / 2, y: g.y + g.h / 2 };
      const z = sized.find(o => c.x >= o.geometry.x && c.x <= o.geometry.x + o.geometry.w && c.y >= o.geometry.y && c.y <= o.geometry.y + o.geometry.h);
      return z ? z.id : null;
    };
    for (const e of m.elements) {
      const h = home.get(e.id);
      if (!h) continue;
      const zone = e.zone || null;
      e.geometry = zoneInPlace(e.zone) && (zone === (h.zone || null) || zone === drawnIn(h.geometry)) ? box(h.geometry) : null;
    }
  }

  function renderSource() {
    const m = state.model;
    if (!m) return;
    const how = state.recon && state.recon.method === 'claude' ? `Read by Claude from ${(state.recon.input && state.recon.input.file) || m.source.file || 'the picture'}`
      : state.recon && state.recon.method === 'rules' ? `Rebuilt from ${(state.recon.input && state.recon.input.file) || m.source.file || 'the diagram'} in this browser`
      : state.recon && state.recon.method === 'as-drawn' ? `Read as drawn from ${(state.recon.input && state.recon.input.file) || m.source.file || 'the diagram'}` : {
      parsed: `Read from ${m.source.file || 'the diagram'}`,
      claude: `Read by Claude from the picture ${m.source.file || ''} — check it against the picture`,
      manual: m.source.kind === 'image' ? `Decomposed by hand from the picture ${m.source.file || ''}` : 'Built by hand',
    }[m.source.method] || 'Decomposition';
    const loose = m.elements.filter(e => !e.geometry);
    const drawn = m.elements.some(e => e.geometry || (home.get(e.id) || {}).geometry);
    let layout = '';
    if (m.elements.length && !loose.length) {
      layout = translated() ? ' The data-flow diagram (.pptx) keeps the arrangement of the draw.io file it was read back from.'
        : redrawn() ? ' The data-flow diagram (.pptx) keeps the arrangement the DFD check below redrew in CSA notation.'
        : ' The data-flow diagram (.pptx) keeps the source layout.';
    }
    else if (m.elements.length && !drawn) layout = ' The data-flow diagram (.pptx) is laid out automatically.';
    else if (m.elements.length) {
      const one = loose.length === 1;
      const zoneById = new Map(m.zones.map(z => [z.id, z]));
      // the zone whose move took an element's place: the outermost zone round it with no position (null: its zone has one)
      const movedZone = e => {
        let top = null;
        for (let z = zoneById.get(e.zone), seen = new Set(); z && !seen.has(z.id) && !z.geometry; z = zoneById.get(z.parent)) { seen.add(z.id); top = z; }
        return top;
      };
      const loneZone = z => !(z.parent && zoneById.has(z.parent));
      // why each has no place (added; given none by the diagram; moved out of its zone, or to another; in a zone moved
      // into another, or taken out of the zone it sat in), and where the preview puts it: in its zone, with its zone,
      // or, outside every zone, below the diagram
      const reasonOf = e => {
        const h = home.get(e.id);
        if (!h) return 'added';
        if (!h.geometry) return 'none';
        if ((e.zone || null) !== (h.zone || null)) return e.zone ? 'moved' : 'out';
        const z = movedZone(e);
        return !z ? 'moved' : loneZone(z) ? 'zone-out' : 'zone-in';
      };
      const whereOf = e => {
        if (!e.zone || !zoneById.has(e.zone)) return 'below';
        const z = movedZone(e);
        return !z ? 'room' : loneZone(z) ? 'with-below' : 'with-inside';
      };
      const count = (list, f) => list.reduce((n, e) => n.set(f(e), (n.get(f(e)) || 0) + 1), new Map());
      const why = count(loose, reasonOf), at = count(loose, whereOf);
      const zonesOf = r => new Set(loose.filter(e => reasonOf(e) === r).map(e => movedZone(e).id)).size;
      const zonesAt = k => new Set(loose.filter(e => whereOf(e) === k).map(e => movedZone(e).id)).size;
      const reasons = [why.has('added') ? 'added' : '', why.has('none') ? 'given no position by the diagram' : '',
        why.has('out') ? `moved out of ${why.get('out') === 1 ? 'its zone' : 'their zones'}` : '', why.has('moved') ? 'moved to another zone' : '',
        why.has('zone-in') ? `in ${zonesOf('zone-in') === 1 ? 'a zone' : 'zones'} moved into another` : '',
        why.has('zone-out') ? `in ${zonesOf('zone-out') === 1 ? 'a zone taken out of the zone it sat in' : 'zones taken out of the zones they sat in'}` : ''].filter(Boolean);
      const kinds = [...at.keys()];
      const where = kinds.length > 1
        ? `each ${['room', 'with-inside', 'with-below', 'below'].filter(k => at.has(k)).map(k => ({ room: 'where there is room in its zone (making room if a zone is full)',
          'with-inside': 'with its zone, inside the zone it was moved into', 'with-below': 'with its zone, below the diagram', below: 'below the diagram if it is in none' })[k]).join(', or ')},`
        : kinds[0] === 'room' ? `${one ? 'it' : 'them'} where there is room in ${one ? 'its zone (making room if the zone is full)' : 'their zones (making room if a zone is full)'}`
          : kinds[0] === 'with-inside' ? `${one ? 'it' : 'them'} with ${one ? 'its zone' : zonesAt('with-inside') > 1 ? 'their zones' : 'their zone'}, inside the ${zonesAt('with-inside') > 1 ? 'zones they were' : 'zone it was'} moved into,`
            : kinds[0] === 'with-below' ? `${one ? 'it' : 'them'} with ${one ? 'its zone' : zonesAt('with-below') > 1 ? 'their zones' : 'their zone'}, below the diagram,`
              : `${one ? 'it' : 'them'} below the diagram, outside every zone,`;
      const added = why.has('added'), moved = ['out', 'moved', 'zone-in', 'zone-out'].some(r => why.has(r));
      const back = added || moved ? ` ${added ? `Remove what you added${moved ? ' and put back what you moved' : ''}` : 'Put back what you moved'} to keep the source layout.` : '';
      layout = ` The data-flow diagram (.pptx) is laid out automatically, because ${namesOf(loose)} ${one ? 'has' : 'have'} no place in the`
        + ` source layout (${reasons.length > 1 ? `${reasons.slice(0, -1).join(', ')}, or ${reasons[reasons.length - 1]}` : reasons[0]}); the preview below puts ${where}`
        + ` and keeps everything else in its own zone.${back}`;
    }
    $('#sourceLine').textContent = `${how.trim()}.${layout}`;
  }

  const nameOf = e => String(e.label || '').trim() || 'Unnamed element';
  const zoneLabel = z => (z ? String(z.label || '').trim() || 'Unnamed trust zone' : '');
  function namesOf(list) {
    const names = list.slice(0, 3).map(e => `"${nameOf(e)}"`);
    if (list.length > 3) return `${names.join(', ')} and ${list.length - 3} more`;
    return names.length > 1 ? `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}` : names[0];
  }

  /** Zones in nesting order, with their depth. A zone no walk from the top reaches (a parent cycle) still comes, last. */
  function zoneTree() {
    const zones = state.model.zones;
    const ids = new Set(zones.map(z => z.id));
    const kids = new Map();
    for (const z of zones) {
      const p = ids.has(z.parent) && z.parent !== z.id ? z.parent : null;
      if (!kids.has(p)) kids.set(p, []);
      kids.get(p).push(z);
    }
    const out = [], seen = new Set();
    const walk = (parent, depth) => {
      for (const z of kids.get(parent) || []) {
        if (seen.has(z.id)) continue;
        seen.add(z.id);
        out.push({ zone: z, depth });
        walk(z.id, depth + 1);
      }
    };
    walk(null, 0);
    for (const z of zones) {
      if (seen.has(z.id)) continue;
      seen.add(z.id);
      out.push({ zone: z, depth: 0 });
      walk(z.id, 1);
    }
    return out;
  }
  const zoneText = t => `${'\u00a0\u00a0'.repeat(t.depth)}${t.depth ? '└ ' : ''}${zoneLabel(t.zone)}`;

  /** A zone and every zone inside it. */
  function subtreeOf(id) {
    const out = new Set([id]);
    for (let grew = true; grew;) {
      grew = false;
      for (const z of state.model.zones) if (!out.has(z.id) && out.has(z.parent)) { out.add(z.id); grew = true; }
    }
    return out;
  }

  /** A zone list's options, nested zones indented under their parents; for a zone's own "Inside" list (own), without it and the zones inside it. */
  function zoneOptions(selected, own, tree = zoneTree()) {
    const skip = own ? subtreeOf(own) : null;
    return [el('option', { value: '', text: '— none —', selected: !selected }),
      ...tree.filter(t => !skip || !skip.has(t.zone.id))
        .map(t => el('option', { value: t.zone.id, text: zoneText(t), selected: t.zone.id === selected }))];
  }

  /**
   * Draw the whole editor. Keyboard focus stays on the control with the same data-key (or moves to focusKey),
   * with its caret, and each table keeps its horizontal scroll, so a redraw doesn't move the user.
   * later: a large decomposition just read is drawn in turns (§10.1): the editor with the first rows of each table, then
   * the check, then the DFD, then the rest of the rows, ROWS_TURN at a time.
   */
  function renderDecomposition(focusKey, { later = false } = {}) {
    const m = state.model;
    const editor = $('#editor');
    const active = document.activeElement;
    const key = focusKey || (active && editor.contains(active) && active.dataset.key) || '';
    let caret = null;
    if (!focusKey && key) {
      try { if (typeof active.selectionStart === 'number') caret = [active.selectionStart, active.selectionEnd]; } catch (_) { /* no caret */ }
    }
    const scroll = {};
    for (const s of editor.querySelectorAll('[data-scroll]')) scroll[s.dataset.scroll] = s.scrollLeft;

    const tree = zoneTree();
    const nameInput = el('input', { type: 'text', value: m.name || '', placeholder: 'e.g. Customer Portal', id: 'systemName', 'data-key': 'name',
      on: { input: e => { m.name = e.target.value; changed({ soon: true }); } } });
    const head = el('div', { class: 'editor-head' },
      el('label', { class: 'field', for: 'systemName' }, 'Name of the system (used in the deliverables)', nameInput));
    const rest = later ? [] : null;
    editor.replaceChildren(head, zonesSection(tree, rest), elementsSection(tree, rest), flowsSection(rest), toolsRow());

    for (const s of editor.querySelectorAll('[data-scroll]')) if (scroll[s.dataset.scroll]) s.scrollLeft = scroll[s.dataset.scroll];
    const target = key && editor.querySelector(`[data-key="${CSS.escape(key)}"]`);
    if (target) {
      target.focus({ preventScroll: true });
      if (caret) { try { target.setSelectionRange(caret[0], caret[1]); } catch (_) { /* not a text field */ } }
      reveal(target);
    }
    renderSource();
    if (later) inTurns([() => renderCheck(undefined, { preview: false }), renderPreview, ...rowTurns(rest)]);
    else {
      inTurns([]);
      renderCheck();
    }
  }

  // ---- a large decomposition drawn in turns, so the page keeps answering while it is drawn (§10.1)
  const large = m => m.elements.length + m.flows.length > 120;
  const pause = () => new Promise(r => setTimeout(r, 1));   // (1 ms: see inTurns)
  const ROWS_FIRST = 40, ROWS_TURN = 60;
  let turns = [], turnTimer = 0;
  /**
   * Run each of fns in a task of its own, in order (those still waiting from before are dropped). Each waits 1 ms, not
   * 0: a timer of the page's that is already due then runs first, and the page is drawn between turns.
   */
  function inTurns(fns) {
    clearTimeout(turnTimer);
    turnTimer = 0;
    turns = fns.slice();
    nextTurn();
  }
  function nextTurn() {
    if (turnTimer || !turns.length) return;
    turnTimer = setTimeout(() => {
      turnTimer = 0;
      const fn = turns.shift();
      try { fn(); } finally { nextTurn(); }
    }, 1);
  }
  const drawing = () => !!turnTimer;

  /**
   * A table's body. With rest (a large decomposition drawn in turns), only its first ROWS_FIRST rows now; the others
   * are left in rest for rowTurns.
   */
  function rowsBody(items, make, rest) {
    const now = rest && items.length > ROWS_FIRST ? items.slice(0, ROWS_FIRST) : items;
    const body = el('tbody', {}, now.map(make));
    if (now !== items) rest.push({ body, all: items, items: items.slice(ROWS_FIRST), make });
    return body;
  }
  /** The turns that add the rows left out of the tables, ROWS_TURN at a time (those since removed are not added). */
  function rowTurns(rest) {
    const out = [];
    for (const r of rest) {
      for (let i = 0; i < r.items.length; i += ROWS_TURN) {
        const chunk = r.items.slice(i, i + ROWS_TURN);
        out.push(() => { if (r.body.isConnected) r.body.append(...chunk.filter(x => r.all.includes(x)).map(r.make)); });
      }
    }
    return out;
  }

  /** Scroll a control into view when it is off-screen, or behind the status bar at the foot of the window. */
  function reveal(n) {
    const r = n.getBoundingClientRect();
    const bar = $('#editStatus').getBoundingClientRect();
    const bottom = bar.height && bar.top < window.innerHeight ? bar.top : window.innerHeight;
    if (r.top < 0 || r.bottom > bottom) n.scrollIntoView({ block: 'center' });
  }

  /** An editor section: a <details> whose summary carries the count, open by default when short. */
  function section(key, title, count, ...body) {
    const open = key in state.open ? state.open[key] : key === 'elements' || count <= 12;
    const d = el('details', { class: 'ed-section', open, 'data-section': key },
      el('summary', {}, el('h3', {}, title, el('span', { class: 'count', text: String(count) }))), ...body);
    d.addEventListener('toggle', () => { state.open[key] = d.open; });
    return d;
  }

  /** A button's handlers that act once: not again on the second click of a double-click, or while Enter is held. */
  const once = fn => ({
    click: ev => { if (ev.detail > 1) return; fn(); },
    keydown: ev => { if (ev.repeat && (ev.key === 'Enter' || ev.key === ' ')) ev.preventDefault(); },
  });

  /** A Remove button (acting once, so it doesn't remove the row that moves up under it). */
  function removeButton(key, aria, name, fn) {
    return el('button', { type: 'button', text: 'Remove', 'data-key': key, 'data-aria': aria, 'aria-label': aria.replace('{name}', name), on: once(fn) });
  }

  function zonesSection(tree, rest) {
    const m = state.model;
    return section('zones', 'Trust zones', m.zones.length,
      el('p', {}, 'Each zone is a trust boundary (CSA §3.2 Task C). Flows between zones are where the threats that matter most are.'),
      m.zones.length ? el('div', { class: 'table-scroll', 'data-scroll': 'zones' }, el('table', { class: 'edit', id: 'zonesTable' },
        el('thead', {}, el('tr', {}, el('th', { text: 'Zone' }), el('th', { text: 'Inside' }), el('th', { class: 'num', text: 'Elements' }), el('th', {}))),
        rowsBody(m.zones, z => zoneRow(z, tree), rest))) : el('p', { class: 'empty', text: 'No trust zones yet.' }),
      el('div', { class: 'ed-add' }, el('button', { type: 'button', text: 'Add a zone', 'data-key': 'add:zone', on: { click: addZone } })));
  }

  function zoneRow(z, tree) {
    const key = f => `z:${z.id}:${f}`;
    return el('tr', { 'data-zone': z.id },
      el('td', {}, el('input', { type: 'text', class: 'w-label', value: z.label, 'aria-label': 'Zone name', 'data-key': key('label'),
        on: { input: e => { z.label = e.target.value; renamedZone(z); renamedHere(z.id); changed({ soon: true }); } } })),
      el('td', {}, el('select', { class: 'w-zone', 'data-zones': 'parent', 'data-key': key('parent'),
        'data-aria': 'Zone that {name} sits in', 'aria-label': `Zone that ${zoneLabel(z)} sits in`,
        on: { change: e => { z.parent = e.target.value || null; movedZone(); } } }, zoneOptions(z.parent, z.id, tree))),
      el('td', { class: 'num', 'data-count': '' }, String(state.model.elements.filter(e => e.zone === z.id).length)),
      el('td', { class: 'del' }, removeButton(key('remove'), 'Remove zone {name}', zoneLabel(z), () => removeZone(z))));
  }

  function flagSelect(value, key, aria, name, onChange) {
    const v = value === true ? 'yes' : value === false ? 'no' : '';
    return el('select', { class: 'w-flag', 'data-key': key, 'data-aria': aria, 'aria-label': aria.replace('{name}', name),
      on: { change: e => onChange(e.target.value === 'yes' ? true : e.target.value === 'no' ? false : null) } },
    FLAG.map(([val, text]) => el('option', { value: val, text, selected: val === v })));
  }

  /**
   * The attributes of the box a table scrolls in. A long one is drawn only when it is on screen (CSS .long), and holds
   * the height its rows are likely to take meanwhile, so the page's length doesn't jump when it is scrolled to.
   */
  function longTable(rows, rowHeight, key = 'elements') {
    const long = rows > 40;
    return { class: long ? 'table-scroll long' : 'table-scroll', 'data-scroll': key,
      style: long ? `contain-intrinsic-size: auto ${40 + rows * rowHeight}px` : null };
  }

  function elementsSection(tree, rest) {
    const m = state.model;
    return section('elements', 'Elements', m.elements.length,
      el('p', {}, 'External entities, processes, clusters of processes and data stores (CSA Figure 3). "Crown jewel" and "AI element" are worked out from the context unless you set them. A crown jewel is marked with a star on the DFD; AI elements also get the MAESTRO / ATLAS pass.'),
      m.elements.length ? el('div', longTable(m.elements.length, 44), el('table', { class: 'edit', id: 'elementsTable' },
        el('thead', {}, el('tr', {}, ['Element', 'Type', 'Trust zone', 'What it does', 'Data it holds', 'Authentication', 'Trust', 'Crown jewel', 'AI element', '']
          .map(h => el('th', { text: h })))),
        rowsBody(m.elements, e => elementRow(e, tree), rest))) : el('p', { class: 'empty', text: 'No elements yet.' }),
      el('div', { class: 'ed-add' }, el('button', { type: 'button', text: 'Add an element', 'data-key': 'add:element', on: { click: addElement } })));
  }

  function elementRow(e, tree) {
    const key = f => `e:${e.id}:${f}`;
    const name = nameOf(e);
    const ctx = (f, label, placeholder) => el('td', {}, el('textarea', { class: 'w-ctx', rows: 1, 'data-key': key(f),
      'data-aria': `${label} — {name}`, 'aria-label': `${label} — ${name}`, placeholder,
      value: e.context[f] || '', on: { input: ev => { e.context[f] = ev.target.value; noteEdit('element', e, 'context'); markMissing(e); changed({ soon: true }); } } }));
    return el('tr', { 'data-el': e.id, class: missingContext(e) ? 'missing' : null },
      el('td', {}, el('input', { type: 'text', class: 'w-label', value: e.label, 'aria-label': 'Element name', 'data-key': key('label'),
        on: { input: ev => { e.label = ev.target.value; noteEdit('element', e, 'label'); renamedElement(e); renamedHere(e.id); changed({ soon: true }); } } })),
      el('td', {}, el('select', { class: 'w-type', 'data-key': key('type'), 'data-aria': 'Type of {name}', 'aria-label': `Type of ${name}`,
        on: { change: ev => { e.type = ev.target.value; noteEdit('element', e, 'type'); changed(); } } },
      TMParse.TYPES.map(t => el('option', { value: t, text: TMParse.TYPE_LABELS[t], selected: t === e.type })))),
      el('td', {}, el('select', { class: 'w-zone', 'data-zones': 'element', 'data-key': key('zone'),
        'data-aria': 'Trust zone of {name}', 'aria-label': `Trust zone of ${name}`,
        on: { change: ev => { e.zone = ev.target.value || null; movedElement(); } } }, zoneOptions(e.zone, null, tree))),
      ctx('purpose', 'What it does', 'What it does'),
      ctx('sensitivity', 'Data it holds', 'e.g. Restricted — PII'),
      ctx('auth', 'How it authenticates', 'e.g. SSO with MFA'),
      ctx('trust', 'How far it is trusted', 'e.g. Untrusted external'),
      el('td', {}, flagSelect(e.crownJewel, key('crown'), 'Crown jewel — {name}', name, v => { e.crownJewel = v; noteEdit('element', e, 'crownJewel'); if (v === true) settleCrown(); state.crownTicks = null; changed(); })),
      el('td', {}, flagSelect(e.ai, key('ai'), 'AI element — {name}', name, v => { e.ai = v; noteEdit('element', e, 'ai'); changed(); })),
      el('td', { class: 'del' }, removeButton(key('remove'), 'Remove {name}', name, () => removeElement(e))));
  }

  const missingContext = e => !['purpose', 'sensitivity', 'auth', 'trust'].some(k => String(e.context[k] || '').trim());
  const rowOf = (kind, id) => document.querySelector(`#editor tr[data-${kind}="${CSS.escape(id)}"]`);
  function markMissing(e) {
    const tr = rowOf('el', e.id);
    if (tr) tr.classList.toggle('missing', missingContext(e));
  }

  function flowsSection(rest) {
    const m = state.model;
    return section('flows', 'Data flows', m.flows.length,
      el('p', {}, 'Directed connections between elements (CSA §3.2 Task B), labelled with the protocol or data they carry.'),
      m.flows.length ? el('div', longTable(m.flows.length, 40, 'flows'), el('table', { class: 'edit', id: 'flowsTable' },
        el('thead', {}, el('tr', {}, ['From', 'To', 'Label', 'Direction', '', ''].map(h => el('th', { text: h })))),
        rowsBody(m.flows, flowRow, rest))) : el('p', { class: 'empty', text: m.elements.length < 2 ? 'Add at least two elements to draw a data flow.' : 'No data flows yet.' }),
      el('div', { class: 'ed-add' }, el('button', { type: 'button', text: 'Add a data flow', 'data-key': 'add:flow', disabled: m.elements.length < 2, on: { click: addFlow } })));
  }

  const OTHER_END = { source: 'target', target: 'source' };

  /**
   * A flow's From or To list: every element but the one at the flow's other end, so a flow always joins two
   * elements (one drawn from an element to itself would be left out of the model, and noted, on every reload).
   */
  function endOptions(f, side) {
    const other = f[OTHER_END[side]];
    return state.model.elements.filter(e => e.id !== other || e.id === f[side])
      .map(e => el('option', { value: e.id, text: nameOf(e), selected: e.id === f[side] }));
  }

  /**
   * A From or To list holds only its chosen element until it is about to be used (focus, pointer, a key): a diagram of
   * 150 elements would otherwise put tens of thousands of options on the page at every render.
   */
  function fillEnd(sel, f, side) {
    if (sel.dataset.full) return;
    sel.dataset.full = '1';
    sel.replaceChildren(...endOptions(f, side));
    sel.value = f[side];
  }
  function chosenOnly(f, side) {
    const e = state.model.elements.find(x => x.id === f[side]);
    return e ? [el('option', { value: e.id, text: nameOf(e), selected: true })] : endOptions(f, side);
  }

  function flowRow(f) {
    const key = k => `f:${f.id}:${k}`;
    // a change to one end changes what the other end's list offers (not the list in use)
    const end = side => {
      const fill = ev => fillEnd(ev.currentTarget, f, side);
      return el('select', { class: 'w-flow', 'data-end': side, 'data-key': key(side),
        on: { focus: fill, pointerdown: fill, mousedown: fill, keydown: fill,
          change: ev => { f[side] = ev.target.value; refreshEnds(f, [OTHER_END[side]]); refreshFlowNote(f); nameFlow(f); changed(); } } }, chosenOnly(f, side));
    };
    const tr = el('tr', { 'data-flow': f.id },
      el('td', {}, end('source')),
      el('td', {}, end('target')),
      el('td', {}, el('input', { type: 'text', class: 'w-label', value: f.label, placeholder: 'e.g. HTTPS / API', 'data-key': key('label'),
        on: { input: ev => { f.label = ev.target.value; noteEdit('flow', f, 'label'); nameFlow(f); renamedHere(f.id); changed({ soon: true }); } } })),
      el('td', {}, el('div', { class: 'dir' },
        el('label', { class: 'chk' }, el('input', { type: 'checkbox', checked: !!f.bidirectional, 'data-key': key('both'),
          on: { change: ev => { f.bidirectional = ev.target.checked; noteEdit('flow', f, 'direction'); changed(); } } }), 'both ways'),
        el('button', { type: 'button', text: 'Reverse', 'data-key': key('reverse'), title: 'Swap From and To',
          on: once(() => reverseFlow(f)) }))),
      el('td', { class: 'note', 'data-note': '' }, flowNote(f)),
      el('td', { class: 'del' }, el('button', { type: 'button', text: 'Remove', 'data-key': key('remove'), on: once(() => removeFlow(f)) })));
    nameFlow(f, tr);
    return tr;
  }

  /** What tells one data flow from another in words: its ends, and its label when it has one. */
  function flowWords(f) {
    const end = id => `"${nameOf(state.model.elements.find(e => e.id === id) || { label: '' })}"`;
    const chars = Array.from(String(f.label || '').trim());
    const label = chars.length > 60 ? chars.slice(0, 59).join('') + '…' : chars.join('');
    return { from: end(f.source), to: end(f.target), ends: `from ${end(f.source)} to ${end(f.target)}`, label: label ? ` "${label}"` : '' };
  }

  /** The names a flow's controls give screen readers say which flow they belong to; kept current as the flow changes. */
  function nameFlow(f, tr = rowOf('flow', f.id)) {
    if (!tr) return;
    const w = flowWords(f);
    const names = {
      source: `From — the data flow${w.label} ${w.ends}`,
      target: `To — the data flow${w.label} ${w.ends}`,
      label: `Label of the data flow ${w.ends}`,
      both: `both ways — the data flow${w.label} ${w.ends}`,
      reverse: `Reverse the data flow${w.label} ${w.ends}`,
      remove: `Remove the data flow${w.label} ${w.ends}`,
    };
    for (const [k, name] of Object.entries(names)) {
      const n = tr.querySelector(`[data-key="${CSS.escape(`f:${f.id}:${k}`)}"]`);
      if (n) n.setAttribute('aria-label', name);
    }
  }

  /** Rebuild a flow's From or To lists (sides) in place, after the other end changed. */
  function refreshEnds(f, sides) {
    const tr = rowOf('flow', f.id);
    for (const side of sides) {
      const s = tr && tr.querySelector(`select[data-end="${side}"]`);
      if (!s) continue;
      if (s.dataset.full) s.replaceChildren(...endOptions(f, side)); else s.replaceChildren(...chosenOnly(f, side));
      s.value = f[side];
    }
  }

  function reverseFlow(f) {
    [f.source, f.target] = [f.target, f.source];
    if (f.bidirectional) {
      // a two-way flow runs both ways whichever end is From: swapping them says nothing about its direction, so a
      // direction that was assumed stays assumed (and its question open)
      refreshEnds(f, ['source', 'target']);
      nameFlow(f);
      changed();
      editNote(`Swapped From and To: the data flow still runs both ways${f.directionAssumed ? ' (its direction is still assumed: confirm it under Check the reading, or untick “both ways”)' : ''}.`, 'ok');
      return;
    }
    noteEdit('flow', f, 'direction');
    refreshEnds(f, ['source', 'target']);
    nameFlow(f);
    changed();
    editNote(`Reversed the data flow: it now runs ${flowWords(f).ends}.`, 'ok');
  }

  const crosses = f => {
    const a = state.model.elements.find(e => e.id === f.source), b = state.model.elements.find(e => e.id === f.target);
    return !!(a && b && (a.zone || null) !== (b.zone || null));
  };
  const flowNote = f => (crosses(f) ? 'crosses a trust boundary' : '');
  function refreshFlowNote(f) {
    const tr = rowOf('flow', f.id);
    const cell = tr && tr.querySelector('[data-note]');
    if (cell) cell.textContent = flowNote(f);
  }

  function toolsRow() {
    const contextInput = el('input', { type: 'file', accept: '.json,application/json', hidden: true, on: { change: e => loadContext(e.target.files[0], e.target) } });
    return el('div', { class: 'ed-tools' },
      el('button', { type: 'button', 'data-key': 'tool:save', text: 'Save the decomposition (.json)', on: { click: () => saveDecomposition() } }),
      el('button', { type: 'button', 'data-key': 'tool:context', 'data-idle': '', disabled: state.busy, text: 'Load component context (.json)',
        title: 'A JSON object keyed by element name or id: { "Database": { "purpose": …, "sensitivity": …, "auth": …, "trust": … } }',
        on: { click: () => contextInput.click() } }), contextInput,
      el('span', { class: 'spacer' }),
      el('button', { type: 'button', class: 'link', 'data-key': 'tool:clear', 'data-idle': '', disabled: state.busy, text: 'Clear the decomposition',
        on: { click: clearDecomposition } }));
  }

  // ---- edits that change what other controls show: updated in place, so nothing the user is on is redrawn

  /** An element was renamed: the flow lists that name it, and the labels its own row gives screen readers. */
  function renamedElement(e) {
    for (const o of document.querySelectorAll(`#editor select[data-end] option[value="${CSS.escape(e.id)}"]`)) o.textContent = nameOf(e);
    relabel(rowOf('el', e.id), nameOf(e));
    for (const f of state.model.flows) if (f.source === e.id || f.target === e.id) nameFlow(f);
  }
  /** Named in the table: a name Claude gave it ("… (assumed)", a review row) is settled, as naming it in the row does. */
  function renamedHere(id) {
    for (const u of (state.recon && state.recon.uncertainties) || []) {
      if (u.field === 'label' && u.modelId === id && u.state === 'open' && /^CLAUDE-(NAMED|ASSUMED-LABEL|ASSUMED-ZONE)$/.test(u.rule)) u.state = 'changed';
    }
  }
  function renamedZone(z) {
    const t = zoneTree().find(x => x.zone === z);
    for (const o of document.querySelectorAll(`#editor select[data-zones] option[value="${CSS.escape(z.id)}"]`)) o.textContent = t ? zoneText(t) : zoneLabel(z);
    relabel(rowOf('zone', z.id), zoneLabel(z));
  }
  function relabel(tr, name) {
    if (tr) for (const n of tr.querySelectorAll('[data-aria]')) n.setAttribute('aria-label', n.dataset.aria.replace('{name}', name));
  }

  /** An element moved to another zone: the zone counts, the flows' boundary notes, and the layout. */
  function movedElement() {
    applyLayout();
    for (const tr of document.querySelectorAll('#editor tr[data-zone]')) {
      const cell = tr.querySelector('[data-count]');
      if (cell) cell.textContent = String(state.model.elements.filter(e => e.zone === tr.dataset.zone).length);
    }
    for (const f of state.model.flows) refreshFlowNote(f);
    renderSource();
    changed();
  }

  /** A zone moved into another: the zone lists, and the layout. */
  function movedZone() {
    applyLayout();
    refreshZoneSelects();
    renderSource();
    changed();
  }

  /** Rebuild the zone lists whose zones changed, leaving the others (and the one in use) alone. */
  function refreshZoneSelects() {
    const m = state.model;
    const tree = zoneTree();
    for (const s of document.querySelectorAll('#editor select[data-zones]')) {
      const tr = s.closest('tr');
      const zone = s.dataset.zones === 'parent' ? m.zones.find(z => z.id === tr.dataset.zone) : null;
      const item = zone || m.elements.find(e => e.id === tr.dataset.el);
      if (!item) continue;
      const value = (zone ? zone.parent : item.zone) || '';
      const opts = zoneOptions(value, zone ? zone.id : null, tree);
      const same = s.options.length === opts.length && opts.every((o, i) => s.options[i].value === o.value && s.options[i].textContent === o.textContent);
      if (!same) s.replaceChildren(...opts);
      if (s.value !== value) s.value = value;
    }
  }

  // ---- the DFD check (js/tm-dfdcheck.js): the fixes it made, and what is left to look at

  /** A decomposition just read, checked and fixed: { model, fixes, read, changed }. Should the check fail, it stays as read. */
  function fixed(model) {
    try {
      const r = DfdCheck.check(model, { fix: true });
      return { model: r.model, fixes: r.fixes, read: model, changed: r.changed };
    } catch (e) {
      console.error(e);
      return { model, fixes: [], read: model, changed: false };
    }
  }

  /** The reconstruction's record kept with a decomposition, checked (or null). */
  const reconOf = d => (d && typeof d === 'object' && d.recon && window.TMReconstruct ? TMReconstruct.validRecord(clone(d.recon)) : null);

  /** The DFD check's state as it was kept with a decomposition (in this browser, or by another tab): what can be used of it. */
  function dfdOf(d) {
    const ok = d && typeof d === 'object' && d.read && typeof d.read === 'object' && Array.isArray(d.read.elements) && Array.isArray(d.read.zones);
    const fixes = ok && Array.isArray(d.fixes) ? d.fixes.filter(f => f && typeof f === 'object' && typeof f.code === 'string' && typeof f.text === 'string') : [];
    return { read: fixes.length ? d.read : null, fixes };
  }

  // the fixes that redraw the layout: while they stand, the advice on what is left speaks of the layout the check drew
  const LAYOUT_FIXES = new Set(DfdCheck.LAYOUT);
  const redrawn = () => translated() || state.dfd.fixes.some(f => LAYOUT_FIXES.has(f.code));

  /** What the DFD check did with the decomposition just read, said after the line that says it was read. */
  function checkSaid() {
    const r = state.dfd.result;
    if (!r) return '';
    const n = state.dfd.fixes.length, left = r.counts.errors + r.counts.warnings;
    return ` The DFD check ${n ? `fixed ${plural(n, 'thing')}` : 'had nothing to fix'} and ${left ? `lists ${plural(left, 'thing')} to look at` : 'found nothing to look at'} (step 3).`;
  }

  let checkTimer = 0;
  const scheduleCheck = () => { clearTimeout(checkTimer); checkTimer = setTimeout(() => renderCheck(), 250); };

  // The panel's live region says what is left when that changes as the decomposition is edited: at the end of the turn,
  // and only if the editor's status bar doesn't speak in it (that says what the edit did; one voice is enough).
  let saidTimer = 0, editTurn = false;
  function announce(text) {
    clearTimeout(saidTimer);
    if (!editTurn) saidTimer = setTimeout(() => { $('#dfdSaid').textContent = text; }, 0);
  }
  function quiet() {
    clearTimeout(saidTimer);
    $('#dfdSaid').textContent = '';   // (so the same words, said later, are heard again)
    if (!editTurn) { editTurn = true; setTimeout(() => { editTurn = false; }, 0); }
  }
  const leftSaid = c => (c.errors + c.warnings
    ? `DFD check: ${andJoin([c.errors ? plural(c.errors, 'error') : '', c.warnings ? plural(c.warnings, 'warning') : ''])} left to look at.`
    : 'DFD check: nothing is left to look at.');

  // what several findings of a kind say together, and the control in the editor their buttons go to
  const N = n => n.toLocaleString('en');
  const GROUP = {
    'zone-mismatch': n => `${N(n)} elements are in a trust zone other than the one the diagram draws them in`,
    'outside-own-zone': n => `${N(n)} elements are drawn outside their trust zone`,
    'inside-other-zone': n => `${N(n)} elements are drawn inside a trust zone they aren’t assigned to`,
    overlap: n => `${N(n)} pairs of elements overlap`,
    isolated: n => `${N(n)} elements have no data flow`,
    'no-zone': n => `${N(n)} elements are outside every trust zone`,
    'empty-zone': n => `${N(n)} trust zones hold nothing`,
    'unlabelled-flow': n => `${N(n)} data flows have no label`,
    'no-context': n => `${N(n)} elements have no context`,
    unnamed: n => `${N(n)} elements have no name in the diagram`,
    'unnamed-zone': n => `${N(n)} trust zones have no name`,
    'duplicate-name': n => `${N(n)} names are each used by more than one element`,
    straddles: n => `${N(n)} elements straddle the border of a trust zone`,
    'sticks-out': n => `${N(n)} elements stick out of their trust zone`,
    'zones-overlap': n => `${N(n)} pairs of trust zones overlap`,
    'no-name': n => `${N(n)} elements have no name`,
  };
  // the findings whose own words say more than the names on their buttons: listed one by one under the group
  const DETAIL = new Set(['zone-mismatch', 'outside-own-zone', 'inside-other-zone', 'overlap', 'duplicate-name', 'straddles', 'sticks-out',
    'zones-overlap', 'duplicate-id', 'unknown-parent', 'unknown-zone', 'bad-type', 'flow-end', 'flow-loop']);
  const FIELD = { 'zone-mismatch': 'zone', 'outside-own-zone': 'zone', 'inside-other-zone': 'zone', straddles: 'zone', 'sticks-out': 'zone',
    'no-zone': 'zone', 'unknown-zone': 'zone', 'bad-type': 'type', 'no-context': 'purpose', 'unknown-parent': 'parent', 'zones-overlap': 'parent',
    'flow-end': 'source', 'flow-loop': 'target' };
  const ADD = { 'no-elements': 'add:element', 'no-flows': 'add:flow', 'no-zones': 'add:zone' };
  const andJoin = a => listOf(a.filter(Boolean));
  const weight = list => list.reduce((n, f) => n + (f.count || 1), 0);   // a finding may stand for several (overlaps counted together)

  /** Check the decomposition as it stands (its fixes are made once, when it is read) and show what the check finds. */
  function renderCheck(focusKey, { preview = true } = {}) {
    clearTimeout(checkTimer);
    const m = state.model;
    const panel = $('#dfdCheck');
    if (!m) { panel.hidden = true; return; }
    const active = document.activeElement;
    const key = focusKey || (active && panel.contains(active) && active.dataset.key) || '';
    let r = null;
    try { r = DfdCheck.check(m, { fix: false, redrawn: redrawn() }); } catch (e) { console.error(e); }
    state.dfd.result = r;
    panel.hidden = false;
    if (!r) {
      $('#dfdCounts').replaceChildren();
      $('#dfdSummary').textContent = 'The DFD check couldn’t run on this decomposition. The threat model can still be run.';
      for (const id of ['#dfdFixes', '#dfdFindings', '#dfdNotes']) $(id).replaceChildren();
      renderRecon();
      updateRun();
      return;
    }
    const c = r.counts;
    $('#dfdCounts').replaceChildren(...[plural(c.zones, 'trust zone'), plural(c.elements, 'element'), plural(c.flows, 'data flow'),
      c.flows ? `${c.crossing} ${c.crossing === 1 ? 'crosses' : 'cross'} a trust boundary` : '']
      .filter(Boolean).map(t => el('span', { class: 'chip', text: t })));
    const summary = summaryOf(m, r);
    if ($('#dfdSummary').textContent !== summary) $('#dfdSummary').textContent = summary;
    // heard when what is left changes as the decomposition is edited, and only that; not when one has just been read
    // (or put back): the status line that says so has said what the check did, so it isn't said twice
    const left = `${c.errors} ${c.warnings}`;
    if (!state.dfd.seen) { clearTimeout(saidTimer); $('#dfdSaid').textContent = ''; }
    else if (state.dfd.left !== left) announce(leftSaid(c));
    state.dfd.left = left;
    state.dfd.seen = true;
    $('#dfdFixes').replaceChildren(...fixesBlock());
    $('#dfdFindings').replaceChildren(...findingsBlock(r));
    $('#dfdNotes').replaceChildren(...notesBlock(r.notes));
    renderRecon();
    if (preview) renderPreview();
    const target = key && panel.querySelector(`[data-key="${CSS.escape(key)}"]`);
    if (target) target.focus({ preventScroll: true });
    updateRun();
  }

  /** What is left to look at, in a sentence that claims only what the checks that ran can tell. */
  function summaryOf(m, r) {
    const c = r.counts, n = state.dfd.fixes.length, left = c.errors + c.warnings;
    // (made when the decomposition was read, or since, by Apply the fixes or Redraw anyway: said the same way)
    const made = n ? `The DFD check made ${plural(n, 'fix', 'fixes')} (below). ` : '';
    if (left) {
      const what = andJoin([c.errors ? plural(c.errors, 'error') : '', c.warnings ? plural(c.warnings, 'warning') : '']);
      // the run needs an element; past that, nothing the check lists stops it
      const run = !m.elements.length ? 'Add at least one element to run the model.'
        : `${left === 1 ? 'It doesn’t' : 'None of them'} stop${left === 1 ? '' : 's'} the threat model from running: it uses the decomposition as it stands.`;
      return `${made}Left to look at: ${what}. ${run}`;
    }
    // nothing left: there are elements, data flows and zones (or a warning would say so), each element has a flow, and
    // each but an external entity is in a zone (one outside them is usual, so it isn't a warning)
    const outside = m.elements.filter(e => !e.zone && e.type === 'entity');
    const zones = outside.length
      ? `, and all but the external ${outside.length === 1 ? 'entity' : 'entities'} ${namesOf(outside)} sit in a trust zone (external entities are usually outside them)`
      : ' and sits in a trust zone';
    return `${made}Nothing is left to look at: every element is joined by a data flow${zones}.`;
  }

  /** "a; b and c", or the first three and how many more: what the fixes would do, said after "Applying the fixes would". */
  function wouldList(fixes) {
    const say = fixes.map(f => f.would || f.text.replace(/\.$/, ''));
    if (say.length > 3) return `${say.slice(0, 3).join('; ')}; and make ${plural(say.length - 3, 'more change')}`;
    return say.length > 1 ? `${say.slice(0, -1).join('; ')} and ${say[say.length - 1]}` : say.join('');
  }

  /**
   * The fixes the check made (when the decomposition was read, or since, on asking), with Undo; when none stand, the ones
   * it would make, with Apply; and the redraw of the layout it held back (it would add geometry problems in all), with a
   * button to make it anyway.
   */
  function fixesBlock() {
    const d = state.dfd, out = [];
    const head = (title, count, buttons) => el('div', { class: 'dfd-block-head' },
      el('h4', {}, title, el('span', { class: 'count', text: String(count) })), buttons.length ? el('div', { class: 'dfd-acts' }, buttons) : null);
    const button = (key, text, fn, extra) => el('button', Object.assign({ type: 'button', 'data-key': key, 'data-idle': '', disabled: state.busy, text, on: once(fn) }, extra || {}));
    if (d.fixes.length) {
      out.push(el('div', { class: 'dfd-block' },
        head('Fixes made by the DFD check', d.fixes.length, [button('dfd:undo', 'Undo the fixes', undoFixes, { 'aria-describedby': 'dfdUndoNote' })]),
        el('ul', { class: 'dfd-list' }, d.fixes.map(f => el('li', { class: 'dfd-item done' }, el('p', { class: 't', text: f.text })))),
        el('p', { class: 'note', id: 'dfdUndoNote', text: 'Undo puts back the zones and the layout as the diagram had them; your other edits stay.' })));
    }
    const w = wouldFix();
    const can = d.fixes.length ? [] : w.fixes;
    const held = redrawn() ? null : w.held;   // (once a redraw stands, Undo is the way back)
    if (!can.length && !held) return out;
    const buttons = [], lines = [];
    if (can.length) {
      buttons.push(button('dfd:apply', 'Apply the fixes', () => applyFixes(false)));
      lines.push(el('p', { text: `The zones and the layout are as the diagram has them. Applying the fixes would ${wouldList(can)}.` }));
    }
    if (held) {
      buttons.push(button('dfd:redraw', `Redraw in CSA notation anyway (${held.short})`, () => applyFixes(true), { 'aria-describedby': 'dfdHeldNote' }));
      lines.push(el('p', { id: 'dfdHeldNote', text: `The check kept the diagram’s own layout. ${held.text}` }));
    }
    out.push(el('div', { class: 'dfd-block' }, head('Not fixed', can.length + (held ? 1 : 0), buttons), ...lines));
    return out;
  }

  /**
   * What the check would do with the decomposition as it stands: its fixes, and a redraw of the layout it would hold back.
   * The dry run (the layout, redrawn and weighed) is made again only when what it rests on changes: the page, the ids,
   * where the zones and elements are drawn, the zone each is in, the types, whether each has a name, and the flows'
   * ends (a structural error stops the fixes). Names never move the layout: the dry run has a token for each, put back
   * as the names stand; and the ★ a label may end with is worked out on its own, from the labels (no layout needed).
   */
  let would = { key: '', fixes: [], held: null };
  const STAR = /\s*★\s*$/u;
  const named = x => !!String(x.label || '').trim();
  const token = (kind, i) => `⟦${kind}${i}⟧`;   // ⟦e12⟧: no name holds it
  function wouldFix() {
    const m = state.model;
    const key = JSON.stringify([m.page, m.source && m.source.method, m.zones.map(z => [z.id, z.parent, z.geometry, named(z)]),
      m.elements.map(e => [e.id, e.type, e.zone, e.geometry, named(e)]), m.flows.map(f => [f.id, f.source, f.target])]);
    if (key !== would.key) {
      const dry = clone(m);
      dry.zones.forEach((z, i) => { if (named(z)) z.label = token('z', i); });
      dry.elements.forEach((e, i) => { if (named(e)) e.label = token('e', i); });
      let r = null;
      try { r = DfdCheck.check(dry, { fix: true }); } catch (_) { /* nothing to offer */ }
      would = { key, fixes: r ? r.fixes : [], held: r ? r.held : null };
    }
    // the names as the check says them: an element's without the ★ it reads as the crown-jewel mark
    const names = new Map();
    m.zones.forEach((z, i) => names.set(token('z', i), String(z.label || '').trim()));
    m.elements.forEach((e, i) => {
      const label = String(e.label || ''), bare = label.replace(STAR, '');
      names.set(token('e', i), (e.crownJewel !== false && STAR.test(label) && bare.trim() ? bare : label).trim());
    });
    const put = s => (typeof s === 'string' ? s.replace(/⟦[ez]\d+⟧/g, t => (names.has(t) ? names.get(t) : t)) : s);
    const starred = m.elements.filter(e => STAR.test(String(e.label || '')));
    let stars = [];
    if (starred.length) {
      try {
        stars = DfdCheck.check({ zones: [], flows: [], elements: starred.map(e => ({ id: e.id, label: e.label, type: e.type, crownJewel: e.crownJewel, context: {} })) },
          { fix: true }).fixes.filter(f => f.code === 'star');
      } catch (_) { /* nothing to offer */ }
    }
    return { fixes: stars.concat(would.fixes.map(f => Object.assign({}, f, { text: put(f.text), would: put(f.would) }))), held: would.held };
  }

  /** The findings, errors first, each kind with what to do and buttons to the rows they are about. */
  function findingsBlock(r) {
    const m = state.model;
    const index = { elements: new Map(m.elements.map(e => [e.id, e])), zones: new Map(m.zones.map(z => [z.id, z])), flows: new Map(m.flows.map(f => [f.id, f])) };
    const out = [];
    for (const [level, title] of [['error', 'Errors'], ['warning', 'Warnings']]) {
      const list = r.findings.filter(f => f.level === level);
      if (!list.length) continue;
      const groups = new Map();
      for (const f of list) {
        const k = `${f.code}\n${f.fixAll || f.fix}`;   // one kind, said with one fix
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push(f);
      }
      out.push(el('div', { class: 'dfd-block' },
        el('h4', {}, el('span', { class: `dfd-level ${level === 'error' ? 'err' : 'warn'}`, text: title }), el('span', { class: 'count', text: N(weight(list)) })),
        el('ul', { class: 'dfd-list' }, [...groups.values()].map(fs => findingItem(fs, level, index)))));
    }
    return out;
  }

  function findingItem(fs, level, index) {
    const f0 = fs[0], code = f0.code, n = weight(fs);
    const cls = `dfd-item ${level === 'error' ? 'err' : 'warn'}`;
    const go = goButtons(fs, index);
    if (n === 1) return el('li', { class: cls }, el('p', { class: 't', text: f0.text }), el('p', { class: 'f', text: f0.fix }), go);
    const head = GROUP[code] ? GROUP[code](n) : `${N(n)} like this: ${f0.text}`;
    const listed = fs.filter(f => !f.count).slice(0, 8);
    const detail = DETAIL.has(code) ? el('ul', {}, listed.map(f => el('li', { text: f.text })),
      n > listed.length ? el('li', { text: `and ${N(n - listed.length)} more` }) : null) : null;
    return el('li', { class: cls }, el('p', { class: 't' }, el('strong', { text: head }), '.'), detail, el('p', { class: 'f', text: f0.fixAll || f0.fix }), go);
  }

  /**
   * Buttons that go to the editor row (and control) each finding is about: its elements, else its zones, else its flows.
   * Twelve show, twelve more on asking; past those, how many more there are is said.
   */
  function goButtons(fs, index) {
    const m = state.model;
    const targets = [], seen = new Set();
    let past = 0;
    const add = (k, label) => {
      if (seen.has(k)) return;
      seen.add(k);
      if (targets.length < 24) targets.push([k, label]); else past++;
    };
    for (const f of fs) {
      const field = FIELD[f.code];
      // a data flow needs two elements (the editor's Add a data flow waits for them): with one, the button adds the second
      const to = f.code === 'no-flows' && m.elements.length < 2 ? 'add:element' : ADD[f.code];
      if (to) add(to, { 'add:element': 'Add an element', 'add:flow': 'Add a data flow', 'add:zone': 'Add a zone' }[to]);
      else if (f.code === 'no-crown-jewel') { if (m.elements.length) add(`e:${m.elements[0].id}:crown`, 'Mark the crown jewels'); }
      else if (f.refs.elements.length) {
        for (const id of f.refs.elements) {
          const e = index.elements.get(id);
          if (e) add(`e:${id}:${field || 'label'}`, nameOf(e));
        }
      } else if (f.refs.zones.length) {
        for (const id of f.refs.zones) {
          const z = index.zones.get(id);
          if (z) add(`z:${id}:${field === 'parent' ? 'parent' : 'label'}`, zoneLabel(z));
        }
      } else {
        for (const id of f.refs.flows) {
          const fl = index.flows.get(id);
          if (fl) { const w = flowWords(fl); add(`f:${id}:${field || 'label'}`, `${w.from} to ${w.to}`.replace(/"/g, '')); }
        }
      }
    }
    if (!targets.length) return null;
    const button = ([k, label]) => {
      const action = k.startsWith('add:') || /crown$/.test(k);
      const short = Array.from(label).length > 40 ? Array.from(label).slice(0, 39).join('') + '…' : label;
      return el('button', { type: 'button', 'data-key': `go:${k}`, text: action ? label : short,
        title: action ? label : `Go to ${label} in the editor`, 'aria-label': action ? `${label}: go to it in the editor` : `Go to ${label} in the editor`,
        on: { click: () => goTo(k) } });
    };
    const box = el('div', { class: 'dfd-go' }, targets.slice(0, 12).map(button));
    const rest = past ? el('span', { class: 'note', text: `and ${N(past)} more` }) : null;
    if (targets.length > 12) {
      const more = el('button', { type: 'button', text: `Show ${targets.length - 12} more`, 'data-key': `more:${targets[0][0]}`,
        on: { click: () => { const shown = targets.slice(12).map(button); more.replaceWith(...shown); shown[0].focus(); } } });
      box.append(more);
    }
    if (rest) box.append(rest);
    return box;
  }

  /** Open the editor's section, go to the control a finding is about, and mark its row for a moment. */
  function goTo(key) {
    const [kind, id] = key.split(':');
    const section = kind === 'add' ? `${id}s` : { e: 'elements', z: 'zones', f: 'flows' }[kind];
    const d = $(`#editor details[data-section="${section}"]`);
    if (d && !d.open) { d.open = true; state.open[section] = true; }
    const n = $(`#editor [data-key="${CSS.escape(key)}"]`);
    if (!n) return;
    n.focus({ preventScroll: true });
    n.scrollIntoView({ block: 'center' });
    const tr = n.closest('tr');
    if (tr) {
      tr.classList.remove('dfd-flash');
      void tr.offsetWidth;   // so the mark shows again on a second visit
      tr.classList.add('dfd-flash');
      setTimeout(() => tr.classList.remove('dfd-flash'), 2000);
    }
  }

  function notesBlock(notes) {
    if (!notes.length) return [];
    const d = el('details', { class: 'dfd-notes', open: state.open.notes !== false },
      el('summary', {}, `Notes from reading the diagram (${notes.length})`), el('ul', {}, notes.map(t => el('li', { text: t }))));
    d.addEventListener('toggle', () => { state.open.notes = d.open; });
    return [d];
  }

  /**
   * The preview, and the picture the decomposition was made from. Claude's reading is compared with its picture side by
   * side (the skill's last step), the preview open by default. A picture decomposed by hand, or one with nothing drawn
   * from it yet, stands on its own above the editor, full width, whatever the preview does.
   */
  function renderPreview() {
    const m = state.model;
    const d = $('#dfdPreview');
    const picture = !!(state.modelImage && m && m.source.kind === 'image');
    const beside = picture && m.source.method === 'claude' && (m.elements.length > 0 || m.zones.length > 0);
    const fig = $('#pictureFig'), slot = beside ? $('#dfdCompare') : $('#pictureSlot');
    if (fig.parentNode !== slot) slot.prepend(fig);
    fig.hidden = !picture;
    $('#pictureBox').hidden = !picture || beside;
    // what was read from a draw.io file or a deck, beside the DFD rebuilt from it (§6.4)
    const wire = !beside && !!state.recon && (!!(state.original || state.recon.scene) || !!state.recon.skillInput) && state.recon.method !== 'claude';
    $('#dfdCompare').classList.toggle('two', beside || wire);
    $('#dfdCompare').classList.toggle('stacked', $('#stackBtn').getAttribute('aria-pressed') === 'true');
    const want = 'preview' in state.open ? state.open.preview : beside || translated();
    const opening = want && !d.open;   // (its toggle event draws the DFD, in a turn of its own)
    if (d.open !== want) { d.dataset.auto = String(want); d.open = want; }
    if (d.open) { if (!opening) drawDfd(); if (wire) drawWire(); else $('#wireFig').hidden = true; }
  }

  function drawDfd() {
    const m = state.model;
    const frame = $('#dfdFrame');
    if (!m) return;
    if (!m.elements.length && !m.zones.length) {
      frame.replaceChildren(el('p', { class: 'dfd-empty', text: 'Nothing to draw yet: add the zones, elements and data flows below.' }));
      $('#dfdCaption').textContent = 'The DFD';
      return;
    }
    let svg;
    try { svg = DfdCheck.toSvg(m, state.recon ? { legend: true, marks: marksOnDfd() } : {}); } catch (e) {
      console.error(e);
      frame.replaceChildren(el('p', { class: 'dfd-empty', text: 'The DFD couldn’t be drawn.' }));
      return;
    }
    if ($('#dfdZoom').getAttribute('aria-pressed') === 'true') svg.style.width = `${svg.viewBox.baseVal.width}px`;
    frame.replaceChildren(svg);
    markZonesChecked();
    if (lit) highlight(lit);
    const loose = [...m.zones, ...m.elements].filter(x => !box(x.geometry)).length;
    // the diagram's own layout: a redraw held back, or one undone (the check would make it again)
    const w = wouldFix(), own = !redrawn() && (!!w.held || w.fixes.some(f => LAYOUT_FIXES.has(f.code)));
    $('#dfdCaption').textContent = !loose ? (own ? 'The DFD, in the diagram’s own layout' : 'The DFD as checked')
      : loose === m.zones.length + m.elements.length ? 'The DFD, laid out automatically (nothing here has a position from a diagram)'
        : `The DFD as checked, with ${plural(loose, 'zone or element', 'zones or elements')} that ${loose === 1 ? 'has' : 'have'} no place in the diagram put where there is room`;
  }

  /**
   * Put back what the DFD check fixed (when the decomposition was read, or since, on asking): each element's zone (where it
   * is still in the zone the check put it in), the positions of the zones and elements, the page, and a label it took a ★
   * from. Other edits stay.
   */
  function undoFixes() {
    const d = state.dfd, m = state.model;
    if (!d.read || !m || state.busy) return;
    const zonesRead = new Map(d.read.zones.map(z => [z.id, z])), elsRead = new Map(d.read.elements.map(e => [e.id, e]));
    const zoneIds = new Set(m.zones.map(z => z.id));
    const els = new Map(m.elements.map(e => [e.id, e]));
    for (const f of d.fixes) {
      const e = els.get(f.element);
      if (!e) continue;
      if (f.code === 'zone' && (e.zone || null) === (f.to || null) && (!f.from || zoneIds.has(f.from))) e.zone = f.from || null;
      const r = elsRead.get(e.id);
      if (f.code === 'star' && r && e.crownJewel === true && String(r.label).replace(/\s*★\s*$/u, '') === e.label) {
        e.label = r.label;
        e.crownJewel = typeof r.crownJewel === 'boolean' ? r.crownJewel : null;
      }
    }
    for (const z of m.zones) { const r = zonesRead.get(z.id); if (r) home.set(z.id, { geometry: box(r.geometry), parent: r.parent || null }); }
    for (const e of m.elements) { const r = elsRead.get(e.id); if (r) home.set(e.id, { geometry: box(r.geometry), zone: r.zone || null }); }
    m.page = d.read.page && typeof d.read.page === 'object' ? clone(d.read.page) : null;
    applyLayout();
    const n = d.fixes.length;
    state.dfd = { read: null, fixes: [], result: null };
    afterFixes('dfd:apply', `Put back the decomposition as read: the ${plural(n, 'fix', 'fixes')} the DFD check made ${n === 1 ? 'is' : 'are'} undone.`);
  }

  /**
   * Make the DFD check's fixes on the decomposition as it stands (after Undo, or on one kept as it was read); always: with
   * the layout redrawn even where that adds geometry problems (as the user asked). Fixes made on top of standing ones
   * are undone with them.
   */
  function applyFixes(always) {
    const m = state.model;
    if (!m || state.busy) return;
    let r;
    try { r = DfdCheck.check(m, { fix: true, redraw: always ? 'always' : 'auto' }); } catch (e) {
      console.error(e);
      say($('#dfdStatus'), `The fixes couldn’t be made: ${e.message}`, 'err');
      return;
    }
    if (!r.fixes.length) { say($('#dfdStatus'), 'There is nothing to fix.'); return; }
    const d = state.dfd;
    state.dfd = d.read && d.fixes.length ? { read: d.read, fixes: d.fixes.concat(r.fixes), result: null } : { read: clone(m), fixes: r.fixes, result: null };
    state.model = r.model;
    // where the fixed decomposition puts what has a place; what has none keeps the place it had
    for (const z of r.model.zones) if (box(z.geometry)) home.set(z.id, { geometry: box(z.geometry), parent: z.parent || null });
    for (const e of r.model.elements) if (box(e.geometry)) home.set(e.id, { geometry: box(e.geometry), zone: e.zone || null });
    afterFixes('dfd:undo', always ? `Redrew the diagram in CSA notation, as you asked: ${plural(r.fixes.length, 'fix', 'fixes')}. Undo the fixes to keep the diagram’s own layout.`
      : `Applied the DFD check’s ${plural(r.fixes.length, 'fix', 'fixes')}.`);
  }

  /** After Undo or Apply: the decomposition is kept, shown and checked again, and keyboard focus goes to the button that undoes it. */
  function afterFixes(focusKey, text) {
    state.rev++;
    dropUndo();
    persist();
    renderDecomposition();
    markStale();
    say($('#dfdStatus'), text, 'ok');
    const b = $(`#dfdCheck [data-key="${CSS.escape(focusKey)}"]`);
    if (b) b.focus();
    else if (focusLost()) focusTo('#dfdDownload');
  }

  const slugOf = m => String(m.name || 'system').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'system';

  // The decomposition both files are written from: one for each revision, so that the component context is keyed by the
  // ids the draw.io file gives the elements (finish() names what has no id), whichever is downloaded first.
  let filed = { rev: -1, of: null, model: null };
  function fileModel() {
    if (filed.rev !== state.rev || filed.of !== state.model) filed = { rev: state.rev, of: state.model, model: TMParse.finish(clone(state.model)) };
    return filed.model;
  }

  /**
   * The DFD as a draw.io file in CSA notation (what draw.io opens), or the component context that goes with it: the
   * cyber-threat-modelling skill's parser reads only each shape's label, style and size in a draw.io file, so it takes the
   * context (--context) from this file, keyed by the ids in the draw.io one. The two names start alike, to go together.
   */
  async function downloadDfd(what) {
    const m = state.model;
    if (!m) return;
    const slug = slugOf(m);
    if (state.recon && what !== 'context') {
      try {
        if (what === 'drawio') {
          const xml = await currentDrawio();
          save(new Blob([xml], { type: 'application/xml' }), `${slug}-dfd.drawio`);
          say($('#dfdStatus'), `Saved ${slug}-dfd.drawio: the DFD in CSA notation, written and read back for the threat model (each element’s context is in its properties). `
            + 'The cyber-threat-modelling skill’s reader takes types from the shapes and zones from where they are drawn; it reads a two-way flow as one-way.', 'ok');
        } else if (what === 'png') {
          say($('#dfdStatus'), 'Drawing the preview…', 'busy');
          const blob = await TMReconstruct.preview({ recon: state.recon, original: state.original, fates: state.fates || state.recon.fates }, m);
          save(blob, `${slug}-dfd-preview.png`);
          say($('#dfdStatus'), `Saved ${slug}-dfd-preview.png: what was read above, the data-flow diagram and its legend below.`, 'ok');
        } else if (what === 'skill') {
          // the build's own, in the diagram's coordinates, unless the layout or what is drawn was changed since (§6.5):
          // confirming the crown jewels, a name, a type, context or a direction is carried over onto it
          const since = TMReconstruct.editedSinceBuild(state.recon, m);
          const edited = since === null ? state.recon.rev !== state.rev || state.undo.length > 0 : since;
          const j = TMReconstruct.skillJson(state.recon, m, { edited });
          save(new Blob([`${JSON.stringify(j, null, 2)}\n`], { type: 'application/json' }), `${slug}-model.json`);
          say($('#dfdStatus'), `Saved ${slug}-model.json: the DFD skill’s editable source (${edited ? 'the decomposition as it stands, in layout coordinates' : 'in the diagram’s own coordinates'}).`, 'ok');
        } else if (what === 'summary') {
          const text = TMReconstruct.summary(state.recon, m, { reachInfo: state.reach });
          let copied = false;
          if (navigator.clipboard && navigator.clipboard.writeText) { try { await navigator.clipboard.writeText(text); copied = true; } catch (_) { copied = false; } }
          if (copied) say($('#dfdStatus'), 'Copied the summary.', 'ok');
          else {
            const box = $('#dfdDeliver');
            box.hidden = false;
            const range = document.createRange();
            range.selectNodeContents(box);
            const sel = window.getSelection();
            sel.removeAllRanges();
            sel.addRange(range);
            say($('#dfdStatus'), 'The summary is selected below: press Ctrl+C (⌘C on a Mac) to copy it.', 'warn');
          }
        }
      } catch (e) {
        console.error(e);
        say($('#dfdStatus'), `That couldn’t be written: ${e.message}`, 'err');
      }
      return;
    }
    const json = what === 'context';
    const name = json ? `${slug}-dfd-context.json` : `${slug}-dfd.drawio`;
    try {
      const fm = fileModel();
      if (json) save(new Blob([`${JSON.stringify(DfdCheck.toContext(fm), null, 2)}\n`], { type: 'application/json' }), name);
      else save(new Blob([DfdCheck.toDrawio(fm)], { type: 'application/xml' }), name);
      say($('#dfdStatus'), json
        ? `Saved ${name}: each element’s name, type and context, keyed by its id in ${slug}-dfd.drawio. Give the two files together to a `
          + 'threat-modelling tool that reads only the shapes, such as the cyber-threat-modelling skill. That skill rates an element a crown '
          + 'jewel by words in its name and context (restricted, PII, payment, credential…), not by the ★ or the Crown jewel setting.'
        : `Saved ${name}: the DFD in CSA notation, with each element’s context in its properties; it opens in draw.io. A threat-modelling `
          + 'tool that reads only the shapes, such as the cyber-threat-modelling skill, takes each element’s type from its shape and its '
          + 'trust zone from where it is drawn, but not the properties: give it the component context file too.', 'ok');
    } catch (e) {
      console.error(e);
      say($('#dfdStatus'), `The ${json ? 'component context' : 'draw.io'} file couldn’t be written: ${e.message}`, 'err');
    }
  }

  // ---------------------------------------------------------------- the reconstruction (js/tm-reconstruct.js, SPEC2 §6)

  // a rebuilt diagram (by the rules, or Claude's reading): its crown jewels are confirmed before Run, its comparison opens
  const translated = () => !!(state.recon && (state.recon.method === 'rules' || state.recon.method === 'claude'));
  const AS_DRAWN_KEY = USER ? `threatsim.tm.asDrawn:${USER}` : '';
  /** File names this user chose to read as drawn, in this browser. */
  function asDrawnNames() { try { const v = JSON.parse(localStorage.getItem(AS_DRAWN_KEY) || '[]'); return Array.isArray(v) ? v.filter(x => typeof x === 'string') : []; } catch (_) { return []; } }
  function rememberAsDrawn(name, on) {
    if (!AS_DRAWN_KEY) return;
    const list = asDrawnNames().filter(n => n !== name);
    if (on) list.push(name);
    try { localStorage.setItem(AS_DRAWN_KEY, JSON.stringify(list.slice(-50))); } catch (_) { /* not remembered */ }
  }

  let readCtl = null;   // the reading under way: its AbortController
  /**
   * Read a diagram file through TMReconstruct: the job line in #diagramStatus says each stage, with Cancel. Resolves to
   * the outcome, or null when it was cancelled or failed (said in the status line).
   */
  async function reconstruct(file, opts = {}) {
    const status = $('#diagramStatus');
    readCtl = new AbortController();
    const ctl = readCtl;
    const cancel = el('button', { type: 'button', id: 'readCancel', text: 'Cancel', on: { click: () => ctl.abort() } });
    let stage = '';
    // each stage is said in the job line; the download shows a determinate bar (§6.1). The live region speaks only at
    // the start, for a stage that lasts more than 5 s, and at the end.
    let bar = null, since = 0, spoken = '';
    const live = $('#diagramLive');
    const onStage = (s, text, p) => {
      if (s !== stage) { since = performance.now(); }
      stage = s;
      status.dataset.stage = s;
      if (s === 'load' && p && p.total) {
        if (!bar) bar = el('progress', { class: 'load-bar', max: '100', 'aria-label': 'Loading the picture reader' });
        const pct = Math.min(100, Math.round((p.loaded / p.total) * 100));
        bar.value = pct;
        bar.setAttribute('aria-valuenow', String(pct));
        say(status, text, 'busy', bar, cancel);
      } else say(status, text, 'busy', cancel);
      if (live && performance.now() - since > 5000 && spoken !== s) { spoken = s; live.textContent = text; }
    };
    if (live) live.textContent = `Reading ${file.name}…`;
    status.setAttribute('aria-live', 'off');   // the stages are not each read out; the outcome is (aria-live back on)
    try {
      const out = await TMReconstruct.fromFile(file, Object.assign({}, opts, { onStage, signal: ctl.signal }));
      return out;
    } catch (e) {
      if (e.name === 'AbortError' || ctl.signal.aborted) {
        TMReconstruct.stop();
        say(status, 'Reading cancelled. The previous decomposition is unchanged.');
        return null;
      }
      // the picture reader couldn't load or finish: said, with the other ways; the picture waits for them (§6.1, §8)
      if (e.picture && !e.plain) {
        console.warn('Picture reader:', e.message);
        const claude = state.claude.available ? `, or read it with Claude (${CLAUDE_SENDS})` : '';
        const why = el('details', { class: 'fail-why' }, el('summary', { text: 'Details' }), el('span', { text: `${stage ? `${stage}: ` : ''}${e.message}` }));
        if (e.loader) {
          say(status, `The picture reader isn’t in this browser yet and couldn’t be downloaded${e.stalled ? ' (the download stalled)' : ''}. draw.io, PowerPoint, PDF drawings and saved .json still work. `
            + `Try again when the server is reachable, or decompose it by hand${claude}.`, 'err', why);
        } else {
          say(status, `Couldn’t read ${file.name} in the browser${e.timeout ? ': reading the picture took too long' : ''}. Export it as .drawio or as a PDF from the drawing tool, `
            + `decompose it by hand${claude}.`, 'err', why);
        }
        return { failedPicture: e.picture };
      }
      const plain = e.plain || /^(This|The|Old|Visio|Slide|Reading)\b/.test(e.message || '');
      if (plain) say(status, `${e.message}${stillWaiting()}`, 'err');   // a file the reader can't take: said, not logged
      else {
        console.error(e);
        say(status, `Couldn’t read ${file.name} in the browser. Export it as .drawio from the drawing tool, or decompose it by hand.`, 'err',
          el('details', { class: 'fail-why' }, el('summary', { text: 'Details' }), el('span', { text: `${stage ? `${stage}: ` : ''}${e.message}` })));
      }
      return null;
    } finally {
      if (readCtl === ctl) readCtl = null;
      delete status.dataset.stage;
      status.setAttribute('aria-live', 'polite');
    }
  }

  /** What the status line says when a reading is done (§6.1). */
  function doneText(out, file, reapplied, { remembered = false } = {}) {
    const m = state.model;
    const assumed = m.flows.filter(f => f.directionAssumed).length;
    const open = state.recon.uncertainties.filter(u => TO_CHECK.includes(u.tier) && u.state === 'open').length;
    const counts = `${plural(m.elements.length, 'element')}, ${plural(m.flows.length, 'data flow')}${assumed ? ` (${assumed} with an assumed direction)` : ''}, ${plural(m.zones.length, 'trust zone')}`;
    if (out.kind === 'as-drawn') {
      // read as drawn because the analyst chose it (now, or for this file before), not because it is a DFD already
      if (state.recon.chosen) {
        return `Read ${file.name} as drawn, as you ${remembered ? 'chose for this file before' : 'asked'}: it was not rebuilt as a data-flow diagram`
          + ` (“Rebuild it anyway” rebuilds it): ${counts}.${checkSaid()}`;
      }
      if (state.recon.saved) return `${file.name} is a saved decomposition, so it was read as saved: ${counts}.${checkSaid()}`;
      if (state.recon.tooLarge) return `${file.name} is ${state.recon.why.replace(/^it is /, '')}, so it was read as drawn, as before: ${counts}.${checkSaid()}`;
      return `${file.name} is already a data-flow diagram in CSA notation (${state.recon.why}), so it was read as drawn: ${counts}.${checkSaid()}`;
    }
    const picture = m.source && m.source.kind === 'raster';   // a picture says no why: it can only be rebuilt
    const why = out.kind === 'skill' ? `${file.name} is the DFD skill’s model.json: read as an already-translated reading. `
      : state.recon.why && !picture ? `Rebuilt by rules, because ${state.recon.why.charAt(0).toLowerCase()}${state.recon.why.slice(1)}. ` : '';
    const crown = needsCrownConfirm() ? '; confirm the crown jewels (step 3)' : '';
    const page = out.candidates && out.candidates.why ? `${out.candidates.why} ` : '';
    return `${page}${out.nothing ? `${out.nothing} ` : ''}${why}Rebuilt ${file.name} as a data-flow diagram in your browser: ${counts}. Nothing left your browser. `
      + `${plural(open, 'reading')} to check${crown}.${reapplied ? ` Your earlier decisions on this file (${reapplied}) were applied again.` : ''}`;
  }

  /** Run needs a crown jewel for a rebuilt diagram (§5.2): none is marked yet. */
  const needsCrownConfirm = () => !!(state.model && translated() && !state.model.elements.some(e => e.crownJewel === true));

  /** The model, its .drawio written and read back again when it changed since (§3.3.9): before Run and a download. */
  async function currentDrawio() {
    const r = state.recon;
    if (!r || !state.model) return null;
    if (state.drawio && r.rev === state.rev) return state.drawio;
    const rt = await TMReconstruct.roundTrip(state.model, r.method === 'as-drawn' ? 'as-drawn' : r.method);
    state.drawio = rt.drawio;
    r.readback = rt.readback;
    r.rev = state.rev;
    if (!rt.readback.equal) {
      console.warn('Read back from the .drawio differs:', rt.readback.diffs);
      say($('#dfdStatus'), `The draw.io file reads back with ${plural(rt.readback.diffs.length, 'difference')}: ${rt.readback.diffs.slice(0, 3).join('; ')}. It was written from the decomposition as it stands.`, 'warn');
    }
    return state.drawio;
  }

  // ---- overrides: the analyst's decisions, by scene id (§3.2.1)

  const sceneOf = (kind, id) => { const s = state.recon && state.recon.sceneIds; return s && s[kind] ? s[kind][id] : undefined; };
  function override(kind, key, value) {
    const r = state.recon;
    if (!r || !key) return;
    const o = r.overrides || (r.overrides = {});
    if (kind === 'notFlow') { o.notFlow = [...new Set((o.notFlow || []).concat(value))]; return; }
    if (kind === 'addZoneAroundSystem') { o.addZoneAroundSystem = !!value; return; }
    o[kind] = Object.assign({}, o[kind] || {});
    if (value === null || value === undefined) delete o[kind][key]; else o[kind][key] = value;
  }
  /** An edit in the editor (or the review list) of an element or flow that came from the diagram, kept as an override. */
  function noteEdit(kind, x, field) {
    // a direction set or confirmed by the analyst is no longer assumed, whatever the input (an arrowless line read as
    // drawn too): the attack sequences over it are no longer rated "possible" for it (Open question 1)
    if (kind === 'flow' && field === 'direction') {
      delete x.directionAssumed;
      for (const u of (state.recon && state.recon.uncertainties) || []) if (u.field === 'direction' && u.modelId === x.id && u.state === 'open') u.state = 'changed';
    }
    if (!translated()) return;
    if (kind === 'element') {
      const sid = sceneOf('elements', x.id);
      if (!sid) return;
      if (field === 'label') override('label', sid, String(x.label || ''));
      else if (field === 'type') override('type', sid, x.type);
      else if (field === 'context') override('context', sid, { purpose: x.context.purpose || '', sensitivity: x.context.sensitivity || '', auth: x.context.auth || '', trust: x.context.trust || '' });
      else if (field === 'crownJewel') override('crownJewel', sid, typeof x.crownJewel === 'boolean' ? x.crownJewel : null);
      else if (field === 'ai') override('ai', sid, typeof x.ai === 'boolean' ? x.ai : null);
      return;
    }
    const info = sceneOf('flows', x.id);
    if (!info || !info.line) return;
    if (field === 'label') override('label', info.line, String(x.label || ''));
    else if (field === 'direction') {
      const a = sceneOf('elements', x.source);
      override('direction', info.line, x.bidirectional ? 'both' : a && a === info.a ? 'forward' : 'back');
    }
  }

  /** What has no scene item (added by hand): a rebuild would lose it. */
  function handAdded() {
    const s = state.recon && state.recon.sceneIds;
    if (!s) return [];
    const m = state.model, lost = [];
    for (const e of m.elements) if (!s.elements[e.id]) lost.push(`the element "${nameOf(e)}"`);
    for (const f of m.flows) if (!s.flows[f.id]) { const w = flowWords(f); lost.push(`the flow you added by hand ${w.ends}`); }
    for (const z of m.zones) if (!s.zones[z.id] && z.label !== 'Internal network (assumed)') lost.push(`the zone "${zoneLabel(z)}"`);
    return lost;
  }

  /**
   * Rebuild with the analyst's decisions plus `add` (overrides), in the build worker, then steps 4 to 6: one undoable
   * step. What has no scene item would be lost: asked first, by name.
   */
  async function rebuildWith(add, what) {
    const r = state.recon;
    if (!r || state.busy) return;
    if (!r.scene) { editNote('Upload the diagram again to change this: the diagram itself isn’t kept between visits when it is large.', 'warn'); return; }
    const lost = handAdded();
    if (lost.length && !window.confirm(`Rebuilding loses ${listOf(lost.slice(0, 3))}${lost.length > 3 ? ` and ${lost.length - 3} more` : ''}. Rebuild?`)) return;
    const ov = clone(r.overrides || {});
    for (const [k, v] of Object.entries(add || {})) {
      if (k === 'notFlow') ov.notFlow = [...new Set((ov.notFlow || []).concat(v))];
      else if (k === 'addZoneAroundSystem') ov.addZoneAroundSystem = v;
      else ov[k] = Object.assign({}, ov[k] || {}, v);
    }
    setBusy(true);
    say($('#editStatus'), 'Rebuilding the data-flow diagram…', 'busy');
    let out;
    try {
      out = await TMReconstruct.rebuild(r, ov, { original: state.original });
    } catch (e) {
      console.error(e);
      setBusy(false);
      editNote(`The diagram couldn’t be rebuilt: ${e.message}`, 'err');
      return;
    }
    setBusy(false);
    const before = { m: state.model.elements.length, f: state.model.flows.length, z: state.model.zones.length };
    undoable({
      what: `the decomposition before ${what}`,
      mutate: () => {
        state.model = out.model;
        state.recon = Object.assign(out.recon, { crown: Object.assign({}, out.recon.crown, { confirmed: out.model.elements.some(e => e.crownJewel === true) || out.recon.crown.confirmed }) });
        state.original = out.original;
        state.fates = out.fates || null;
        state.drawio = out.drawio;
        setHome(out.model, null);
        const m = state.model;
        return `Rebuilt with ${what}: ${plural(m.zones.length, 'trust zone')} (was ${before.z}), ${plural(m.elements.length, 'element')} (was ${before.m}), ${plural(m.flows.length, 'data flow')} (was ${before.f}).`;
      },
    });
    state.recon.rev = state.rev;
    persist();
    renderRecon();
  }

  // ---- the review list (#review, §6.3)

  // (beta, §10.2: while picture reading is beta, every data flow no other question asks about, in a list of its own,
  // apart from the reading's own questions, which are what it suspects it got wrong)
  const TIERS = [['model', 'Changes the threat model'], ['beta', 'Check every data flow against the picture (beta)'], ['fill', 'Fill in'], ['spelling', 'Spelling (OCR)']];
  let showMore = {};
  /** (redrawn with the keyboard focus kept on the same control, or its row: see focusKeep) */
  function renderReading() { const back = focusKeep($('#review')); try { drawReading(); } finally { back(); } }
  function drawReading() {
    const box = $('#review');
    const r = state.recon;
    if (!r || (!r.uncertainties.length && !(r.containers || []).length && (state.model.zones.length || r.method !== 'rules'))) { box.hidden = true; box.replaceChildren(); return; }
    const all = r.uncertainties.slice().sort((a, b) => a.n - b.n);
    // questions answered earlier that the answer now settles (a rebuild, the same file again): listed apart, closed
    const items = all.filter(u => !u.answered), answered = all.filter(u => u.answered);
    // (Fill in: one row per element, as listed)
    // (a question shown inside another row, as each arrowless line's direction inside the bulk row, is not a row itself)
    const rowsIn = t => items.filter(u => u.tier === t && !u.under);
    const counts = Object.fromEntries(TIERS.map(([t]) => [t, (t === 'fill' ? fillRows(rowsIn(t)) : rowsIn(t)).filter(u => u.state === 'open').length]));
    const modelOpen = items.filter(u => TO_CHECK.includes(u.tier) && u.state === 'open').length;
    const rowsOpen = counts.model + (counts.beta || 0);
    // counted apart as well: the confirmations (§10.2), what the picture does not say, not a suspected mistake; and, while
    // picture reading is beta, the data flows drawn in the picture whose reading is uncertain (listed on their own)
    const openOf = rules => items.filter(u => TO_CHECK.includes(u.tier) && u.state === 'open' && (rules || []).includes(u.rule)).length;
    // (beta's count is of the data flows themselves, F-BETA-CHECK; their bulk row is one more question, not a flow)
    const confOpen = openOf(TMReconstruct.CONFIRMATIONS), betaOpen = openOf(['F-BETA-CHECK']);
    const apart = [confOpen ? `${confOpen} ${confOpen === 1 ? 'confirms' : 'confirm'} what the picture does not say (lines without arrowheads, pairs on a bus)` : '',
      betaOpen ? `${betaOpen} ${betaOpen === 1 ? 'is a data flow' : 'are data flows'} drawn in the picture whose reading is uncertain (beta)` : ''].filter(Boolean);
    const groups = [];
    for (const [tier, title] of TIERS) {
      let list = rowsIn(tier);
      if (!list.length) continue;
      if (tier === 'fill') list = fillRows(list);
      const max = showMore[tier] ? list.length : 50;
      const d = el('details', { class: 'group', 'data-tier': tier, open: TO_CHECK.includes(tier) ? state.open[`review:${tier}`] !== false : !!state.open[`review:${tier}`] },
        el('summary', {}, `${title} (${list.filter(u => u.state === 'open').length} open of ${list.length})`),
        el('ul', { class: 'dfd-list' }, list.slice(0, max).map(reviewRow)),
        list.length > max ? el('button', { type: 'button', text: `Show ${list.length - max} more`, on: { click: () => { showMore[tier] = true; renderReading(); } } }) : null);
      d.addEventListener('toggle', () => { state.open[`review:${tier}`] = d.open; });
      groups.push(d);
    }
    if (answered.length) {
      const d = el('details', { class: 'group', 'data-tier': 'answered', open: !!state.open['review:answered'] },
        el('summary', {}, `Answered (${answered.length})`),
        el('p', { class: 'note', text: 'Your answers to these settle them, so the reading no longer asks them.' }),
        el('ul', { class: 'dfd-list' }, answered.map(reviewRow)));
      d.addEventListener('toggle', () => { state.open['review:answered'] = d.open; });
      groups.push(d);
    }
    // no zones at all (E-C9): one assumed trust zone round the system's own elements, on asking (a rebuild)
    if (r.method === 'rules' && !r.skillInput && !state.model.zones.length && !(r.overrides && r.overrides.addZoneAroundSystem)) {
      groups.unshift(el('div', { class: 'dfd-item warn', 'data-bulk': 'zone' },
        el('p', { class: 't', text: 'No trust zones were found. This changes the threat model: trust boundaries are created. You can undo it.' }),
        el('div', { class: 'dfd-go' }, el('button', { type: 'button', 'data-act': 'addzone', text: 'Add “Internal network (assumed)” around all system elements',
          on: once(() => rebuildWith({ addZoneAroundSystem: true }, 'an assumed trust zone round the system')) }))));
    }
    // every container read as a zone or a grouping, either way round on asking (a rebuild)
    const conts = (r.containers || []).filter(c => c.kind === 'zone' || c.kind === 'grouping');
    if (conts.length) {
      const d = el('details', { class: 'group', 'data-tier': 'containers', open: !!state.open['review:containers'] },
        el('summary', {}, `Trust zones and groupings (${conts.length})`),
        el('ul', { class: 'dfd-list' }, conts.map(c => el('li', { class: 'dfd-item', 'data-container': c.ref },
          el('p', { class: 't', text: `"${c.label || 'A box'}" is read as ${c.kind === 'zone' ? 'a trust zone' : 'a grouping (not a trust zone)'}.` }),
          el('div', { class: 'dfd-go' }, el('button', { type: 'button', 'data-act': c.kind === 'zone' ? 'grouping' : 'zone',
            text: c.kind === 'zone' ? 'Just a grouping' : 'Trust zone',
            on: once(() => rebuildWith({ container: { [c.ref]: c.kind === 'zone' ? 'grouping' : 'zone' } }, `"${c.label}" as ${c.kind === 'zone' ? 'a grouping' : 'a trust zone'}`)) }))))));
      d.addEventListener('toggle', () => { state.open['review:containers'] = d.open; });
      groups.push(d);
    }
    box.hidden = false;
    box.replaceChildren(el('h4', { id: 'reviewTitle' }, 'Check the reading'),
      // every open question counts (as the status line and the Run hint count them), however many rows show them
      el('p', { class: 'note', id: 'reviewSummary', text: `${modelOpen} to check${modelOpen !== rowsOpen ? ` (in ${plural(rowsOpen, 'row')})` : ''}${apart.length ? `, of which ${apart.join(' and ')}` : ''} · ${counts.fill} to fill in · ${plural(counts.spelling, 'spelling')}` }), ...groups);
  }

  /** "Fill in": one row per element (its context values assumed or empty), one per unnamed flow. */
  function fillRows(list) {
    const out = [], byEl = new Map();
    for (const u of list) {
      if (/^context/.test(u.field) && u.modelId) {
        if (!byEl.has(u.modelId)) { const row = Object.assign({}, u, { group: [] }); byEl.set(u.modelId, row); out.push(row); }
        byEl.get(u.modelId).group.push(u);
      } else out.push(u);
    }
    for (const row of byEl.values()) {
      const e = state.model.elements.find(x => x.id === row.modelId);
      const fields = [...new Set(row.group.map(u => u.field.replace('context.', '')))];
      // what Claude assumed, with each value as it stands (to check it without opening the table)
      const value = f => `“${String((e && e.context && e.context[f]) || '').replace(/\s+/g, ' ').trim().slice(0, 120)}”`;
      row.text = row.group.every(u => u.rule === 'CLAUDE-ASSUMED')
        ? `Claude assumed the ${listOf(fields)} of ${e ? nameOf(e) : row.modelId}: ${fields.length === 1 ? value(fields[0]) : fields.map(f => `${f} ${value(f)}`).join('; ')}`
        : `${e ? nameOf(e) : row.modelId}: ${listOf(fields)} ${row.group.some(u => u.rule === 'C-HINT-EMPTY') ? 'to fill in' : 'assumed'}`;
      row.state = row.group.every(u => u.state !== 'open') ? 'accepted' : 'open';
    }
    return out;
  }

  const elementBySid = sid => { const s = state.recon.sceneIds || {}; const id = Object.keys(s.elements || {}).find(k => s.elements[k] === sid); return id ? state.model.elements.find(e => e.id === id) : null; };
  function setState(u, st) {
    for (const x of u.group || [u]) {
      const real = state.recon.uncertainties.find(y => y.n === x.n);
      if (real) real.state = st;
    }
  }

  function reviewRow(u) {
    const m = state.model, r = state.recon;
    const flow = u.modelId && m.flows.find(f => f.id === u.modelId);
    const elem = u.modelId && m.elements.find(e => e.id === u.modelId);
    const zone = u.rule === 'CLAUDE-ASSUMED-ZONE' && u.modelId && m.zones.find(z => z.id === u.modelId);
    const acts = [];
    const btn = (text, fn, extra = {}) => el('button', Object.assign({ type: 'button', text, on: once(fn) }, extra));
    const name = id => nameOf(m.elements.find(e => e.id === id) || { label: id });
    if (u.answered) {
      // settled by the answer (no longer asked): shown, not changed here; the table or the zone list changes it
    } else if (u.field === 'direction' && flow) {
      const a = name(flow.source), b = name(flow.target);
      const set = (src, tgt, both, text) => () => edit(`the direction of ${a} – ${b}`, () => {
        flow.source = src; flow.target = tgt; flow.bidirectional = both;
        noteEdit('flow', flow, 'direction');
        setState(u, 'changed');
        return text;
      });
      acts.push(btn(`${a} → ${b}`, set(flow.source, flow.target, false, `Set: data goes ${a} → ${b}.`), { 'data-act': 'forward' }),
        btn(`${b} → ${a}`, set(flow.target, flow.source, false, `Set: data goes ${b} → ${a}.`), { 'data-act': 'back' }),
        btn('Both ways', set(flow.source, flow.target, true, `Set: data goes both ways between ${a} and ${b}.`), { 'data-act': 'both' }));
    } else if (u.field === 'directionBulk') {
      acts.push(btn('Lines without arrowheads are two-way network links', () => bulkTwoWay(u), { 'data-act': 'bulk' }));
    } else if (u.field === 'typeBulk') {
      acts.push(btn('They are processes', () => bulkTypes(u), { 'data-act': 'bulk-type' }));
    } else if (u.field === 'busBulk') {
      acts.push(btn('Every pair a bus joins exchanges data', () => bulkAccept(u, 'pairs on a bus'), { 'data-act': 'bulk-bus' }));
    } else if (u.field === 'betaBulk') {
      acts.push(btn('These data flows match the picture', () => bulkAccept(u, 'data flows checked against the picture'), { 'data-act': 'bulk-beta' }));
    } else if (u.field === 'type' && elem) {
      const s = el('select', { 'aria-label': `Type of ${nameOf(elem)}`, 'data-act': 'type' },
        TMParse.TYPES.map(t => el('option', { value: t, text: TMParse.TYPE_LABELS[t], selected: t === elem.type })));
      onPick(s, v => { if (v === elem.type) return; edit(`the type of ${nameOf(elem)}`, () => { elem.type = v; noteEdit('element', elem, 'type'); setState(u, 'changed'); return `${nameOf(elem)} is now a ${TMParse.TYPE_LABELS[elem.type] || elem.type}.`; }); });
      acts.push(s);
    } else if ((u.field === 'ends' && (u.zoneEnd || u.rejoin)) || (u.field === 'flow' && u.dangling)) {
      // the end to join elsewhere: a zone end re-pointed, a picture line's end at an unlabelled icon, a line's free end
      const j = u.zoneEnd || u.rejoin;
      const line = j ? (u.rejoin && !u.zoneEnd ? u.rejoin.line : u.sceneRef) : u.dangling.line;
      const keep = j ? j.keep : u.dangling.keep, end = j ? j.end : 1 - u.dangling.end;
      const alts = (u.alternativeRefs || []).map(sid => [sid, elementBySid(sid)]).filter(([, e]) => e);
      const rest = Object.entries((r.sceneIds && r.sceneIds.elements) || {}).filter(([, sid]) => sid !== keep && !alts.some(([s]) => s === sid))
        .map(([id, sid]) => [sid, m.elements.find(e => e.id === id)]).filter(([, e]) => e);
      const s = el('select', { 'aria-label': `Join the line ${u.ends || ''} to`, 'data-act': 'join' }, el('option', { value: '', text: 'Join to…' }),
        [...alts, ...rest].map(([sid, e]) => el('option', { value: sid, text: nameOf(e) })));
      onPick(s, () => {
        if (!s.value) return;
        const ends = []; ends[end] = s.value; ends[1 - end] = keep;
        setState(u, 'changed');
        rebuildWith({ flowEnds: { [line]: ends } }, `the line joined to ${nameOf(elementBySid(s.value) || { label: '' })}`);
      });
      acts.push(s, btn('Not a data flow', () => { setState(u, 'changed'); rebuildWith({ notFlow: [line] }, 'a line that is not a data flow'); }, { 'data-act': 'notflow' }));
    } else if (u.field === 'kind' && u.sceneRef) {
      acts.push(btn('Trust zone', () => { setState(u, 'changed'); rebuildWith({ container: { [u.sceneRef]: 'zone' } }, `"${u.text.replace(/^Is "|" a trust zone.*$/g, '')}" as a trust zone`); }, { 'data-act': 'zone' }),
        btn('Just a grouping', () => { setState(u, 'changed'); rebuildWith({ container: { [u.sceneRef]: 'grouping' } }, `"${u.text.replace(/^Is "|" a trust zone.*$/g, '')}" as a grouping`); }, { 'data-act': 'grouping' }));
    } else if (u.field === 'legendEnds') {
      // a flow badge's legend row names other ends than the line joins: keep the drawing, or join the line as the row
      // says (its ends and its arrow, a rebuild); a row naming no component alone (or a bus) is set in the table
      const fx = u.legendFix;
      acts.push(btn('The drawing is right', () => looksRight(u), { 'data-act': 'drawing' }));
      if (fx && fx.line && fx.ends && fx.ends.length === 2) {
        const [a, b] = fx.names || [];
        acts.push(btn(`The legend is right: ${a} ${fx.direction === 'both' ? '↔' : '→'} ${b}`, () => {
          setState(u, 'changed');
          rebuildWith({ flowEnds: { [fx.line]: fx.ends }, direction: { [fx.line]: fx.direction || 'forward' } }, `the line marked as the legend's row says (${a} – ${b})`);
        }, { 'data-act': 'legend' }));
      } else if (flow) acts.push(btn('The legend is right: edit the data flow', () => goTo(`f:${flow.id}:source`), { 'data-act': 'legend-table' }));
    } else if (/^crownJewel/.test(u.field)) {
      acts.push(btn('Go to the crown jewels', () => focusTo('#crownConfirm')));
    } else if (u.field === 'label' && (elem || flow)) {
      const x = elem || flow;
      const input = el('input', { type: 'text', value: x.label || '', 'aria-label': `Name of ${elem ? nameOf(elem) : u.ends || 'the flow'}`, 'data-act': 'label' });
      input.addEventListener('change', () => edit(`the name of ${u.ends || nameOf(x)}`, () => { x.label = input.value; noteEdit(elem ? 'element' : 'flow', x, 'label'); setState(u, 'changed'); return `Named it "${input.value}".`; }));
      acts.push(input);
    } else if (u.field === 'label' && zone) {   // a trust zone Claude named: named here, as an element is
      const input = el('input', { type: 'text', value: zone.label || '', 'aria-label': `Name of the trust zone ${zoneLabel(zone)}`, 'data-act': 'label' });
      input.addEventListener('change', () => edit(`the name of the trust zone ${zoneLabel(zone)}`, () => { zone.label = input.value; renamedZone(zone); setState(u, 'changed'); return `Named it "${input.value}".`; }));
      acts.push(input);
    } else if (u.group && elem) {
      acts.push(btn('Edit in the table', () => goTo(`e:${elem.id}:purpose`)));
    }
    if (u.state === 'open' && !BULK[u.field] && u.field !== 'legendEnds') acts.push(btn('Looks right', () => looksRight(u), { 'data-act': 'ok' }));
    if (u.modelId) acts.push(btn('Show', () => showItem(u)));
    const why = el('details', { class: 'why' }, el('summary', { text: 'Why?' }),
      el('div', { text: `${(TMReconstruct && DfdBuild.RULES[u.rule]) || PAGE_RULES[u.rule] || u.rule} · confidence ${u.conf != null ? Math.round(u.conf * 100) + ' %' : '—'}` }),
      (u.evidence || []).length ? el('ul', {}, u.evidence.map(t => el('li', { text: t }))) : null);
    // a bulk row holds its members' own questions, closed: one click answers them all, or each is answered here
    // (each arrowless line's direction; each component typed as a process by default)
    let inner = null;
    if (BULK[u.field] && !u.answered) {
      const subs = r.uncertainties.filter(x => x.under === u.n && !x.answered).sort((a, b) => a.n - b.n);
      if (subs.length) {
        const key = `review:bulk:${u.field}`;
        inner = el('details', { class: 'sub', 'data-under': String(u.n), open: !!state.open[key] },
          el('summary', {}, `${BULK[u.field]} (${subs.filter(x => x.state === 'open').length} open of ${subs.length})`),
          el('ul', { class: 'dfd-list' }, subs.map(reviewRow)));
        inner.addEventListener('toggle', () => { state.open[key] = inner.open; });
      }
    }
    const li = el('li', { class: `dfd-item rrow ${u.state}${u.state === 'open' ? ' warn' : ' done'}`, 'data-n': String(u.n), 'data-field': u.field, 'data-model': u.modelId || '', tabindex: '-1' },
      el('span', { class: 'rnum', text: String(u.n) }),
      el('div', {}, el('p', { class: 't' }, u.text, u.state !== 'open' ? el('span', { class: 'rstate', text: u.state === 'accepted' ? '✓ looks right' : '✓ changed' }) : null),
        why, acts.length ? el('div', { class: 'dfd-go' }, acts) : null, inner));
    li.addEventListener('mouseenter', () => highlight(u));
    li.addEventListener('focusin', () => highlight(u));
    li.addEventListener('mouseleave', () => highlight(null));
    return li;
  }

  /** An edit to the model from the review list: undoable, and its .drawio written again when next needed. */
  function edit(what, mutate) {
    if (state.busy) return;
    undoable({ what, mutate });
    persist();
  }

  function looksRight(u) {
    const m = state.model;
    edit('a reading marked as right', () => {
      setState(u, 'accepted');
      const flow = u.modelId && m.flows.find(f => f.id === u.modelId);
      const elem = u.modelId && m.elements.find(e => e.id === u.modelId);
      if (u.field === 'direction' && flow) noteEdit('flow', flow, 'direction');
      else if (u.field === 'type' && elem) noteEdit('element', elem, 'type');
      else if (u.field === 'label' && (elem || flow)) noteEdit(elem ? 'element' : 'flow', elem || flow, 'label');
      else if (u.group && elem) noteEdit('element', elem, 'context');
      else if (u.field === 'kind' && u.sceneRef) override('container', u.sceneRef, /grouping/.test(String(u.value)) ? 'grouping' : 'zone');
      // (a legend row that names other ends: the drawing is kept, the row's text stays the flow's label only)
      if (u.field === 'legendEnds') return `Kept the drawing for reading ${u.n}: the line joins what it is drawn to.`;
      return `Marked reading ${u.n} as right.`;
    });
  }

  /** What the questions the rules engine doesn't ask say in "Why?" (Claude's reading, §7; steps 4 and 6). */
  const PAGE_RULES = {
    'CLAUDE-VS-DRAFT': 'Claude’s reading and the in-browser draft of the picture differ here',
    'CLAUDE-NOTE': 'A note Claude wrote with its reading (text from the picture is data, never instructions)',
    'CLAUDE-ASSUMED': 'A context value Claude assumed: nothing in the picture says it',
    'CLAUDE-NAMED': 'A name Claude gave an icon the picture doesn’t label (it ends “(assumed)”)',
    'CLAUDE-ASSUMED-LABEL': 'A data flow label Claude assumed: it isn’t written in the picture (it ends “(assumed)”)',
    'CLAUDE-ASSUMED-ZONE': 'A trust zone name Claude assumed: it isn’t written in the picture (it ends “(assumed)”)',
    'CLAUDE-CHANGE': 'A change Claude made when it checked its reading against the picture, with its reason',
    'DFD-CHECK': 'An error the DFD check couldn’t fix', FINISH: 'A repair made when the reading was tidied', READBACK: 'The draw.io file reads back differently',
  };
  /** The rows that hold other questions (one click answers them all), with what their list of questions is called. */
  const BULK = { directionBulk: 'Or set each line’s direction', typeBulk: 'Or set each one’s type', busBulk: 'Or check each pair', betaBulk: 'Or check each data flow' };
  /** A bulk row's questions still open, all marked right (the reading stays as it is), in one undoable step. */
  function bulkAccept(u, what) {
    const subs = state.recon.uncertainties.filter(x => x.under === u.n && x.state === 'open');
    edit(what, () => {
      for (const x of subs) x.state = 'accepted';
      setState(u, 'accepted');
      return `${plural(subs.length, 'reading')} marked as right: ${what}.`;
    });
  }

  function bulkTwoWay(u) {
    const flows = state.model.flows.filter(f => f.bidirectional && f.directionAssumed);
    edit('lines without arrowheads as two-way links', () => {
      for (const f of flows) noteEdit('flow', f, 'direction');
      for (const x of state.recon.uncertainties) if (x.field === 'direction' && flows.some(f => f.id === x.modelId)) x.state = 'accepted';
      setState(u, 'accepted');
      return `${plural(flows.length, 'line')} without arrowheads ${flows.length === 1 ? 'is' : 'are'} now two-way network links (no assumed direction).`;
    });
  }

  /** "They are processes": every component the bulk row holds, still open, keeps its type as the analyst's. */
  function bulkTypes(u) {
    const subs = state.recon.uncertainties.filter(x => x.under === u.n && x.state === 'open');
    const els = subs.map(x => state.model.elements.find(e => e.id === x.modelId)).filter(Boolean);
    edit('components read as processes', () => {
      for (const e of els) noteEdit('element', e, 'type');
      for (const x of subs) x.state = 'accepted';
      setState(u, 'accepted');
      return `${plural(els.length, 'component')} ${els.length === 1 ? 'is' : 'are'} now processes by your decision.`;
    });
  }

  /** Highlight a review item on both figures (and its marker); null clears. */
  let lit = null;
  function highlight(u) {
    lit = u;
    for (const n of document.querySelectorAll('#dfdFrame .dfd-hl, #wireFrame [data-hl]')) { n.classList.remove('dfd-hl'); n.removeAttribute('data-hl'); }
    for (const n of document.querySelectorAll('#review .rrow.hl')) n.classList.remove('hl');
    if (!u) return;
    const row = document.querySelector(`#review .rrow[data-n="${u.n}"]`);
    if (row) row.classList.add('hl');
    for (const id of [u.modelId].concat(u.members || []).filter(Boolean)) for (const n of document.querySelectorAll(`#dfdFrame [data-el="${CSS.escape(id)}"], #dfdFrame [data-flow="${CSS.escape(id)}"], #dfdFrame [data-zone="${CSS.escape(id)}"]`)) n.classList.add('dfd-hl');
    for (const id of (u.refs || []).concat(u.sceneRef ? [u.sceneRef] : [])) for (const n of document.querySelectorAll(`#wireFrame [data-id="${CSS.escape(id)}"]`)) n.setAttribute('data-hl', '');
  }

  function showItem(u) {
    const m = state.model;
    const isEl = m.elements.some(e => e.id === u.modelId);
    const isFlow = m.flows.some(f => f.id === u.modelId);
    if ($('#dfdPreview').open === false) $('#dfdPreview').open = true;
    highlight(u);
    goTo(isEl ? `e:${u.modelId}:label` : isFlow ? `f:${u.modelId}:label` : `z:${u.modelId}:label`);
  }

  // ---- crown jewels (#crownConfirm, §5.2)

  /** (redrawn with the keyboard focus kept on the same control, or its row: see focusKeep) */
  function renderCrown() { const back = focusKeep($('#crownConfirm')); try { drawCrown(); } finally { back(); } }
  function drawCrown() {
    const box = $('#crownConfirm');
    const r = state.recon, m = state.model;
    if (!translated() || !m) { box.hidden = true; box.replaceChildren(); return; }
    const marked = new Set((r.crown && r.crown.marked) || []);
    const cands = ((r.crown && r.crown.candidates) || []).filter(c => m.elements.some(e => e.id === c.id && e.type !== 'entity'));
    const ticked = state.crownTicks || (state.crownTicks = new Set([...m.elements.filter(e => e.crownJewel === true).map(e => e.id),
      ...(r.crown.confirmed ? [] : cands.filter(c => c.preticked).map(c => c.id))]));
    const row = (id, text, why) => {
      const e = m.elements.find(x => x.id === id);
      if (!e) return null;
      const box2 = el('input', { type: 'checkbox', checked: ticked.has(id), 'data-cj': id, on: { change: ev => { if (ev.target.checked) ticked.add(id); else ticked.delete(id); renderCrown(); } } });
      return el('li', {}, el('label', { class: 'chk' }, box2, ` ${nameOf(e)}`, text ? el('span', { class: 'cj-why', text: ` ${text}` }) : null), why ? el('div', { class: 'cj-why', text: why }) : null);
    };
    const markedRows = [...marked].map(id => row(id, '(marked in the diagram)', ''));
    const others = cands.filter(c => !marked.has(c.id)).map(c => row(c.id, c.preticked ? '(proposed)' : '', c.why.join('; ')));
    const extra = [...ticked].filter(id => !marked.has(id) && !cands.some(c => c.id === id)).map(id => row(id, '(added)', ''));
    const addable = m.elements.filter(e => e.type !== 'entity' && !ticked.has(e.id));
    const add = onPick(el('select', { 'aria-label': 'Add another crown jewel', 'data-act': 'cj-add' },
      el('option', { value: '', text: 'Add another…' }), addable.map(e => el('option', { value: e.id, text: nameOf(e) }))),
    v => { if (v) { ticked.add(v); renderCrown(); } });
    const n = ticked.size;
    const confirmBtn = el('button', { type: 'button', id: 'crownConfirmBtn', class: 'primary', text: 'Confirm crown jewels', disabled: !n || state.busy, on: { click: () => confirmCrown() } });
    const done = r.crown.confirmed && m.elements.some(e => e.crownJewel === true);
    box.hidden = false;
    box.replaceChildren(...[el('h4', { id: 'crownTitle' }, 'Crown jewels'),
      !marked.size && !cands.length ? el('p', { class: 'note', text: 'No crown jewel stood out. Choose at least one below: the attack sequences end at crown jewels.' }) : null,
      done ? el('p', { class: 'note', text: `Confirmed: ${listOf(m.elements.filter(e => e.crownJewel === true).map(nameOf))}. You can change them here and confirm again.` }) : null,
      el('ul', {}, markedRows, others, extra),
      el('div', { class: 'row' }, add, confirmBtn, !n ? el('span', { class: 'note', text: 'Tick at least one crown jewel' }) : null),
      el('p', { class: 'note', text: 'The others are set to No, so they aren’t counted as crown jewels from their words. Change any in the table below.' })].filter(Boolean));
  }

  /**
   * A rebuilt diagram's crown jewel set to Yes in the table, before any were confirmed: that names the crown jewels as
   * Confirm does, so the other components left unset are set to No (the threat model would otherwise take crown jewels
   * from their words that nobody chose, §5.2), and the crown jewels count as confirmed.
   */
  function settleCrown() {
    const m = state.model, r = state.recon;
    if (!m || !translated() || !r || !r.crown || r.crown.confirmed) return;
    for (const x of m.elements) {
      if (x.type === 'entity' || x.crownJewel === true || x.crownJewel === false) continue;
      x.crownJewel = false;
      noteEdit('element', x, 'crownJewel');
    }
    r.crown.confirmed = true;
    r.crown.at = new Date().toISOString();
  }

  async function confirmCrown(ids) {
    const m = state.model, r = state.recon;
    if (!m || !r || state.busy) return;
    const ticked = ids ? new Set(ids) : state.crownTicks || new Set();
    if (!ticked.size) return;
    edit('the crown jewels as they were', () => {
      for (const e of m.elements) {
        if (e.type === 'entity') continue;
        e.crownJewel = ticked.has(e.id);
        if (e.crownJewel && !String(e.context.sensitivity || '').trim()) e.context.sensitivity = 'Restricted (assumed: confirmed as a crown jewel)';
        noteEdit('element', e, 'crownJewel');
        if (e.crownJewel) noteEdit('element', e, 'context');
      }
      r.crown.confirmed = true;
      r.crown.at = new Date().toISOString();
      for (const u of r.uncertainties) if (/^crownJewel/.test(u.field) && u.state === 'open') u.state = 'changed';
      return `Confirmed the crown jewels: ${listOf(m.elements.filter(e => e.crownJewel === true).map(nameOf))}.`;
    });
    state.crownTicks = null;
    try { await currentDrawio(); } catch (e) { console.error(e); }
    persist();
    renderRecon();
    updateRun();
  }

  // ---- reach (#reach), the checks (#reconCheck), the deliverables (#dfdDeliver)

  let reachTimer = 0;
  const scheduleReach = () => { clearTimeout(reachTimer); reachTimer = setTimeout(renderReach, 300); };
  function renderReach() {
    clearTimeout(reachTimer);
    const box = $('#reach');
    if (!state.recon || !state.model) { box.hidden = true; return; }
    let r = null;
    // the threat model's own sequences, from a run of this very decomposition (not one made before an edit)
    const res = state.result && !state.stale && state.result.surface ? state.result : null;
    const run = res ? { sequences: res.sequences || [], uncovered: res.surface.uncovered || null } : null;
    try { r = TMReconstruct.reach(state.model, run); } catch (e) { console.error(e); }
    state.reach = r;
    box.hidden = !r;
    if (!r) return;
    const items = [];
    if (!r.crownJewels.length) items.push(el('li', { class: 'dfd-item warn', text: 'No crown jewel yet: the attack sequences end at crown jewels. Confirm them above.' }));
    for (const u of r.unreached) items.push(el('li', { class: 'dfd-item warn', text: `${u.label}: ${u.why}.` }));
    for (const p of r.exposurePoints) items.push(el('li', { class: 'dfd-item warn', text: `Entry point ${p.label}: ${p.why}.` }));
    if (!r.ran && r.pairs && r.crownJewels.length) {
      items.push(el('li', { class: 'dfd-item', id: 'reachNotRun', text: `${plural(r.pairs, '(entry point, crown jewel) pair')} ${r.pairs === 1 ? 'is' : 'are'} reachable over the data flows. The threat model shows up to ${r.cap} attack sequences, not one for every pair: once it has been run, the pairs it doesn’t show as sequences are listed here, each with its shortest path.` }));
    }
    if (r.notShown.length) {
      // every reachable pair that is not a sequence of its own, each with its shortest path (Open question 2); past 40,
      // under "Show n more"
      const li = p => el('li', { text: TMReconstruct.pairText(p) });
      const more = r.notShown.length > 40 ? el('details', { class: 'sub', id: 'reachMore' }, el('summary', { text: `Show ${r.notShown.length - 40} more` }), el('ul', {}, r.notShown.slice(40).map(li))) : null;
      items.push(el('li', { class: 'dfd-item warn', id: 'reachNotShown' }, el('p', { class: 't', text: `${plural(r.notShown.length, '(entry point, crown jewel) pair')} reachable but not shown as an attack sequence of ${r.notShown.length === 1 ? 'its' : 'their'} own. The threat model shows up to ${r.cap} sequences, from the entry points to every crown jewel they reach, not one for every pair${r.full ? ` (all ${r.cap} are used here)` : ''}; the register still lists every threat event. Each, with its shortest path over the data flows:` }),
        el('ul', {}, r.notShown.slice(0, 40).map(li)), more));
    }
    if (!items.length || (items.length === 1 && !r.ran && r.pairs && !r.unreached.length && !r.exposurePoints.length)) {
      items.unshift(el('li', { class: 'dfd-item done', text: `Every crown jewel is reached from an entry point over the data flows (${plural(r.pairs, 'pair')}).` }));
    }
    box.replaceChildren(el('h4', {}, 'Can an attacker reach the crown jewels?'), el('ul', { class: 'dfd-list' }, items));
    renderDeliver();
  }

  function renderReconCheck() {
    const r = state.recon;
    const list = $('#reconCheck');
    if (!r) { list.replaceChildren(); return; }
    const rows = (r.self || []).map(x => el('li', { class: `dfd-item ${x.level === 'ok' ? 'ok' : x.level === 'error' ? 'err' : 'warn'}`, 'data-code': x.code, text: x.text }));
    if (r.check && r.check.errorsFound.length) rows.push(el('li', { class: 'dfd-item ok', text: `The DFD check found ${plural(r.check.errorsFound.length, 'error')} as read; ${r.check.errorsLeft.length ? `${r.check.errorsLeft.length} left (see below)` : 'all fixed'}.` }));
    if (r.check && r.check.fixed.length) rows.push(el('li', { class: 'dfd-item ok', text: `Fixed: ${r.check.fixed.slice(0, 4).map(f => f.text.replace(/\.$/, '')).join('; ')}${r.check.fixed.length > 4 ? ` and ${r.check.fixed.length - 4} more` : ''}.` }));
    list.replaceChildren(...rows);
    $('#checks').open = state.open.checks !== undefined ? state.open.checks : (r.self || []).some(x => x.level === 'error');
  }

  function renderDeliver() {
    const box = $('#dfdDeliver');
    const on = !!(state.recon && state.model);
    for (const id of ['#dfdPng', '#dfdSkill', '#dfdCopy', '#deliverNote']) $(id).hidden = !on;
    box.hidden = !on;
    if (!on) return;
    box.textContent = TMReconstruct.summary(state.recon, state.model, { reachInfo: state.reach });
  }

  // ---- the comparison (#dfdCompare, §6.4)

  const pageUrl = { blob: null, url: null };
  function drawWire() {
    const fig = $('#wireFig');
    const scene = state.original && state.original.scene ? state.original.scene : state.recon && state.recon.scene;
    const show = !!(scene && state.recon && state.recon.method !== 'claude');
    fig.hidden = !show && !(state.recon && state.recon.skillInput);
    if (!show) {
      if (state.recon && state.recon.skillInput) {
        $('#wireCaption').textContent = 'The diagram';
        $('#wireFrame').replaceChildren(el('p', { class: 'dfd-empty', text: 'No picture to compare with: upload the diagram too to check it side by side.' }));
        $('#wireKey').textContent = '';
      }
      return;
    }
    const o = state.original;
    const pdfPage = !!(o && (o.kind === 'pdf-page' || o.kind === 'picture') && o.blob);   // drawn over the page or picture itself
    const raster = scene.source && scene.source.kind === 'raster';
    $('#wireCaption').textContent = o && o.kind === 'pdf-page' && o.blob ? `Page ${o.pageNo} of ${(state.recon.input && state.recon.input.file) || 'the PDF'}, with what was read drawn over it`
      : pdfPage ? `${(state.recon.input && state.recon.input.file) || 'Your picture'}, with what was read drawn over it (magenta: drawn, but not explained)`
        : raster ? 'What was read from the picture (the picture isn’t kept between visits: upload it again to see it here)'
          : 'What was read from the file (not a picture of it)';
    let svg;
    try { svg = TMScene.wireframe(scene, { fates: state.fates || (state.recon && state.recon.fates) || {}, overlay: pdfPage }); } catch (e) { console.error(e); fig.hidden = true; return; }
    const full = $('#wireZoom').getAttribute('aria-pressed') === 'true';
    let shown = svg;
    if (pdfPage) {
      if (pageUrl.blob !== o.blob) {   // one object URL, for the page on show
        if (pageUrl.url) URL.revokeObjectURL(pageUrl.url);
        pageUrl.blob = o.blob;
        pageUrl.url = URL.createObjectURL(o.blob);
      }
      const img = el('img', { src: pageUrl.url, alt: '' });
      img.style.width = '100%';
      img.style.display = 'block';
      svg.setAttribute('preserveAspectRatio', 'none');
      Object.assign(svg.style, { position: 'absolute', left: '0', top: '0', width: '100%', height: '100%' });
      shown = el('div', { class: 'pdf-page' }, img, svg);
      shown.style.position = 'relative';
      shown.style.width = full ? `${o.size[0]}px` : '100%';
    } else {
      svg.style.width = full ? `${svg.viewBox.baseVal.width}px` : '100%';
      svg.style.height = 'auto';
    }
    // the review list's numbers on what was read (pointer targets only)
    const NS = 'http://www.w3.org/2000/svg';
    const marks = document.createElementNS(NS, 'g');
    marks.setAttribute('aria-hidden', 'true');
    const W = svg.viewBox.baseVal.width || 1000, R = Math.max(6, W / 120);
    for (const u of markedItems()) {
      const ids = (u.refs || []).concat(u.sceneRef ? [u.sceneRef] : []);
      const boxes = ids.map(id => (scene.shapes || []).concat(scene.texts || []).find(s => s.id === id) || ((scene.lines || []).find(l => l.id === id) && bboxPts(scene.lines.find(l => l.id === id).pts))).filter(Boolean);
      if (!boxes.length) continue;
      const b = boxes[0];
      const g = document.createElementNS(NS, 'g');
      g.setAttribute('class', 'dfd-mark');
      g.setAttribute('data-n', String(u.n));
      const c = document.createElementNS(NS, 'circle');
      for (const [k, v] of Object.entries({ cx: b.x, cy: b.y, r: R, fill: '#ffffff', stroke: '#b26a00', 'stroke-width': R / 4 })) c.setAttribute(k, v);
      const t = document.createElementNS(NS, 'text');
      for (const [k, v] of Object.entries({ x: b.x, y: b.y + R * 0.4, 'text-anchor': 'middle', 'font-size': R * 1.1, 'font-weight': 700, fill: '#1b1f24' })) t.setAttribute(k, v);
      t.textContent = String(u.n);
      g.append(c, t);
      marks.append(g);
    }
    svg.append(marks);
    $('#wireFrame').replaceChildren(shown);
    const fate = {};
    for (const f of Object.values(state.fates || (state.recon && state.recon.fates) || {})) fate[f] = (fate[f] || 0) + 1;
    $('#wireKey').textContent = Object.keys(fate).length ? `Key — ${Object.entries(fate).map(([k, v]) => `${k} ${v}`).join(' · ')} (blue: elements, red: zones, purple: groupings, green: flows and their labels, grey: the rest)` : '';
  }
  const bboxPts = pts => { const xs = pts.map(p => p[0]), ys = pts.map(p => p[1]); return { x: Math.min(...xs), y: Math.min(...ys), w: Math.max(...xs) - Math.min(...xs), h: Math.max(...ys) - Math.min(...ys) }; };
  /** The review items with a marker: the open ones that change the threat model, or all of them on asking. */
  function markedItems() {
    const r = state.recon;
    if (!r) return [];
    const all = $('#markersBtn').getAttribute('aria-pressed') === 'true';
    return r.uncertainties.filter(u => (all || (TO_CHECK.includes(u.tier) && u.state === 'open')));
  }
  function marksOnDfd() {
    const m = state.model;
    const out = [];
    const geo = id => {
      const e = m.elements.find(x => x.id === id);
      if (e && e.geometry) return { x: e.geometry.x + e.geometry.w - 4, y: e.geometry.y + 4 };
      const z = m.zones.find(x => x.id === id);
      if (z && z.geometry) return { x: z.geometry.x + 14, y: z.geometry.y + 14 };
      const f = m.flows.find(x => x.id === id);
      if (f) { const a = geo(f.source), b = geo(f.target); if (a && b) return { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 }; }
      return null;
    };
    for (const u of markedItems()) { const p = u.modelId && geo(u.modelId); if (p) out.push({ n: u.n, x: p.x, y: p.y }); }
    return out;
  }

  /** A zone checked against the diagram, or not (§6.4): the buttons under the figures, or a click on the zone in the DFD. */
  function toggleZoneChecked(id) {
    const r = state.recon;
    if (!r || !state.model.zones.some(z => z.id === id)) return;
    const set = new Set(r.zonesChecked || []);
    if (set.has(id)) set.delete(id); else set.add(id);
    r.zonesChecked = [...set];
    persist();
    renderZoneTicks();
    renderSummaryLine();
    renderDeliver();
  }
  /**
   * A click on the DFD figure inside a zone (on no element, flow or marker) checks that zone, the innermost one under the
   * pointer, or unchecks it: pointer only; the buttons under the figures are the keyboard way.
   */
  function zoneClicked(e) {
    if (!translated() || !e.target.closest || !e.target.closest('#dfdFrame svg')) return;
    if (e.target.closest('[data-el], [data-flow], .dfd-mark, .dfd-legend')) return;
    const svg = e.target.closest('#dfdFrame svg'), ctm = svg.getScreenCTM && svg.getScreenCTM();
    if (!ctm) return;
    const p = new DOMPoint(e.clientX, e.clientY).matrixTransform(ctm.inverse());
    let best = null;
    for (const r of svg.querySelectorAll('rect[data-zone]')) {
      const x = +r.getAttribute('x'), y = +r.getAttribute('y'), w = +r.getAttribute('width'), h = +r.getAttribute('height');
      if (p.x < x || p.x > x + w || p.y < y || p.y > y + h) continue;
      if (!best || w * h < best.a) best = { id: r.getAttribute('data-zone'), a: w * h };
    }
    if (best) toggleZoneChecked(best.id);
  }
  /** The zones checked so far, marked on the DFD figure: a ✓ after the zone's name, and a tooltip saying a click changes it. */
  function markZonesChecked() {
    const r = state.recon, m = state.model;
    const frame = $('#dfdFrame');
    if (frame) frame.classList.toggle('zones-clickable', !!(translated() && m && m.zones.length));
    if (!translated() || !m) return;
    const done = new Set(r.zonesChecked || []);
    const NS = 'http://www.w3.org/2000/svg';
    for (const rect of document.querySelectorAll('#dfdFrame rect[data-zone]')) {
      const id = rect.getAttribute('data-zone'), z = m.zones.find(x => x.id === id);
      if (!z) continue;
      rect.classList.toggle('dfd-checked', done.has(id));
      let t = rect.querySelector('title');
      if (!t) { t = document.createElementNS(NS, 'title'); rect.append(t); }
      t.textContent = `${zoneLabel(z)}: ${done.has(id) ? 'checked against your diagram' : 'not checked yet'} (click inside the zone to change)`;
    }
    for (const t of document.querySelectorAll('#dfdFrame text[data-zone]')) {
      const tick = t.querySelector('.dfd-tick');
      if (done.has(t.getAttribute('data-zone')) && !tick) { const s2 = document.createElementNS(NS, 'tspan'); s2.setAttribute('class', 'dfd-tick'); s2.textContent = ' ✓'; t.append(s2); }
      else if (!done.has(t.getAttribute('data-zone')) && tick) tick.remove();
    }
  }

  /** (redrawn with the keyboard focus kept on the same control, or its row: see focusKeep) */
  function renderZoneTicks() { const back = focusKeep($('#zoneTicks')); try { drawZoneTicks(); } finally { back(); } }
  function drawZoneTicks() {
    const box = $('#zoneTicks');
    const r = state.recon, m = state.model;
    markZonesChecked();
    if (!translated() || !m || !m.zones.length) { box.hidden = true; return; }
    const done = new Set(r.zonesChecked || []);
    box.hidden = false;
    box.replaceChildren(el('span', { class: 'note', text: `Zones checked against your diagram (${[...done].filter(id => m.zones.some(z => z.id === id)).length} of ${m.zones.length}):` }),
      ...m.zones.map(z => {
        const b = el('button', { type: 'button', 'aria-pressed': String(done.has(z.id)), 'data-zone-tick': z.id, text: `${done.has(z.id) ? '✓ ' : ''}${zoneLabel(z)}` });
        b.addEventListener('click', () => toggleZoneChecked(z.id));
        const hl = on => {
          for (const n of document.querySelectorAll(`#dfdFrame [data-zone="${CSS.escape(z.id)}"]`)) n.classList.toggle('dfd-hl', on);
          const sid = sceneOf('zones', z.id);
          if (sid) for (const n of document.querySelectorAll(`#wireFrame [data-id="${CSS.escape(sid)}"]`)) { if (on) n.setAttribute('data-hl', ''); else n.removeAttribute('data-hl'); }
        };
        b.addEventListener('mouseenter', () => hl(true));
        b.addEventListener('mouseleave', () => hl(false));
        b.addEventListener('focus', () => hl(true));
        b.addEventListener('blur', () => hl(false));
        return b;
      }));
  }

  function renderSummaryLine() {
    const r = state.recon, m = state.model;
    if (!translated() || !m) return;
    const base = $('#dfdSummary').textContent.replace(/ Zones checked: .*$/, '');
    $('#dfdSummary').textContent = `${base} Zones checked: ${(r.zonesChecked || []).filter(id => m.zones.some(z => z.id === id)).length} of ${m.zones.length}.`;
  }

  /** The actions on how the diagram was read: Read it as drawn instead / Rebuild it anyway / Read the picture instead. */
  function renderReconActions() {
    const box = $('#reconActions');
    const r = state.recon;
    const acts = [];
    const raster = !!(state.model && state.model.source && state.model.source.kind === 'raster');   // a picture has no "as drawn"
    if (r && r.method === 'rules' && !r.skillInput && !raster && (state.file || r.scene) && !(r.input && r.input.kind === 'pdf')) {
      acts.push(el('button', { type: 'button', id: 'asDrawnBtn', text: 'Read it as drawn instead (as before)', on: { click: () => readAgain({ asDrawn: true }) } }));
    }
    if (r && r.method === 'as-drawn' && !r.tooLarge && (state.file || r.scene) && r.input && !/json$/.test(r.input.kind || '')) {
      acts.push(el('button', { type: 'button', id: 'rebuildBtn', text: 'Rebuild it anyway', on: { click: () => readAgain({ rebuild: true }) } }));
    }
    if (state.underPicture) acts.push(el('span', { class: 'note', text: 'The picture under the shapes wasn’t read.' }));
    box.hidden = !acts.length;
    box.replaceChildren(...acts);
  }

  /** Read the same file again another way (or, after a reload, rebuild from the scene kept with the record). */
  async function readAgain(how) {
    if (state.busy) return;
    const file = state.file;
    const r = state.recon;
    if (how.asDrawn) rememberAsDrawn((r.input && r.input.file) || (file && file.name), true);
    if (how.rebuild) rememberAsDrawn((r.input && r.input.file) || (file && file.name), false);
    if (!file) {
      if (how.rebuild && r.scene) { await rebuildWith({}, 'the diagram rebuilt by the rules'); return; }
      say($('#diagramStatus'), 'Upload the diagram again to read it as drawn.', 'warn');
      return;
    }
    await openFile(file, Object.assign({ page: state.page || undefined }, how));
  }

  /** The page select (#pageRow): what each page or slide holds; changing it reads that one. */
  function renderPages(c) {
    const row = $('#pageRow');
    const list = c ? c.list.filter(x => x.kind !== 'empty') : [];
    if (!c || list.length < 2) { row.hidden = true; return; }
    $('#pageKind').textContent = c.kind === 'slide' ? 'Slide' : 'Page';
    const sel = $('#pageSel');
    sel.replaceChildren(...c.list.map(x => el('option', { value: String(x.n), text: x.label, selected: x.n === c.best })));
    sel.dataset.shown = String(c.best);   // the page or slide on show: the select goes back to it when a choice isn't read
    if (c.more) sel.append(el('option', { value: '', disabled: true, text: `Only the first ${c.list.length} of ${c.list.length + c.more} pages are listed` }));
    row.hidden = false;
  }

  /**
   * Picture reading in beta (§10.2): a banner on the comparison, the data flows listed under Check the reading. The line
   * pointing to the Claude reading is a hook for the optional upgrade (§7): betaClaudeHint(true) shows it once the
   * server can read the picture with Claude; until that is wired it stays hidden.
   */
  let betaClaude = false;
  function betaClaudeHint(on) { betaClaude = !!on; renderBeta(); }
  function renderBeta() {
    const r = state.recon, box = $('#betaBanner');
    const on = !!(r && r.beta && r.beta.on && r.method === 'rules');
    box.hidden = !on;
    if (!on) return;
    $('#betaText').textContent = 'Picture reading is approximate (beta): check every data flow against the picture. Each one is listed under Check the reading, in “Check every data flow against the picture”.';
    const c = $('#betaClaude');
    c.textContent = betaClaude ? `Or have Claude read the picture and check its own reading against it (${CLAUDE_SENDS}): see the button above the picture.` : '';
    c.hidden = !betaClaude;
  }

  /** Everything the reconstruction adds to step 3 (§6), after the DFD check has rendered. */
  function renderRecon() {
    const r = state.recon;
    $('#dfdAbout').textContent = r && r.method === 'claude'
      ? 'Read from the picture by Claude (the picture with a coordinate grid and enlarged parts of it), compared by Claude with the picture in a check pass (its reading drawn over it), then checked and written as a draw.io file in your browser, as the in-browser draft is. Each difference from the draft, each assumption, each of Claude’s notes and each change it made on checking is listed under Check the reading.'
      : translated()
      ? 'Rebuilt from your diagram by rules: lines were joined to the components they touch, buses expanded and unnamed components named. Each such change is listed under Check the reading.'
      : 'The architecture is decomposed into a Data Flow Diagram (DFD) that represents Processes, Clusters of Processes, Data Stores and External Entities. A check is performed to ensure every element is joined by data flows and drawn in a trust zone. No data flows or elements are added when the diagram is read.';
    $('#compareTools').hidden = !r;
    renderUpgrade();
    renderBeta();
    renderReconActions();
    renderReading();
    renderCrown();
    renderReconCheck();
    renderZoneTicks();
    renderSummaryLine();
    if (r) scheduleReach(); else { $('#reach').hidden = true; state.reach = null; }
    renderDeliver();
  }

  // ---- adding and removing

  function selectKey(key) {
    const n = $(`#editor [data-key="${CSS.escape(key)}"]`);
    if (n && n.select) n.select();
  }

  /** "Element 32", "Zone 4": numbered after the rows there are, skipping a name a row already has. */
  function freshName(word, items) {
    const taken = new Set(items.map(x => String(x.label || '').trim().toLowerCase()));
    let n = items.length + 1;
    while (taken.has(`${word} ${n}`.toLowerCase())) n++;
    return `${word} ${n}`;
  }

  function addZone() {
    const z = { id: TMParse.newId('z'), label: freshName('Zone', state.model.zones), parent: null, geometry: null };
    state.model.zones.push(z);
    changed();
    renderDecomposition(`z:${z.id}:label`);
    selectKey(`z:${z.id}:label`);
  }

  function addElement() {
    const e = { id: TMParse.newId('e'), label: freshName('Element', state.model.elements), type: 'process', zone: null, geometry: null,
      context: { purpose: '', sensitivity: '', auth: '', trust: '' }, crownJewel: null, ai: null };
    state.model.elements.push(e);
    changed();
    renderDecomposition(`e:${e.id}:label`);
    selectKey(`e:${e.id}:label`);
  }

  function addFlow() {
    const m = state.model;
    if (m.elements.length < 2) return;
    const f = { id: TMParse.newId('f'), source: m.elements[0].id, target: m.elements[1].id, label: '', bidirectional: false };
    m.flows.push(f);
    changed();
    renderDecomposition(`f:${f.id}:source`);
  }

  const UNDO_MAX = 10;
  const UNDO_KEY = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || '') ? '⌘Z' : 'Ctrl+Z';

  /**
   * Make a change that can be undone (a removal, a context file loaded): the decomposition as it was is kept,
   * up to the last UNDO_MAX such changes, until an edit of another kind. Undo (or Ctrl+Z / ⌘Z) puts back the
   * latest first. mutate() makes the change and says what it did; focus: where keyboard focus goes next (for a
   * removal, the next row's Remove, so keyboard users stay where they were); back: where it goes after Undo.
   */
  function undoable({ what, mutate, focus, back, kind = '' }) {
    const before = { model: clone(state.model), home: clone([...home]), what, focus: back,
      recon: state.recon ? clone(state.recon) : null, original: state.original, fates: state.fates };
    const text = mutate();
    changed({ keepUndo: true });
    state.undo = state.undo.concat([before]).slice(-UNDO_MAX);
    renderDecomposition(typeof focus === 'function' ? focus() : focus);
    offerUndo(text, kind);
  }

  /** The status bar after a change that can be undone: what it did, then Undo and its shortcut (hint: what Undo does now). */
  function offerUndo(text, kind = '', hint = '') {
    if (!state.undo.length) { editNote(text, kind || 'ok'); return; }
    editNote(text, kind, ...undoControls(hint));
  }
  /** What the bar offers while a change can be undone; all of it goes (dropUndo) once nothing can. */
  function undoControls(hint = '') {
    const n = state.undo.length;
    return [hint ? el('span', { 'data-undo': '', text: hint }) : null,
      el('button', { type: 'button', id: 'undoBtn', text: 'Undo', 'data-undo': '', 'aria-keyshortcuts': 'Control+Z Meta+Z', on: { click: undoLast } }),
      el('span', { class: 'note', 'data-undo': '', text: `or press ${UNDO_KEY}${n > 1 ? ` · ${n} changes to undo, the latest first` : ''}` })].filter(Boolean);
  }

  function undoLast() {
    const u = state.undo.pop();
    if (!u) return;
    state.model = u.model;
    home = new Map(u.home);
    if (u.recon !== undefined) { state.recon = u.recon; state.original = u.original; state.fates = u.fates; state.drawio = null; state.crownTicks = null; }
    changed({ keepUndo: true });
    renderDecomposition(u.focus);
    const next = state.undo[state.undo.length - 1];
    offerUndo(`Put back ${u.what}.`, '', next ? `Undo again to put back ${next.what} too.` : '');
  }

  function dropUndo() {
    if (!state.undo.length) return;
    state.undo = [];
    for (const n of document.querySelectorAll('#editStatus [data-undo]')) n.remove();
  }

  // The Z key: by the letter the layout gives it when that is a Latin one (QWERTZ puts Z where QWERTY has Y), and
  // otherwise by its place, as with a Russian or Greek layout, where it types 'я' or 'ζ'.
  const isZ = e => (/^[a-z]$/i.test(e.key || '') ? e.key.toLowerCase() === 'z' : e.code === 'KeyZ' || e.keyCode === 90);

  // Ctrl+Z (⌘Z) while there is a change to undo, except in a text field, where it undoes the typing.
  function undoKey(e) {
    if (!state.undo.length || e.defaultPrevented || e.altKey || e.shiftKey || !(e.ctrlKey || e.metaKey) || !isZ(e)) return;
    const t = e.target;
    const typing = t && (t.isContentEditable || t.tagName === 'TEXTAREA'
      || (t.tagName === 'INPUT' && !/^(button|checkbox|radio|file|submit|reset|image|range|color)$/i.test(t.type)));
    if (typing || document.querySelector('dialog[open]') || $('#stepDecomp').hidden) return;
    e.preventDefault();
    undoLast();
  }

  function removeZone(z) {
    const m = state.model;
    const i = m.zones.indexOf(z);
    if (i < 0) return;
    undoable({
      what: `the trust zone "${zoneLabel(z)}"`,
      mutate: () => {
        const inside = m.elements.filter(e => e.zone === z.id).length;
        const parent = m.zones.find(p => p.id === z.parent);
        const where = parent ? `now in "${zoneLabel(parent)}"` : 'now outside every zone';
        // what was in the zone moves up to its parent, which on the diagram is where it was drawn
        const h = home.get(z.id);
        const up = h ? h.parent || null : z.parent || null;
        for (const e of m.elements) if (e.zone === z.id) e.zone = z.parent || null;
        for (const c of m.zones) if (c.parent === z.id) c.parent = z.parent || null;
        for (const x of home.values()) {
          if (x.zone === z.id) x.zone = up;
          if (x.parent === z.id) x.parent = up;
        }
        home.delete(z.id);
        m.zones = m.zones.filter(x => x !== z);
        applyLayout();
        return `Removed the trust zone "${zoneLabel(z)}"${inside ? `; its ${plural(inside, 'element is', 'elements are')} ${where}` : ''}.`;
      },
      focus: () => { const next = m.zones[i] || m.zones[i - 1]; return next ? `z:${next.id}:remove` : 'add:zone'; },
      back: `z:${z.id}:remove`,
    });
  }

  function removeElement(e) {
    const m = state.model;
    const i = m.elements.indexOf(e);
    if (i < 0) return;
    undoable({
      what: `the element "${nameOf(e)}"`,
      mutate: () => {
        const flows = m.flows.filter(f => f.source === e.id || f.target === e.id).length;
        m.elements = m.elements.filter(x => x !== e);
        m.flows = m.flows.filter(f => f.source !== e.id && f.target !== e.id);
        home.delete(e.id);
        return `Removed the element "${nameOf(e)}"${flows ? ` and its ${plural(flows, 'data flow')}` : ''}.`;
      },
      focus: () => { const next = m.elements[i] || m.elements[i - 1]; return next ? `e:${next.id}:remove` : 'add:element'; },
      back: `e:${e.id}:remove`,
    });
  }

  function removeFlow(f) {
    const m = state.model;
    const i = m.flows.indexOf(f);
    if (i < 0) return;
    const what = `the data flow ${flowWords(f).ends}`;
    undoable({
      what,
      mutate: () => { m.flows = m.flows.filter(x => x !== f); return `Removed ${what}.`; },
      focus: () => { const next = m.flows[i] || m.flows[i - 1]; return next ? `f:${next.id}:remove` : 'add:flow'; },
      back: `f:${f.id}:remove`,
    });
  }

  function saveDecomposition(line) {
    if (!state.model) return;
    const name = `${slugOf(state.model)}-decomposition.json`;
    save(new Blob([TMParse.toJson(state.model)], { type: 'application/json' }), name);
    if (line) say(line, `Saved a copy as ${name}.`, 'ok');
    else editNote(`Saved a copy as ${name}.`, 'ok');
  }

  const CONTEXT_FIELDS = ['purpose', 'sensitivity', 'auth', 'trust'];

  /**
   * A component-context file over the decomposition. Its values win over what the elements have (that is what
   * loading it asks for), so the status says what it filled in and what it replaced, and Undo puts back what was.
   */
  async function loadContext(file, input) {
    input.value = '';   // the same file can be chosen again
    if (!file || !state.model || state.busy) return;
    let json;
    try {
      json = JSON.parse(await file.text());
      if (!json || typeof json !== 'object' || Array.isArray(json)) throw new Error('it isn’t a JSON object keyed by element name or id.');
    } catch (e) {
      editNote(`The context file can't be read: ${e.message}`, 'err');
      return;
    }
    const m = state.model;
    // what the file changes, worked out on a copy first
    const trial = clone(m);
    const missed = TMParse.applyContext(trial, json);
    let filled = 0, replaced = 0;
    const touched = [], overwritten = [];
    for (const e of m.elements) {
      const t = trial.elements.find(x => x.id === e.id);
      if (!t) continue;
      let filledHere = 0, replacedHere = 0;
      for (const f of CONTEXT_FIELDS) {
        const was = String(e.context[f] || '').trim();
        if (was === String(t.context[f] || '').trim()) continue;
        if (was) replacedHere++; else filledHere++;
      }
      for (const f of ['type', 'crownJewel', 'ai']) {
        if (e[f] === t[f]) continue;
        // a type, or a flag that was set, is replaced; a flag left to be worked out is filled in
        if (f === 'type' || typeof e[f] === 'boolean') replacedHere++; else filledHere++;
      }
      filled += filledHere;
      replaced += replacedHere;
      if (filledHere || replacedHere) touched.push(e);
      if (replacedHere) overwritten.push(e);
    }
    const list = missed.slice(0, 10).join(', ') + (missed.length > 10 ? ` and ${missed.length - 10} more` : '');
    const unmatched = missed.length ? ` No element matched: ${list}.` : '';
    if (!touched.length) {
      const matched = Object.values(json).filter(v => v && typeof v === 'object').length - missed.length;
      editNote(matched > 0 ? `${file.name} changes nothing: the ${plural(matched, 'element')} it names already ${matched === 1 ? 'has' : 'have'} that context.${unmatched}`
        : missed.length ? `No element in the decomposition matches ${file.name}: ${list}.` : `${file.name} names no element.`, matched > 0 && !missed.length ? 'ok' : 'warn');
      return;
    }
    const parts = [filled ? `${plural(filled, 'value')} filled in` : '',
      replaced ? `${plural(replaced, 'value')} replaced, in ${namesOf(overwritten)}` : ''].filter(Boolean);
    undoable({
      what: `the context as it was before ${file.name}`,
      mutate: () => {
        TMParse.applyContext(m, json);
        return `Context loaded from ${file.name} for ${plural(touched.length, 'element')}: ${parts.join('; ')}.${unmatched}`;
      },
      focus: 'tool:context',
      back: 'tool:context',
      kind: replaced || missed.length ? 'warn' : '',
    });
  }

  // ---------------------------------------------------------------- run

  const wantClaude = () => state.claude.available && $('#enrichChk').checked;
  const wantReview = () => state.claude.available && $('#reviewChk').checked;

  // the MITRE data a run used, to tell later whether a kept run is still current
  const dataKey = () => state.metas.map(m => `${m.domain} ${m.version || ''}`).sort().join('|');
  const marksOut = m => ({ events: [...m.events], sequences: [...m.sequences] });
  const marksIn = m => ({ events: new Map(m && m.events), sequences: new Map(m && m.sequences) });

  /**
   * Walk the decomposition through STRIDE-LM (and, if asked, have Claude write it up and review it); rec picks up a
   * run cut short by leaving the page, while Claude wrote (kind enrich) or reviewed (kind review) it.
   */
  async function run(rec) {
    const resume = rec && (rec.kind === 'enrich' || rec.kind === 'review') ? rec : null;
    if (state.busy || (!resume && !canRun())) return;
    const focused = !focusLost();
    setBusy(true);
    const status = $('#runStatus');
    const rev = state.rev;
    const gen = resume && typeof rec.gen === 'string' && rec.gen ? rec.gen : state.gen;
    const profile = profileKey(), data = dataKey();
    const snapshot = resume ? rec.model : clone(state.model);
    const stp = resume && typeof rec.stp === 'string' ? rec.stp : state.stp;
    const shorter = resume && typeof rec.shorter === 'boolean' ? rec.shorter : state.shorter;
    // a review asked for with this run (when picking up the detail Claude was writing, as asked then)
    const askReview = resume ? resume.kind === 'review' || resume.review === true : wantReview();
    const reviewing = resume && resume.kind === 'review';
    if (saveTimer) persist(true);   // the decomposition run is the one kept in this browser
    state.running = true;
    try {
      // the model the analysis uses is the one read back from the .drawio (§3.3.9): written again if it changed since
      if (!resume && state.recon && state.recon.rev !== state.rev) { try { await currentDrawio(); } catch (e) { console.error(e); } }
      say(status, reviewing ? `Building the threat model again, to pick up Claude’s review, which was under way when ${WHEN_LEFT}…`
        : resume ? `Building the threat model again, to pick up the detail Claude was writing when ${WHEN_LEFT}…`
          : 'Walking every element through STRIDE-LM…', 'busy');
      await paint();
      const kev = await kevIndex();
      let result = TMEngine.run(TMParse.finish(clone(snapshot)), {
        models: state.models, selection: state.selection, opts: state.opts, system: (snapshot.name || '').trim() || 'the system',
        stp, shorter, kev,
      });
      let marks = { events: new Map(), sequences: new Map() };
      let claude = null, review = null;
      const input = { model: snapshot, stp, shorter, review: askReview };
      const keep = gen && gen === state.gen && keptGen() === gen;
      if (reviewing) {
        // the draft Claude was reviewing, kept in this browser as the review started (with Claude's detail, if any)
        const saved = await lastRun();
        if (saved && saved.user === USER && saved.gen === gen && saved.pending === 'review' && saved.result && Array.isArray(saved.result.events)) {
          result = saved.result;
          marks = marksIn(saved.marks);
          claude = saved.claude || null;
        }
      } else if (resume || (wantClaude() && result.events.length)) {
        claude = await enrich(result, input, status, resume, focused, marks);
      }
      if (askReview && result.events.length) {
        if (!reviewing && keep) {
          await keepRun({ user: USER, gen, at: Date.now(), snapshot, profile, data, result, marks: marksOut(marks), claude, pending: 'review',
            text: 'Claude’s review of this run didn’t finish, so the register is the draft it was reviewing.', kind: 'warn' });
        }
        review = await reviewModel(result, input, status, reviewing ? resume : null, focused);
      }
      state.review = review && review.found ? { base: result, baseMarks: marks, proposals: review.proposals, notes: review.notes,
        setAside: review.setAside, catalogue: review.catalogue, names: review.names, partial: review.partial, decisions: new Map() } : null;
      ({ result: state.result, marks: state.marks } = settle(result, marks, state.review));
      state.stale = state.rev !== rev || (!!resume && !sameModel(snapshot, state.model));
      renderResults();
      renderReview();
      if (state.recon) renderReach();   // the pairs the run doesn't show as sequences
      $('#stepRun').hidden = false;
      const s = state.result.stats;
      let text = `${s.events + s.aiEvents} threat events at ${s.locations + s.aiLocations} threat-event locations.`
        + (s.capped ? ` The shorter register left out ${plural(s.capped, 'threat')} that passed the gates.` : '')
        + (s.omitted ? ` ${plural(s.omitted, 'applicable category', 'applicable categories')} ${s.omitted === 1 ? 'is' : 'are'} not raised at an element: the STRIDE-LM coverage tab says why.` : '');
      let kind = 'ok';
      for (const part of [claude, review]) {
        if (!part) continue;
        text += ' ' + part.text;
        if (part.kind !== 'ok') kind = part.kind;
      }
      // kept for the next visit, with what it was made from (unless another tab has replaced the decomposition meanwhile)
      state.lastRun = keep ? { gen, snapshot, profile, data, text, kind } : null;
      if (state.lastRun) await saveRun();
      if (state.stale) {
        text += ' The decomposition or the threat profile has changed since this run started: run the model again to include the changes.';
        kind = 'warn';
      }
      say(status, text, kind);
      say($('#dlStatus'), '');
    } catch (e) {
      console.error(e);
      if (resume) forgetJob(resume.kind);
      say(status, `The threat model couldn't be built: ${e.message}`, 'err');
    } finally {
      state.running = false;
      setBusy(false);
      if (state.model) renderCheck();
      if (focused && focusLost()) focusTo(state.review && !reviewDone() ? '#reviewBox button' : '#runBtn');
    }
  }

  /** Keep the last run, as the analyst has decided its review so far, for the next visit. */
  function saveRun() {
    const m = state.lastRun;
    if (!m || !state.result || m.gen !== state.gen || keptGen() !== m.gen) return Promise.resolve();
    const rv = state.review;
    return keepRun({ user: USER, gen: m.gen, at: Date.now(), snapshot: m.snapshot, profile: m.profile, data: m.data, result: state.result,
      text: m.text, kind: m.kind, marks: marksOut(state.marks),
      review: rv ? { base: rv.base, baseMarks: marksOut(rv.baseMarks), proposals: rv.proposals, notes: rv.notes, setAside: rv.setAside,
        catalogue: rv.catalogue, names: rv.names, partial: !!rv.partial, decisions: [...rv.decisions] } : null });
  }

  /**
   * The register as the analyst has decided it: the draft (the engine's, with Claude's detail where asked for) with
   * the review's accepted proposals and notes applied by TMEngine, and the marks of Claude's detail renumbered to
   * follow. Rejected and undecided proposals change nothing.
   */
  function settle(base, baseMarks, rv) {
    const result = clone(base);
    let snMap = null, seqMap = null;
    if (rv) {
      const pick = (list, d) => list.filter(x => rv.decisions.get(x.id) === d);
      const accepted = pick(rv.proposals, 'accepted'), rejected = pick(rv.proposals, 'rejected').length;
      TMEngine.applyReview(result, { proposals: accepted, notes: pick(rv.notes, 'accepted'), proposed: rv.proposals.length, rejected,
        undecided: rv.proposals.length - accepted.length - rejected, notesProposed: rv.notes.length, partial: !!rv.partial },
      { models: state.models, catalogue: rv.catalogue, kev: kevNow() });
      ({ snMap, seqMap } = result.review);
    }
    const remap = (map, m) => new Map([...m].map(([k, v]) => [map ? map[k] : k, v]).filter(([k]) => k !== null && k !== undefined));
    const marks = { events: remap(snMap, baseMarks.events), sequences: remap(seqMap, baseMarks.sequences) };
    const said = claudeTextWarning(result, marks);
    if (said) result.warnings.push(said);
    return { result, marks };
  }

  /** Which rows hold Claude's detail, for the register's reader (its About sheet lists the run's warnings), when not every one does. */
  function claudeTextWarning(result, marks) {
    if (!marks.events.size) return '';
    const added = result.events.filter(ev => (ev.review || []).some(c => c.action === 'add')).length;
    const sns = kind => [...marks.events].filter(([, v]) => v === kind).map(([sn]) => sn);
    const full = sns('all'), part = sns('part');
    if (full.length >= result.events.length - added) return '';
    return (full.length ? `Claude’s text is in threat events ${snRuns(full)} (S/n)${part.length ? `, and part of it in ${snRuns(part)}` : ''}`
      : `Part of Claude’s text is in threat events ${snRuns(part)} (S/n)`) + '; the rest is the offline engine’s.'
      + (added ? ' The rows Claude’s review added are Claude’s own (the About sheet lists them).' : '');
  }

  /**
   * Text as the server can pass it on: a lone surrogate (a file can hold one, and the server can't encode it)
   * becomes U+FFFD, and text over n UTF-16 units is cut between two characters, never inside a pair.
   */
  function sendable(text, n = Infinity) {
    let s = String(text).replace(/[\ud800-\udbff][\udc00-\udfff]|[\ud800-\udfff]/g, c => (c.length === 2 ? c : '\ufffd'));
    if (s.length > n) {
      s = s.slice(0, n);
      if (/[\ud800-\udbff]$/.test(s)) s = s.slice(0, -1);
    }
    return s;
  }
  /** Every text in a request (keys too) made sendable. */
  const sendableAll = v => (typeof v === 'string' ? sendable(v) : Array.isArray(v) ? v.map(sendableAll)
    : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [sendable(k), sendableAll(x)])) : v);

  /**
   * The enrichment request (TMEngine.enrichmentRequest), cut to what the server takes in one job: every list and
   * text within its limits, and the first events in register order, as many as fit. left: the events not sent.
   */
  function enrichmentFor(result) {
    const L = Object.assign({}, ENRICH_LIMITS, state.claude.limits || {});
    const req = sendableAll(TMEngine.enrichmentRequest(result));
    const text = v => (typeof v === 'string' ? sendable(v, L.text) : v);
    const texts = o => (o && typeof o === 'object' && !Array.isArray(o) ? Object.fromEntries(Object.entries(o).map(([k, v]) => [k, text(v)])) : o);
    const list = (v, n, each = text) => (Array.isArray(v) ? v.slice(0, n).map(each) : v);
    const event = e => Object.assign(texts(e), {
      context: e.context && typeof e.context === 'object'
        ? Object.fromEntries(Object.entries(e.context).slice(0, L.context).map(([k, v]) => [sendable(k, 40), text(v)])) : e.context,
      techniques: list(e.techniques, L.techniques),
      sequence: list(e.sequence, L.steps),
    }, 'flows' in e ? { flows: list(e.flows, L.flows, texts) } : {});
    const out = Object.assign(texts(req), {
      lenses: list(req.lenses, L.lenses, texts),
      events: list(req.events || [], L.events, event),
      sequences: list(req.sequences || [], L.sequences, s => Object.assign(texts(s), { path: list(s.path, L.path) })),
    });
    for (const k of ['software', 'campaigns']) if (k in req) out[k] = list(req[k], L[k], texts);
    // and no larger than the body the server reads: the last events wait for another run
    const size = () => new Blob([JSON.stringify(out)]).size;
    while (out.events.length > 1 && size() > L.bytes * 0.95) out.events = out.events.slice(0, Math.floor(out.events.length * 0.9));
    return { request: out, left: (req.events || []).length - out.events.length };
  }

  /** A short fingerprint of a request, to tell after a reload whether a job was for the same draft. */
  function fingerprint(o) {
    const s = JSON.stringify(o);
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193);
    return `${(h >>> 0).toString(36)}.${s.length}`;
  }

  const MODEL_FIELDS = ['name', 'page', 'zones', 'elements', 'flows', 'id', 'label', 'parent', 'geometry', 'x', 'y', 'w', 'h', 'type', 'zone',
    'context', 'purpose', 'sensitivity', 'auth', 'trust', 'crownJewel', 'ai', 'source', 'target', 'bidirectional'];
  function sameModel(a, b) {
    if (!a || !b) return false;
    try {
      return JSON.stringify(TMParse.finish(clone(a)), MODEL_FIELDS) === JSON.stringify(TMParse.finish(clone(b)), MODEL_FIELDS);
    } catch (_) {
      return false;
    }
  }

  /** S/n as a reader scans them: "1–4, 6, 9–12" (at most 40 runs, then how many more). */
  function snRuns(list) {
    const sorted = [...new Set(list)].sort((a, b) => a - b);
    const runs = [];
    for (const n of sorted) {
      const last = runs[runs.length - 1];
      if (last && n === last[1] + 1) last[1] = n; else runs.push([n, n]);
    }
    const text = runs.slice(0, 40).map(([a, b]) => (a === b ? String(a) : `${a}–${b}`));
    if (runs.length > 40) return `${text.join(', ')} and ${runs.length - 40} more`;
    return text.length > 1 ? `${text.slice(0, -1).join(', ')} and ${text[text.length - 1]}` : text.join('');
  }

  const EVENT_FIELDS = ['title', 'sequence', 'event'], SEQUENCE_FIELDS = ['title', 'narrative'];
  const fieldsOf = (x, keys) => Object.fromEntries(keys.map(k => [k, x[k]]));

  /**
   * Mark what of Claude's answer the result holds, once TMEngine.applyEnrichment has merged it (was: each event's
   * and sequence's text before). A field Claude sent is used when the result took it, or when it is the engine's
   * own text, which leaves it as it was; it is refused only when the engine refuses it: asked about that field
   * alone, on a copy of the event (or sequence) as it was, the engine then says so in a warning. marks gets 'all'
   * where nothing Claude sent was refused, 'part' where some was used and some refused. Returns how many fields
   * were refused, of events and of sequences.
   */
  function markClaude(result, reply, was, marks) {
    const refuses = (events, sequences, answer) => {
      const probe = Object.assign({}, result, { events, sequences, locations: [], warnings: [] });
      try {
        TMEngine.applyEnrichment(probe, answer);
        return probe.warnings.length > 0;
      } catch (_) {
        return true;   // can't tell: not claimed as Claude's
      }
    };
    const refused = { events: 0, sequences: 0 };
    const mark = (kind, answers, items, key, keys, ask) => {
      const byKey = new Map(items.map(x => [x[key], x]));
      const seen = new Set();   // the engine takes an event's (or sequence's) first answer only
      for (const r of Array.isArray(answers) ? answers : []) {
        const x = r && byKey.get(key === 'sn' ? Number(r.sn) : String(r.id));
        if (!x || seen.has(x)) continue;
        seen.add(x);
        const before = was[kind].get(x[key]);
        let used = 0, out = 0;
        for (const k of keys) {
          if (r[k] === undefined) continue;
          if (JSON.stringify(x[k]) !== JSON.stringify(before[k]) || !ask(Object.assign({}, x, before), k, r[k])) used++;
          else out++;
        }
        refused[kind] += out;
        if (used) marks[kind].set(x[key], out ? 'part' : 'all');
      }
    };
    mark('events', reply.events, result.events, 'sn', EVENT_FIELDS,
      (ev, k, v) => refuses([ev], [], { events: [{ sn: ev.sn, [k]: v }] }));
    // a sequence's checks read its events as Claude left them, so the probe has them as they are now
    mark('sequences', reply.sequences, result.sequences, 'id', SEQUENCE_FIELDS,
      (s, k, v) => refuses(result.events, [s], { sequences: [{ id: s.id, [k]: v }] }));
    return refused;
  }

  /**
   * Have Claude write the threat events in more detail, and merge what comes back (TMEngine checks every
   * field). marks gets what Claude wrote (markClaude). Resolves to what the status line says about it: { text, kind }.
   */
  async function enrich(result, input, status, resume, focused, marks) {
    const snapshot = input.model;
    const { request, left } = enrichmentFor(result);
    const fp = fingerprint(request);
    const total = result.events.length;
    const offline = 'Claude couldn’t write the detail, so the threat events are the offline engine’s.';
    const j = newJob('enrich', status, {
      busy: resume ? `Picking up the detail Claude was writing when ${WHEN_LEFT}…`
        : `Claude is writing the ${request.events.length} threat events in more detail… this can take a few minutes.`,
      progress: p => `Claude is writing the threat events in more detail… ${p}.`,
    });
    if (resume) {
      j.id = resume.id;
      j.started = resume.started || Date.now();
      if (resume.fp !== fp) {
        // the profile or the MITRE data changed meanwhile: the job's text is for another draft
        release(j);
        const text = `${RELOADED ? 'The page was reloaded' : 'You left the page'} while Claude was writing, and the draft register has changed since, so the threat events are the offline engine’s.`;
        result.warnings.push(text);
        return { text, kind: 'warn' };
      }
    }
    if (focused && focusLost()) j.cancel.focus();
    let out;
    try {
      out = await runJob(j, { path: 'api/tm/enrich', body: request, meta: { model: snapshot, stp: input.stp, shorter: input.shorter, fp, gen: state.gen,
        review: !!input.review } });
    } catch (e) {
      const text = `${offline} ${e.message}`;
      result.warnings.push(text);
      return { text, kind: 'warn' };
    }
    const reply = out.result;
    const was = {
      events: new Map(result.events.map(ev => [ev.sn, fieldsOf(ev, EVENT_FIELDS)])),
      sequences: new Map(result.sequences.map(s => [s.id, fieldsOf(s, SEQUENCE_FIELDS)])),
    };
    const fields = reply ? TMEngine.applyEnrichment(result, reply) : 0;
    const refused = reply ? markClaude(result, reply, was, marks) : { events: 0, sequences: 0 };
    release(j, out);
    if (fields) result.warnings.push(`Claude rewrote ${fields} text fields; review its wording before relying on it. Technique IDs, mitigations and detections are unchanged and come from the MITRE data.`);
    const full = [...marks.events.values()].filter(v => v === 'all').length;
    const part = marks.events.size - full;
    // (which rows are Claude's is said once the review, if any, is settled: claudeTextWarning)
    const stopped = out.status === 'cancelled';
    const stopper = !resume ? 'You stopped Claude' : RELOADED ? 'Reloading the page stopped Claude' : 'Leaving the page stopped Claude';
    const why = [];
    if (left) why.push(`The server takes at most ${plural(request.events.length, 'threat event')} at a time, so the last ${left} weren’t sent.`);
    // the parts a cancelled job didn't get to are its own doing, not failures to report
    if (reply && reply.failed && !stopped) why.push(`${plural(reply.failed, 'part')} of the register couldn’t be written: ${(reply.errors || []).join(' ') || 'the request failed.'}`);
    if (stopped) why.push(`${stopper} before it finished.`);
    if (out.status === 'failed') why.push(out.error || 'The request failed.');
    const anyRefused = refused.events + refused.sequences > 0;
    if (total && full === total && !why.length && !anyRefused) return { text: 'Claude wrote the detail of every threat event.', kind: 'ok' };
    const written = marks.events.size;
    let lead, reasons = why;
    if (!written && stopped && !anyRefused) {
      lead = `${stopper} before it wrote any of the detail, so the threat events are the offline engine’s.`;
      reasons = left ? [why[0]] : [];
    } else if (!written) {
      lead = offline;
      if (!why.length && !anyRefused) reasons = ['Its answer couldn’t be used.'];
    } else if (full === total) lead = 'Claude wrote the detail of every threat event.';
    else {
      lead = (full ? `Claude wrote the detail of ${full} of ${plural(total, 'threat event')}${part ? `, and part of it for ${part} more` : ''}`
        : `Claude wrote part of the detail of ${part} of ${plural(total, 'threat event')}`)
        + `; ${part ? 'the rest is' : 'the others keep'} the offline engine’s text.`;
      // nothing of theirs refused and nothing went wrong: Claude didn't answer for them
      if (!why.length && !refused.events) reasons = ['Its answer left them out.'];
    }
    // what the engine refused (its own warning says how much, and why)
    const unused = !anyRefused ? '' : !refused.events ? 'Some of what it wrote for the attack sequences couldn’t be used'
      : written ? 'Some of what it wrote couldn’t be used' : 'What it wrote couldn’t be used';
    // the status line points at those notes; the register's About sheet, which lists the same warnings, has no figures
    const sentences = where => [lead, ...reasons, unused ? `${unused}${where}.` : ''].filter(Boolean).join(' ');
    result.warnings.push(sentences(''));
    return { text: sentences(', as the notes below the figures say'), kind: 'warn' };
  }

  // ---------------------------------------------------------------- Claude's review

  /**
   * The review request (TMEngine.reviewRequest: the system, the STP, every element, flow, row and omitted cell, and the
   * catalogue of techniques built from the local MITRE data), every text within the server's limits; or the problem
   * that keeps it from being sent whole (a register too large for one review is not reviewed in part).
   */
  function reviewFor(result) {
    const L = Object.assign({}, REVIEW_LIMITS, state.claude.reviewLimits || {});
    const req = sendableAll(TMEngine.reviewRequest(result, state.models));
    const texts = o => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, typeof v === 'string' ? sendable(v, L.text) : v]));
    Object.assign(req, {
      system: sendable(req.system, L.text),
      stp: req.stp.slice(0, L.stp).map(t => sendable(t, L.text)),
      lenses: req.lenses.slice(0, L.lenses).map(texts),
      elements: req.elements.map(e => Object.assign(texts(e), { context: texts(e.context) })),
      flows: req.flows.map(texts),
      rows: req.rows.map(r => Object.assign(texts(r), { techniques: r.techniques.slice(0, L.techniques) })),
      omitted: req.omitted.map(texts),
      catalogue: req.catalogue.slice(0, L.catalogue).map(texts),
    });
    const over = [['rows', 'threat events'], ['elements', 'elements'], ['flows', 'data flows'], ['omitted', 'applicable categories not raised']]
      .find(([k]) => req[k].length > L[k]);
    if (over) return { problem: `the register has ${req[over[0]].length} ${over[1]}, more than the server reviews in one go (${L[over[0]]}).` };
    if (new Blob([JSON.stringify(req)]).size > L.bytes) return { problem: 'the threat model is larger than the server takes in one request.' };
    return { request: req };
  }

  /**
   * Have Claude review the threat model. Its answer is checked (TMEngine.vetReview: a technique ID not in the
   * catalogue and the local MITRE data is dropped, never shown) and offered to the analyst, who accepts or rejects
   * each proposal. Resolves to what the status line says, and, when there is something to decide, found: true with
   * the proposals, notes, what was set aside and the catalogue.
   */
  async function reviewModel(result, input, status, resume, focused) {
    const { request, problem } = reviewFor(result);
    if (problem) return { text: `Claude couldn’t review the threat model: ${problem}`, kind: 'warn' };
    const fp = fingerprint(request);
    const j = newJob('review', status, {
      busy: resume ? `Picking up Claude’s review, which was under way when ${WHEN_LEFT}…`
        : `Claude is reviewing the threat model (${plural(request.rows.length, 'threat event')})… this can take a few minutes.`,
      progress: p => `Claude is reviewing the threat model… ${p}.`,
    });
    if (resume) {
      j.id = resume.id;
      j.started = resume.started || Date.now();
      if (resume.fp !== fp) {
        release(j);
        return { text: `${RELOADED ? 'The page was reloaded' : 'You left the page'} while Claude was reviewing, and the draft register has changed since, so its review wasn’t used.`, kind: 'warn' };
      }
    }
    if (focused && focusLost()) j.cancel.focus();
    let out;
    try {
      out = await runJob(j, { path: 'api/tm/review', body: request, meta: { model: input.model, stp: input.stp, shorter: input.shorter, fp, gen: state.gen } });
    } catch (e) {
      return { text: `Claude couldn’t review the threat model: ${e.message}`, kind: 'warn' };
    }
    release(j, out);
    const reply = out.result;
    const stopped = out.status === 'cancelled';
    const stopper = !resume ? 'You stopped Claude' : RELOADED ? 'Reloading the page stopped Claude' : 'Leaving the page stopped Claude';
    if (!reply) {
      return { text: stopped ? `${stopper} before it finished its review, so the register is the engine’s.`
        : `Claude couldn’t review the threat model: ${out.error || 'the request failed.'}`, kind: 'warn' };
    }
    const catalogue = request.catalogue.map(t => t.id);
    const vet = TMEngine.vetReview(result, reply, { models: state.models, catalogue });
    const names = Object.fromEntries(request.catalogue.filter(t => vet.proposals.some(p => (p.techniques || []).includes(t.id))).map(t => [t.id, t.name]));
    const n = vet.proposals.length, k = vet.notes.length;
    const server = reply.dropped && typeof reply.dropped === 'object' ? reply.dropped : {};
    const aside = vet.setAside.length + (Number(server.proposals) || 0);
    const ids = vet.droppedIds + (Number(server.techniques) || 0);
    const said = [];
    if (stopped && !(n + k)) said.push(`${stopper} before it finished its review, so the register is the engine’s.`);
    else if (stopped) said.push(`${stopper} before it finished its review: what it proposed for the parts it reviewed is below.`);
    if (!stopped || n + k) said.push(n || k ? `Claude’s review proposes ${plural(n, 'change')}${k ? ` and ${plural(k, 'note')}` : ''}: accept or reject each below, before you download the deliverables.`
      : 'Claude’s review proposes no change.');
    if (reply.failed && !stopped) said.push(`${plural(reply.failed, 'part')} of the review couldn’t be done: ${(reply.errors || []).join(' ') || 'the request failed.'}`);
    if (ids) said.push(`${plural(ids, 'technique ID')} Claude gave ${ids === 1 ? 'isn’t' : 'aren’t'} in the catalogue it was sent or the local MITRE data, so ${ids === 1 ? 'it was' : 'they were'} dropped.`);
    if (aside) said.push(`${plural(aside, 'more proposal')} ${aside === 1 ? 'was' : 'were'} set aside: ${aside === 1 ? 'it' : 'they'} named a row, element or technique this threat model doesn’t have, held a link, or repeated another.`);
    return { text: said.join(' '), kind: stopped || reply.failed ? 'warn' : 'ok', found: n + k > 0 || !stopped,
      proposals: vet.proposals, notes: vet.notes, setAside: vet.setAside, catalogue, names, partial: stopped || !!reply.failed };
  }

  const ACTION = { add: 'Add a threat event', drop: 'Drop a threat event', rerate: 'Change a severity', techniques: 'Replace the techniques' };
  const reviewDone = () => !state.review || [...state.review.proposals, ...state.review.notes].every(x => state.review.decisions.has(x.id));

  /** The review's proposals and notes, each to accept or reject (or all at once), with how many are decided. */
  function renderReview() {
    const box = $('#reviewBox');
    const rv = state.review;
    if (!rv) {
      box.hidden = true;
      box.replaceChildren();
      return;
    }
    const base = rv.base;
    const evBySn = new Map(base.events.map(ev => [ev.sn, ev]));
    const label = id => (base.model.elements.find(e => e.id === id) || { label: id }).label;
    const cat = code => (TMEngine.CATEGORIES.find(c => c.code === code) || { name: code }).name;
    const tech = id => (rv.names && rv.names[id] ? `${id} ${rv.names[id]}` : id);
    const rowText = ev => `draft S/n ${ev.sn}: ${label(ev.element)} — ${ev.stride}${ev.ai ? '' : `, ${ev.lens}`}, ${ev.severity} — “${ev.title}”`;
    const what = p => {
      const ev = evBySn.get(p.sn);
      if (p.action === 'add') {
        const eng = TMEngine.engineSeverityForAdd(base, p).severity;
        return [el('p', {}, `At ${label(p.element)} — ${cat(p.category)} (${p.category}), lens `, el('span', { class: 'nowrap', text: p.lens }), ', ',
          el('span', { class: `sev ${p.severity}`, text: p.severity }), ' (Claude); engine rubric: ',
          el('span', { class: `sev ${eng}`, text: eng })),
          el('p', {}, el('strong', { text: p.title }), ` ${p.event}`),
          el('p', { class: 'note', text: `Sequence of attack: ${p.sequence.join(' → ')}` }),
          el('p', { class: 'note', text: `Techniques: ${p.techniques.map(tech).join('; ')}` })];
      }
      if (p.action === 'drop') return [el('p', { text: `Leave out ${rowText(ev)}.` })];
      if (p.action === 'rerate') return [el('p', {}, `Rate ${rowText(ev)} as `, el('span', { class: `sev ${p.severity}`, text: p.severity }), '.')];
      return [el('p', { text: `Cite ${p.techniques.map(tech).join('; ')} for ${rowText(ev)}, in place of ${ev.techniques.map(t => t.id).join(', ')}.` })];
    };
    const item = (x, i, head, body, reason) => el('li', { class: 'proposal', 'data-id': x.id },
      el('h4', { id: `rv-${x.id}` }, `${i}. ${head}`),
      ...body,
      reason ? el('p', { class: 'note why' }, el('strong', { text: 'Why: ' }), reason) : null,
      el('div', { class: 'row p-actions', role: 'group', 'aria-labelledby': `rv-${x.id}` },
        el('button', { type: 'button', 'data-act': 'accepted', 'aria-pressed': 'false', disabled: !reviewReady(), on: { click: () => decide([x.id], 'accepted', true) } }, 'Accept'),
        el('button', { type: 'button', 'data-act': 'rejected', 'aria-pressed': 'false', disabled: !reviewReady(), on: { click: () => decide([x.id], 'rejected', true) } }, 'Reject'),
        el('span', { class: 'p-state note' })));
    const all = [...rv.proposals, ...rv.notes].map(x => x.id);
    if (!all.length) {
      box.replaceChildren(el('h3', { id: 'reviewHead', text: 'Claude’s review' }),
        el('p', { class: 'note', text: `Claude proposes no change to this register${rv.partial ? ' in the parts it reviewed' : ''}. The register’s About sheet says so.` }));
      box.hidden = false;
      return;
    }
    box.replaceChildren(...[
      el('h3', { id: 'reviewHead', text: 'Claude’s review' }),
      el('p', { class: 'note', text: 'Claude reviewed the draft register: is each threat event specific to this system, do the crown jewels '
        + 'carry High ratings, can each omission be defended, do the techniques fit the event and not only the category. Nothing it '
        + 'proposes changes the register until you accept it; what you accept goes through the engine (techniques checked against '
        + 'the local MITRE data, mitigations and detections looked up locally), and the register’s About sheet lists it. A note you '
        + 'accept is kept on the About sheet.' }),
      reviewReady() ? null : el('p', { class: 'busy-line err', id: 'reviewNoData', role: 'status', text: REVIEW_NO_DATA }),
      el('div', { class: 'row' },
        el('button', { type: 'button', id: 'reviewAcceptAll', disabled: !reviewReady(), on: { click: () => decide(all, 'accepted') } }, 'Accept all'),
        el('button', { type: 'button', id: 'reviewRejectAll', disabled: !reviewReady(), on: { click: () => decide(all, 'rejected') } }, 'Reject all'),
        el('span', { id: 'reviewCount', class: 'note', role: 'status', 'aria-live': 'polite' })),
      rv.proposals.length ? el('ol', { class: 'proposals', 'aria-label': 'Proposed changes' },
        rv.proposals.map((p, i) => item(p, i + 1, ACTION[p.action], what(p), p.reason))) : null,
      rv.notes.length ? el('h4', { class: 'notes-head', text: 'Notes' }) : null,
      rv.notes.length ? el('ol', { class: 'proposals', 'aria-label': 'Notes' },
        rv.notes.map((n, i) => item(n, i + 1, n.element ? `Note on ${label(n.element)}` : 'Note on the system', [el('p', { text: n.note })], ''))) : null,
      rv.setAside.length ? el('p', { class: 'note', text: `${plural(rv.setAside.length, 'proposal')} set aside and not shown: ${[...new Set(rv.setAside.map(x => x.why))].join('; ')}.` }) : null,
    ].filter(Boolean));
    box.hidden = false;
    showDecisions();
  }

  /** The buttons' pressed states and the count, in place (focus stays where it is). */
  function showDecisions() {
    const rv = state.review;
    const box = $('#reviewBox');
    for (const li of box.querySelectorAll('li.proposal')) {
      const d = rv.decisions.get(li.dataset.id) || '';
      li.dataset.decided = d;
      for (const b of li.querySelectorAll('button[data-act]')) b.setAttribute('aria-pressed', String(b.dataset.act === d));
      li.querySelector('.p-state').textContent = d === 'accepted' ? 'Accepted' : d === 'rejected' ? 'Rejected' : 'Not decided';
    }
    const items = [...rv.proposals, ...rv.notes];
    const acc = items.filter(x => rv.decisions.get(x.id) === 'accepted').length;
    const rej = items.filter(x => rv.decisions.get(x.id) === 'rejected').length;
    const left = items.length - acc - rej;
    $('#reviewCount').textContent = `${acc} accepted, ${rej} rejected, ${left} to decide.`
      + (left ? ' Decide on each before you download the deliverables.' : ' The results and downloads reflect what you accepted.');
  }

  /** Accept or reject items (pressing a decision already made takes it back), then settle the register again. */
  function decide(ids, d, toggle) {
    const rv = state.review;
    if (!rv || state.busy) return;
    if (!reviewReady()) { say($('#dlStatus'), REVIEW_NO_DATA, 'err'); return; }
    for (const id of ids) {
      if (toggle && rv.decisions.get(id) === d) rv.decisions.delete(id);
      else rv.decisions.set(id, d);
    }
    try {
      ({ result: state.result, marks: state.marks } = settle(rv.base, rv.baseMarks, rv));
    } catch (e) {
      console.error(e);
      say($('#dlStatus'), `The decision couldn’t be applied: ${e.message}`, 'err');
    }
    renderResults();
    showDecisions();
    say($('#dlStatus'), '');
    saveRun();
  }

  // ---------------------------------------------------------------- Claude jobs

  /*
   * Claude's work runs as a job on the server (api/tm/decompose, api/tm/enrich or api/tm/review), polled at api/tm/job, so
   * no proxy times out on a long request. The server runs one job at a time per user, and keeps a finished
   * job's result until the page releases it (api/tm/cancel) or 15 minutes pass. This tab keeps the job it is
   * waiting for in sessionStorage, so that after a reload it can pick up what the job did.
   */
  const jobs = { current: null, stopped: new Set(), leaving: false };   // leaving: the page is going away (pagehide)
  const WHAT = { decompose: 'reading a picture of a diagram', enrich: 'writing threat events in more detail', review: 'reviewing a threat model' };

  function jobRecord() {
    const r = session.get(JOB_KEY);
    return r && r.user === USER && typeof r.id === 'string' && r.id && ['decompose', 'enrich', 'review'].includes(r.kind) ? r : null;
  }

  /**
   * Stop a running job, and release a finished one's result (release false: leave a finished job to be collected,
   * which the page does as it closes, for a reload to pick up). keepalive lets it go out as the page closes.
   */
  function cancelRequest(id, { keepalive = false, release = true } = {}) {
    try {
      return fetch('api/tm/cancel', {
        method: 'POST', credentials: 'same-origin', cache: 'no-store', keepalive,
        headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
        body: JSON.stringify(release ? { job: id } : { job: id, release: false }),
      }).catch(() => { /* the server forgets it in time anyway */ });
    } catch (_) {
      return Promise.resolve();
    }
  }

  /** A job's status line: a spinner, its text, room for another control, and Cancel. Parts change in place, so focus stays put. */
  function newJob(kind, line, { busy, progress }) {
    // started: when the server took the job (set once it has); the page's deadline runs from then
    const j = { id: '', kind, started: 0, stopping: 0, wake: null, busy, progress };
    const text = el('span', { text: busy });
    const extra = el('span', { class: 'row', hidden: true });
    j.cancel = el('button', { type: 'button', text: 'Cancel', on: { click: () => cancelJob(j) } });
    for (const k of ['err', 'warn', 'ok']) line.classList.remove(k);
    line.classList.add('busy-line');
    line.replaceChildren(el('span', { class: 'spinner', 'aria-hidden': 'true' }), text, extra, j.cancel);
    j.say = t => { if (text.textContent !== t) text.textContent = t; };
    j.extra = (...nodes) => {
      const had = extra.contains(document.activeElement);
      extra.replaceChildren(...nodes);
      extra.hidden = !nodes.length;
      if (had && !nodes.length) j.cancel.focus();
    };
    return j;
  }

  function cancelJob(j) {
    if (j.stopping) return;
    j.stopping = Date.now();
    if (j.id) {
      jobs.stopped.add(j.id);
      cancelRequest(j.id);
    }
    j.cancel.setAttribute('aria-disabled', 'true');   // not disabled: that would drop keyboard focus
    j.cancel.textContent = 'Stopping…';
    j.say('Stopping Claude…');
    if (j.wake) j.wake();
  }

  /** Wait ms, or until the job is woken (by Cancel). */
  const nap = (j, ms) => new Promise(resolve => {
    const done = () => { clearTimeout(timer); j.wake = null; resolve(); };
    const timer = setTimeout(done, ms);
    j.wake = done;
  });

  /**
   * Run a Claude job to its end: start it (unless it is one picked up after a reload), then poll it. Resolves
   * to { status: 'done' | 'cancelled' | 'failed', result, error }; rejects when the job can't be started. The
   * caller uses the result, then calls release().
   */
  async function runJob(j, { path, body, meta, extra, onStart }) {
    jobs.current = j;
    try {
      if (!j.id) {
        const id = await startJob(j, path, body);
        if (!id) return { status: 'cancelled', result: null };
        j.id = id;
        // the 20 minutes run from now, not from the click: time spent waiting behind another job doesn't count, so
        // the server's own deadline for the job (15 minutes) always comes first
        j.started = Date.now();
        const rec = { user: USER, id, kind: j.kind, started: j.started };
        // too large to keep whole: without extra (an earlier pass's result), then without meta
        if (!(extra && session.set(JOB_KEY, Object.assign({}, rec, meta, extra))) && !session.set(JOB_KEY, Object.assign({}, rec, meta))) session.set(JOB_KEY, rec);
        if (onStart) onStart();
        if (j.stopping) {   // Cancel was pressed while it was being started
          jobs.stopped.add(id);
          cancelRequest(id);
        }
      }
      return await pollJob(j);
    } finally {
      if (jobs.current === j) jobs.current = null;
    }
  }

  /** POST the job. When this user already has one running, wait for it to end (offering to cancel it), then try again. */
  async function startJob(j, path, body) {
    for (;;) {
      if (j.stopping) return '';
      try {
        const { job } = await api(path, body);
        if (typeof job !== 'string' || !job) throw new Error('The server didn’t start the request.');
        return job;
      } catch (e) {
        const other = e.status === 429 && e.data && typeof e.data.job === 'string' ? e.data.job : '';
        if (!other) throw e;
        if (!(await waitForOther(j, other, e.data.kind))) return '';
      }
    }
  }

  /** Wait while another of this user's Claude jobs runs. Resolves true once it has ended, false on Cancel. */
  async function waitForOther(j, other, kind) {
    const stopping = jobs.stopped.has(other);
    j.say(stopping ? 'Your last Claude request is still stopping. This one starts as soon as it has.'
      : `You already have a Claude request running (${WHAT[kind] || 'another task'}), in another tab or window. This one starts as soon as it ends.`);
    if (!stopping) {
      const btn = el('button', { type: 'button', text: 'Cancel that request', on: { click: () => {
        if (btn.getAttribute('aria-disabled')) return;
        jobs.stopped.add(other);
        // stops it if it is still running; if it has just ended, the tab that started it can still collect it
        cancelRequest(other, { release: false });
        btn.setAttribute('aria-disabled', 'true');
        btn.textContent = 'Stopping it…';
        if (j.wake) j.wake();
      } } });
      j.extra(btn);
    }
    const since = Date.now();   // the server ends any job within 15 minutes, so this wait has a bound of its own
    try {
      for (let wait = 1000; ; wait = Math.min(wait * 1.5, 5000)) {
        await nap(j, wait);
        if (j.stopping) return false;
        if (Date.now() > since + JOB_WAIT) throw new Error('Your other Claude request was still running after 20 minutes. Cancel it, or try again later.');
        try {
          const s = await api('api/tm/job?id=' + encodeURIComponent(other));
          if (s.status !== 'running') return true;
        } catch (e) {
          if (e.status === 404) return true;   // it ended and its result was collected
          if (e.status === 401) throw e;
        }
      }
    } finally {
      j.extra();
      if (!j.stopping) j.say(j.busy);
    }
  }

  /**
   * Poll a job until it ends. A poll that fails on the way (no answer, a 5xx, an answer cut short) is tried
   * again, waiting longer each time, until the page's deadline; a 401 or 404 ends the wait.
   */
  async function pollJob(j) {
    let wait = 1000, failures = 0;
    for (;;) {
      await nap(j, j.stopping ? 500 : wait);
      if (j.stopping && Date.now() - j.stopping > STOP_WAIT) {
        return { status: 'cancelled', result: null };   // still ending: the server stops it, and forgets it in time
      }
      if (!j.stopping && Date.now() > j.started + JOB_WAIT) {
        jobs.stopped.add(j.id);
        cancelRequest(j.id);
        return { status: 'failed', result: null, error: 'Claude took more than 20 minutes, so the page stopped waiting.' };
      }
      let s;
      try {
        s = await api('api/tm/job?id=' + encodeURIComponent(j.id));
      } catch (e) {
        if (e.status === 401) return { status: 'failed', result: null, error: 'Your session has ended. Sign in again, then try again.', signedOut: true };
        // after Cancel, a job that had just ended has been released by it
        if (e.status === 404 && j.stopping) return { status: 'cancelled', result: null, gone: true };
        if (e.status === 404) return { status: 'failed', result: null, error: 'The server no longer knows this request (it may have been restarted).', gone: true };
        if (!transient(e)) return { status: 'failed', result: null, error: e.message };
        failures++;
        wait = Math.min(30000, 2000 * 2 ** Math.min(failures - 1, 4));
        if (!j.stopping) j.say(`${j.busy} The server didn’t answer; trying again in ${Math.round(wait / 1000)} seconds.`);
        continue;
      }
      if (failures) {
        failures = 0;
        wait = 1000;
        if (!j.stopping) j.say(j.busy);
      }
      if (s.status === 'running') {
        if (!j.stopping) j.say(s.progress ? j.progress(s.progress) : j.busy);
        wait = Math.min(wait + 500, 3000);
        continue;
      }
      return { status: s.status === 'done' || s.status === 'cancelled' ? s.status : 'failed', result: s.result || null,
        error: s.error || (s.status === 'done' || s.status === 'cancelled' ? '' : 'The request failed.') };
    }
  }

  /** The page is done with a job: the server can forget its result, and this tab stops remembering it. */
  function release(j, out) {
    if (out && out.signedOut) return;   // picked up again after signing in
    if (j.id && !(out && out.gone)) cancelRequest(j.id);
    const rec = session.get(JOB_KEY);
    if (rec && rec.id === j.id) session.remove(JOB_KEY);
  }

  /** Let go of the job this tab remembers (of that kind), so a failure to use it isn't met again on every visit. */
  function forgetJob(kind) {
    const rec = jobRecord();
    if (!rec || rec.kind !== kind) return;
    cancelRequest(rec.id);
    session.remove(JOB_KEY);
  }

  /** After a reload: pick up the Claude job this tab was waiting for, and use what it did. */
  function resumeJob(rec) {
    if (rec.kind === 'decompose' && rec.width > 0 && rec.height > 0) return claudeRead(rec);
    if ((rec.kind === 'enrich' || rec.kind === 'review') && rec.model && Array.isArray(rec.model.elements) && state.models['enterprise-attack']) return run(rec);
    forgetJob(rec.kind);   // nothing on this page can use it
    return null;
  }

  // ---------------------------------------------------------------- results

  const TABS = [['events', 'Threat events'], ['profile', 'Threat profile'], ['sequences', 'Attack sequences'], ['coverage', 'STRIDE-LM coverage']];

  function renderResults() {
    const r = state.result;
    const s = r.stats;
    const kpi = (v, l) => el('div', { class: 'kpi' }, el('div', { class: 'v', text: String(v) }), el('div', { class: 'l', text: l }));
    $('#kpis').replaceChildren(
      kpi(s.elements, 'elements'), kpi(s.flows, 'data flows'), kpi(s.zones, 'trust zones'),
      kpi(s.events, `ATT&CK threat events (${s.high} High, ${s.medium} Medium, ${s.low} Low)`),
      kpi(s.aiEvents, `AI threat events (MAESTRO / ATLAS)`),
      kpi(r.sequences.length, 'attack sequences'));
    // where the lenses came from, and what is left out (on screen, not only in the register)
    const lensNote = $('#lensNote');
    const source = r.lensSource || (r.profile.actors.length ? 'profile' : 'generic');
    const omitted = Array.isArray(r.omitted) ? r.omitted.length : 0;
    lensNote.replaceChildren(
      source === 'stp' ? `Lenses: the Sectorial Threat Profile written above (${plural(r.lenses.length, 'threat')})${r.profile.actors.length ? `; the techniques MITRE records for ${r.profile.short} are cited first where they fit (◆)` : ''}.`
        : source === 'profile' ? `Lenses: the themes of the threat profile (${r.profile.short}). Writing the sector’s threats in the Sectorial Threat Profile box gives lenses of your own.`
          : 'Lenses: none written and no threat profile, so a generic external attacker is assumed. Writing the sector’s threats in the Sectorial Threat Profile box gives better results.',
      ' ', r.options && r.options.shorter
        ? `Shorter register: at most two to five threats an element, one lens per category${s.capped ? `; ${plural(s.capped, 'threat')} that passed the gates ${s.capped === 1 ? 'was' : 'were'} left out` : ''}.`
        : 'Every applicable threat is raised, one row per lens.',
      omitted ? ` ${plural(omitted, 'applicable category', 'applicable categories')} not raised at an element ${omitted === 1 ? 'is' : 'are'} listed with why on the STRIDE-LM coverage tab.` : '');
    // the decomposition's own problems are the DFD check's to say (step 3); here, what the run found (the register's
    // About sheet still lists both)
    const said = new Set(r.model && Array.isArray(r.model.warnings) ? r.model.warnings : []);
    const own = r.warnings.filter(w => !said.has(w));
    const warns = $('#runWarnings');
    warns.replaceChildren(...own.map(w => el('li', { text: w })));
    warns.hidden = !own.length;
    const counts = { events: r.events.length, profile: r.lenses.length, sequences: r.sequences.length,
      coverage: Array.isArray(r.omitted) ? r.omitted.length : 0 };
    if (!TABS.some(t => t[0] === state.tab)) state.tab = 'events';
    $('#resultTabs').replaceChildren(...TABS.map(([key, label]) => el('button', {
      type: 'button', role: 'tab', id: `tab-${key}`, 'aria-controls': 'resultBody', 'aria-selected': String(key === state.tab),
      tabindex: key === state.tab ? '0' : '-1', 'data-tab': key,
      text: key === 'coverage' ? (counts.coverage ? `${label} (${counts.coverage} not raised)` : label) : key in counts ? `${label} (${counts[key]})` : label,
      on: { click: () => selectTab(key), keydown: tabKey },
    })));
    renderTab();
    $('#results').hidden = false;
  }

  /** Show a tab's panel. The tabs themselves stay (only their state changes), so keyboard focus stays on them. */
  function selectTab(key, focus) {
    state.tab = key;
    for (const b of $('#resultTabs').querySelectorAll('[role="tab"]')) {
      const on = b.dataset.tab === key;
      b.setAttribute('aria-selected', String(on));
      b.tabIndex = on ? 0 : -1;
      if (on && focus) b.focus();
    }
    renderTab();
  }

  // The ARIA tabs keys: the arrow keys move to the previous or next tab and show it; Home and End, the first and last.
  function tabKey(ev) {
    const keys = TABS.map(t => t[0]);
    const i = keys.indexOf(ev.currentTarget.dataset.tab);
    const to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: keys.length - 1 }[ev.key];
    if (to === undefined) return;
    ev.preventDefault();
    selectTab(keys[(to + keys.length) % keys.length], true);
  }

  function renderTab() {
    const body = $('#resultBody');
    body.setAttribute('aria-labelledby', `tab-${state.tab}`);
    body.replaceChildren({ events: eventsTable, profile: profileTable, sequences: sequencesList, coverage: coverageTable }[state.tab]());
    body.scrollTop = 0;
  }

  const elementLabel = id => (state.result.model.elements.find(e => e.id === id) || { label: id }).label;

  /** Marks what Claude wrote, so the analyst can find the text to review: all of it, or part (the rest is the engine's). */
  function byClaude(mark) {
    if (!mark) return null;
    return el('span', { class: 'by-claude', title: mark === 'all' ? 'Claude wrote this text' : 'Claude wrote part of this text; the rest is the offline engine’s' },
      mark === 'all' ? 'by Claude' : 'partly by Claude');
  }

  /** What an accepted proposal of Claude's review changed in a row (its reason in the tooltip). */
  function byReview(ev, action) {
    const c = (ev.review || []).find(x => x.action === action);
    if (!c) return null;
    const text = { add: 'added on review', rerate: `was ${c.from}; changed on review`, techniques: 'replaced on review' }[action];
    return el('span', { class: 'by-claude by-review', title: `Claude’s review, accepted: ${c.reason}` }, text);
  }

  /** 'Profile match: 2 of 5 ◆', apart from severity (which the profile doesn't raise). */
  function profileMatch(ev) {
    const m = ev.profileMatch;
    if (!m || typeof m.attributed !== 'number') return null;
    return el('div', { class: 'note match' }, m.attributed ? `Profile match: ${m.attributed} of ${m.of} ◆` : 'Profile match: none');
  }

  function eventsTable() {
    const r = state.result;
    const lensOf = new Map(r.lenses.map(l => [l.id, l]));
    return el('table', {},
      el('thead', {}, el('tr', {}, ['S/n', 'DFD #', 'Element', 'STRIDE-LM and lens', 'Threat', 'Severity', 'Techniques'].map(h => el('th', { text: h })))),
      el('tbody', {}, r.events.map(ev => el('tr', {},
        el('td', { class: 'num', text: String(ev.sn) }),
        el('td', { class: 'num', text: String(ev.dfd) }),
        el('td', { text: elementLabel(ev.element) }),
        // the lens that tells the row (its STP number and short name), under the category
        el('td', {}, ev.stride, ev.ai ? null : el('div', { class: 'note lens' }, el('span', { class: 'lens-id', text: ev.lens }),
          lensOf.has(ev.lens) && lensOf.get(ev.lens).short ? ` ${lensOf.get(ev.lens).short}` : '')),
        el('td', {}, el('strong', { text: ev.title }), byClaude(state.marks.events.get(ev.sn)), byReview(ev, 'add'), el('div', { class: 'note', text: ev.event })),
        el('td', {}, el('span', { class: `sev ${ev.severity}`, text: ev.severity }), byReview(ev, 'rerate'), profileMatch(ev)),
        el('td', { class: 'techs' }, ev.techniques.map(t => el('div', { title: t.name }, `${t.id}${t.attributed ? ' ◆' : ''}`)), byReview(ev, 'techniques'))))));
  }

  function profileTable() {
    const r = state.result;
    const rows = r.lenses.map(l => el('tr', {},
      el('td', { text: l.id }), el('td', {}, el('strong', { text: l.name }), el('div', { class: 'note', text: l.evidence })),
      el('td', { class: 'techs' }, l.techniques.slice(0, 12).map(t => el('div', { text: t })),
        l.techniques.length > 12 ? el('div', { class: 'note', text: `and ${l.techniques.length - 12} more` }) : null),
      el('td', { text: l.status })));
    const ai = r.aiProfile.map(l => el('tr', {},
      el('td', { text: l.layer }), el('td', {}, el('strong', { text: `${l.layerName} — ${l.lens}` }), el('div', { class: 'note', text: l.summary })),
      el('td', { class: 'techs' }, l.techniques.map(t => el('div', { text: t }))), el('td', { class: 'note', text: l.caseStudies })));
    return el('div', {},
      el('table', {}, el('thead', {}, el('tr', {}, ['ID', 'Threat (lens) and evidence', 'Techniques', 'Status'].map(h => el('th', { text: h })))), el('tbody', {}, rows)),
      ai.length ? el('h3', { style: 'font-size:15px;margin:18px 0 6px', text: 'AI threat profile (MAESTRO layers, MITRE ATLAS)' }) : null,
      ai.length ? el('table', {}, el('thead', {}, el('tr', {}, ['Layer', 'Lens', 'ATLAS techniques', 'Case studies'].map(h => el('th', { text: h })))), el('tbody', {}, ai)) : null);
  }

  // What kind of origin an exposure point is, as the attack sequences name it (AttackSurface.KINDS).
  const ORIGIN_KIND = { internet: 'internet user group', partner: 'partner', supplier: 'supplier', vendor: 'vendor',
    'cloud/ai-service': 'cloud / AI service', 'other-system': 'other system', transit: 'carrier / transit network',
    ot: 'OT / IoT source', management: 'management path', internal: 'internal user group', other: 'other external party' };
  const STEP_ROLE = { origin: 'origin', entry: 'entry', pivot: 'pivot', action: 'action', objective: 'crown jewel', transit: 'carrier network crossed' };
  const CATEGORY_NAME = { S: 'Spoofing', T: 'Tampering', R: 'Repudiation', I: 'Information Disclosure', D: 'Denial of Service',
    E: 'Elevation of Privilege', LM: 'Lateral Movement' };
  /** Why an element counts as a crown jewel: marked so, or the word its purpose or sensitivity uses. */
  const crownWhy = why => (why === 'flag' ? 'marked as a crown jewel in the decomposition'
    : typeof why === 'string' && why.startsWith('word:') ? `its purpose or sensitivity says “${why.slice(5)}”` : '');
  const seqIds = ids => (ids.length === 1 ? `sequence ${ids[0]}` : `sequences ${ids.join(', ')}`);

  /** What the KEV examples on the steps are, or why there are none. */
  function kevNote(surface) {
    const st = surface && surface.kev ? surface.kev.status : 'not-loaded';
    if (st === 'ok' || st === 'carried') {
      return 'KEV examples are CISA Known Exploited Vulnerabilities catalogue entries that CTID maps to the step’s technique — '
        + 'not checked against your asset. Those matching the element’s product class come first; “not product-specific” ones '
        + 'match the technique only. External parties carry none.'
        + (st === 'carried' ? ' They are the examples of the run as first built (the KEV mapping was not read again for the review).' : '');
    }
    if (st === 'empty') return 'The CISA KEV mapping pulled in this browser maps no CVE to Enterprise ATT&CK, so the steps carry no KEV examples.';
    return 'No CISA KEV mapping is pulled in this browser, so the steps carry no KEV examples: pull “CISA Known Exploited '
      + 'Vulnerabilities” on the Threat Library page, then run the model again.';
  }

  /** The exposure points (origins) and crown jewels, each with the sequences that start or end there, or why none does. */
  function surfaceBlock(r, surface) {
    const cov = surface.coverage || {};
    const covOf = (list, id) => (Array.isArray(list) ? list.find(x => x.id === id) : null) || { sequences: [], why: null };
    const eps = Array.isArray(surface.exposurePoints) ? surface.exposurePoints : [];
    const cjs = Array.isArray(surface.crownJewels) ? surface.crownJewels : [];
    const conv = Array.isArray(surface.convergence) ? surface.convergence : [];
    const covered = (c, none) => (c.sequences && c.sequences.length ? seqIds(c.sequences)
      // covered by another point's sequence: the path it shares, from the element where it joins
      : c.whyCode === 'same-path' ? el('span', { class: 'note', 'data-same': (c.sameAs || []).map(x => x.sequence).join(',') }, `covered — ${c.why}`)
      : el('span', { class: 'flag' }, `none — ${c.why || none}`));
    const tierWords = p => (p.tier === 'primary' ? 'primary' : p.tier === 'secondary' ? 'secondary' : '');
    return el('div', { class: 'seq-cover', id: 'seqSurface' },
      el('h4', { text: `Exposure points (${eps.length}): where an attacker can start` }),
      eps.length ? el('table', { id: 'seqOrigins' },
        el('thead', {}, el('tr', {}, ['ID', 'Exposure point (origin → entry zone)', 'Kind (priority)', 'Enters at', 'Attack sequences'].map(h => el('th', { text: h })))),
        el('tbody', {}, eps.map(p => el('tr', { 'data-origin': p.id },
          el('td', { text: p.id }),
          el('td', {}, p.label || (p.origin && p.origin.label) || p.id,
            p.implied ? el('div', { class: 'note', text: 'not drawn: implied by an exposed element nothing drawn feeds' }) : null,
            p.via ? el('div', { class: 'note', text: `enters through ${elementLabel(p.via)}, a carrier network — an assumption` }) : null),
          el('td', { text: [(p.network ? 'the Internet (a public network)' : ORIGIN_KIND[p.kind] || p.kind || ''), tierWords(p)].filter(Boolean).join(' · ') }),
          el('td', { text: (p.entries || []).map(elementLabel).join('; ') || '—' }),
          el('td', {}, covered(covOf(cov.exposurePoints, p.id), 'no sequence starts here'))))))
        : el('p', { class: 'note', text: 'The decomposition draws no external party and no exposed zone, so no attack sequence has a place to start.' }),
      el('h4', { text: `Crown jewels (${cjs.length}): what the attacker is after` }),
      cjs.length ? el('table', { id: 'seqCrowns' },
        el('thead', {}, el('tr', {}, ['Crown jewel', 'Why it counts', 'Attack sequences ending there'].map(h => el('th', { text: h })))),
        el('tbody', {}, cjs.map(c => el('tr', { 'data-crown': c.id },
          el('td', { text: elementLabel(c.id) }),
          el('td', { text: crownWhy(c.why) }),
          el('td', {}, covered(covOf(cov.crownJewels, c.id), 'no sequence ends here'))))))
        : el('p', { class: 'note', text: 'No element is a crown jewel (none is marked, and no purpose or sensitivity names one): mark the crown jewels so the sequences have an objective.' }),
      el('h4', { text: 'Convergence points (chokepoints)' }),
      conv.length ? el('ul', { id: 'seqConvergence', class: 'note', style: 'margin:0;padding-left:20px' },
        conv.map(c => el('li', { 'data-element': c.element }, el('strong', { text: elementLabel(c.element) }),
          ` — on ${c.count} attack sequences (${c.sequences.join(', ')}): a control here could disrupt each of them (an assumed path, not an assessed control).`)))
        : el('p', { class: 'note', id: 'seqConvergence', text: 'No element lies on two or more attack sequences.' }));
  }

  /** One step of an ATT&CK sequence's walk as a table row. */
  function stepRow(r, q, w, k) {
    const ev = r.events.find(e => e.sn === w.sn && !e.ai);
    const tech = ev && (ev.techniques || []).find(t => t.id === w.technique);
    const cves = Array.isArray(w.cves) ? w.cves : [];
    const entity = (r.model.elements.find(e => e.id === w.element) || {}).type === 'entity';
    return el('tr', { 'data-step': String(k) },
      el('td', { class: 'num', text: String(k + 1) }),
      el('td', {}, elementLabel(w.element), q.steps[k] != null ? el('div', { class: 'note', text: `DFD #${q.steps[k]} · ${STEP_ROLE[w.kind] || w.kind}` }) : null),
      el('td', { title: CATEGORY_NAME[w.category] || '', text: w.category || '—' }),
      el('td', { class: 'tech' }, el('span', { class: 'id', title: tech ? tech.name : '' }, w.technique || '—'), w.observed ? ' ◆' : '',
        tech ? el('div', { class: 'note', text: tech.name }) : null,
        w.observed === false ? el('div', { class: 'flag', text: 'extrapolated' }) : null,
        w.against ? el('div', { class: 'flag', text: 'reached against the data flow — an assumption' }) : null,
        w.kind === 'transit' ? el('div', { class: 'flag', text: 'crosses an external carrier network — an assumption' }) : null),
      el('td', { text: w.weakness || '' }),
      el('td', { class: 'cve' }, cves.length ? cves.map(c => el('div', { title: c.name || '' }, el('span', { class: 'id' }, c.id),
        c.tier === 4 ? el('span', { class: 'note' }, ' not product-specific') : null))
        : el('span', { class: 'note', text: entity ? 'external party' : '—' })),
      el('td', { class: 'num', text: w.sn != null ? String(w.sn) : '' }));
  }

  /** An ATT&CK sequence drawn over the attack surface: origin, crown jewel, likelihood, its steps and narrative. */
  function attackCard(r, q) {
    const lk = q.likelihood || {};
    const origin = q.origin || {};
    const walk = Array.isArray(q.walk) ? q.walk : [];
    return el('div', { class: 'seq', 'data-seq': q.id },
      el('h4', {}, `Attack sequence ${q.id}: ${q.title}`, byClaude(state.marks.sequences.get(q.id))),
      el('p', {}, el('strong', { text: 'Exposure point (origin): ' }), `${origin.id ? origin.id + ' ' : ''}${origin.label || ''}`,
        origin.kind ? el('span', { class: 'mark' }, ` — ${origin.network ? 'the Internet (a public network)' : ORIGIN_KIND[origin.kind] || origin.kind}`) : null),
      el('p', {}, el('strong', { text: 'Point of entry: ' }), q.entry),
      el('p', {}, el('strong', { text: 'Crown jewel reached: ' }), q.crownJewel ? elementLabel(q.crownJewel) : '—',
        q.coverage ? el('span', { class: 'mark' }, '   added so this crown jewel is reached by a sequence') : null,
        q.regenerated ? el('span', { class: 'mark' }, '   drawn again after the review') : null),
      el('p', {}, el('strong', { text: 'Likelihood: ' }), lk.rating ? el('span', { class: `rating ${lk.rating}`, text: lk.rating === 'probable' ? 'Probable' : 'Possible' }) : '—',
        lk.why ? el('span', { class: 'why' }, ' ', lk.why.replace(/^(possible|probable):\s*/i, '')) : null),
      el('p', {}, el('strong', { text: 'Sequence (DFD threat events): ' }), q.steps.join(' → '),
        el('span', { class: 'mark' }, `   Threat actor: ${q.actor}`)),
      walk.length ? el('table', { class: 'seq-steps' },
        el('thead', {}, el('tr', {}, ['#', 'Element', 'STRIDE-LM', 'Technique', 'Weakness', 'KEV examples', 'S/n'].map(h => el('th', { text: h })))),
        el('tbody', {}, walk.map((w, k) => stepRow(r, q, w, k)))) : null,
      el('p', { text: q.narrative }));
  }

  function sequencesList() {
    const r = state.result;
    const surface = r.surface && typeof r.surface === 'object' ? r.surface : null;
    const attack = r.sequences.filter(q => !q.ai), ai = r.sequences.filter(q => q.ai);
    if (!r.sequences.length && !surface) return el('p', { class: 'empty', text: 'No attack sequence could be traced from an exposure point to a crown jewel. Mark the crown jewels and check the data flows.' });
    const plain = q => el('div', { class: 'seq', 'data-seq': q.id },
      el('h4', {}, `Attack sequence ${q.id}: ${q.title}`, byClaude(state.marks.sequences.get(q.id))),
      el('p', {}, el('strong', { text: 'Point of entry: ' }), q.entry),
      el('p', {}, el('strong', { text: 'Sequence (DFD threat events): ' }), q.steps.join(' → '),
        el('span', { class: 'mark' }, `   Threat actor: ${q.actor}${q.layers ? `   MAESTRO: ${q.layers}` : ''}`)),
      el('p', { text: q.narrative }));
    return el('div', {},
      surface ? el('p', { class: 'note seq-intro', id: 'seqIntro' },
        'Each ATT&CK sequence starts at an exposure point — an external user group, partner, supplier, vendor, service, other system, '
        + 'carrier network, OT source or management path, with the zone it enters (one exposure point per origin and entry zone; a party '
        + 'that reaches the system only through a carrier network enters “via” it) — at the outermost party on its path, and ends at a '
        + 'crown jewel. Internet and public-user points are primary: each gets a sequence to its most sensitive crown jewel, then one to '
        + 'each other crown jewel it reaches — unless its path from its entry onward is one already chosen (then it is listed “covered — same '
        + 'path as sequence N”), or that other path runs against the data flow where a shorter or less assumed one reaches the crown jewel '
        + '(the coverage pass picks that one). Other points are secondary: those whose paths converge (identical from their entry or a '
        + 'carrier network onward) share one sequence and are listed “covered — same path as sequence N”. Every crown jewel ends one, '
        + `unless it is listed with why (at most ${surface.cap || 12}). A zone named for a network or security device (an Internet firewall, `
        + 'a core switch) is part of the system, never where an attacker starts. A path may cross a carrier or transit network between sites '
        + '(MPLS, WAN, SD-WAN, a VPN tunnel — never the Internet itself) once, flagged as an assumption. A step moves only where a data flow joins the two elements and the element '
        + 'left carries the STRIDE-LM threat that enables the move (Spoofing to leave an external party; Lateral Movement along a flow, '
        + 'else Information Disclosure — credentials that open the next element; against a one-way flow only Information Disclosure, '
        + 'flagged as an assumption; leaving a carrier network crossed on the way, Spoofing along its flow). Probable: every technique is one MITRE records for the profile’s actors (◆), no hop '
        + `runs against the data flow${r.sequences.some(q => (q.walk || []).some(w => w && w.assumedDir === true)) ? ' or follows one whose direction wasn’t drawn (until it is confirmed)' : ''} and no step crosses a carrier network; otherwise possible. These are reasoned, assumed paths for analyst review, not proof that a path `
        + 'is exploitable. ', kevNote(surface)) : null,
      surface ? surfaceBlock(r, surface) : null,
      attack.map(q => (q.origin ? attackCard(r, q) : plain(q))),
      !attack.length && surface ? el('p', { class: 'empty', text: 'No ATT&CK attack sequence could be traced from an exposure point to a crown jewel: the lists above say why for each.' }) : null,
      ai.length ? el('p', { class: 'note seq-intro', text: 'AI attack sequences (MAESTRO / MITRE ATLAS) follow the AI threat-event templates; they are not yet drawn over the exposure points and crown jewels above.' }) : null,
      ai.map(plain));
  }

  const OMIT_REASON = { gate: 'Contextual gate', 'no-lens': 'No lens', 'no-technique': 'No technique', cap: 'Shorter register',
    review: 'Dropped on review' };

  function coverageTable() {
    const r = state.result;
    const codes = ['S', 'T', 'R', 'I', 'D', 'E', 'LM'];
    const omitted = Array.isArray(r.omitted) ? r.omitted : [];
    const capped = r.stats.capped || 0;
    return el('div', {},
      el('table', { class: 'cov' },
        el('thead', {}, el('tr', {}, ['#', 'Element', 'Type', ...codes, 'Raised', 'Rows'].map(h => el('th', { text: h })))),
        el('tbody', {}, r.coverage.map(c => {
          const e = r.model.elements.find(x => x.id === c.element);
          return el('tr', {},
            el('td', { class: 'num', text: c.dfd ? String(c.dfd) : '' }), el('td', { text: e.label }), el('td', { text: e.type }),
            ...codes.map(k => el('td', { class: c.cells[k] === 'n/a' ? 'na' : c.cells[k], text: c.cells[k] })),
            el('td', { class: 'num', text: String(c.raised) }),
            el('td', { class: 'num', text: typeof c.rows === 'number' ? String(c.rows) : '' }));
        }))),
      el('p', { class: 'note', text: 'X = threat event raised · o = applicable, not raised (listed below with why: an omission for the analyst to review) · n/a = not applicable to this kind of element (STRIDE-per-element) · Raised: categories raised · Rows: threat events, one per lens' }),
      el('h3', { class: 'omit-head', text: omitted.length ? `Not raised (${omitted.length})` : 'Not raised' }),
      omitted.length ? el('table', { class: 'omit' },
        el('thead', {}, el('tr', {}, ['Element', 'Category', 'Reason', 'Why'].map(h => el('th', { text: h })))),
        el('tbody', {}, omitted.map(o => el('tr', {},
          el('td', { text: elementLabel(o.element) }), el('td', { text: `${o.category} (${o.code})` }),
          el('td', { text: OMIT_REASON[o.reason] || o.reason }), el('td', { class: 'note', text: o.why })))))
        : el('p', { class: 'note', text: 'Every applicable category is raised at every element.' }),
      capped ? el('p', { class: 'note', text: `In all, the shorter register left out ${plural(capped, 'threat')} that passed the gates (whole categories, listed above, and other lenses’ threats in the categories it keeps). Untick “Shorter register” to raise every one.` }) : null);
  }

  async function download(kind) {
    if (!state.result) return;
    const status = $('#dlStatus');
    if (!reviewDone()) {
      const rv = state.review;
      const left = [...rv.proposals, ...rv.notes].filter(x => !rv.decisions.has(x.id)).length;
      say(status, `Decide on Claude’s review first: accept or reject the ${plural(left, 'item')} left, one by one or all at once, above.`, 'warn');
      return;
    }
    const button = kind === 'register' ? $('#dlRegister') : $('#dlDfd');
    const focused = document.activeElement === button;
    button.disabled = true;
    say(status, kind === 'register' ? 'Building the threat register…' : 'Drawing the data-flow diagram…', 'busy');
    try {
      await loadScript(kind === 'register' ? 'excel' : 'pptx');
      const writer = kind === 'register' ? TMRegister : TMDfd;
      const blob = await writer.build(state.result);
      save(blob, writer.FILE_NAME);
      say(status, state.stale ? 'Downloaded — from the last run, before your latest changes.' : 'Downloaded.', 'ok');
    } catch (e) {
      console.error(e);
      say(status, `The file couldn't be built: ${e.message}`, 'err');
    } finally {
      button.disabled = false;
      if (focused && focusLost()) button.focus();   // disabling it dropped keyboard focus
    }
  }

  // ---------------------------------------------------------------- start

  function claudeChosen(key = CLAUDE_KEY) {
    if (!key) return false;
    try { return localStorage.getItem(key) === 'on'; } catch (_) { return false; }
  }

  async function claudeStatus() {
    try {
      const s = await api('api/tm/status');
      const limits = v => (v && typeof v === 'object' ? v : null);
      state.claude = { available: !!s.claude, model: s.model || '', limits: limits(s.limits), reviewLimits: limits(s.reviewLimits) };
    } catch (_) {
      state.claude = { available: false, model: '', limits: null, reviewLimits: null };
    }
    const on = state.claude.available;
    $('#claudeNote').textContent = on ? CLAUDE_NOTE : '';
    $('#enrichLabel').hidden = !on;
    // off until this user has said otherwise in this browser: a run then sends nothing anywhere
    $('#enrichChk').checked = on && claudeChosen();
    $('#reviewLabel').hidden = !on;
    $('#reviewChk').checked = on && claudeChosen(REVIEW_KEY);
    $('#claudeReadBtn').hidden = !on;
    renderUpgrade();
  }

  /** The decomposition this user was working on in this browser, if any. */
  function restore() {
    const saved = TM_KEY ? store.get(TM_KEY) : null;
    if (!saved || saved.user !== USER || !saved.model || !Array.isArray(saved.model.elements)) return;
    try {
      // A flow from an element to itself (an earlier version of this page let one be drawn) is left out here, and
      // said once, rather than by finish(), whose note about it would stay with the decomposition for good.
      const flows = Array.isArray(saved.model.flows) ? saved.model.flows : [];
      const loop = f => !!f && typeof f === 'object' && f.source != null && String(f.source) === String(f.target);
      const loops = flows.filter(loop).length;
      // it keeps its id and its number; one kept by an earlier version of this page gets an id, kept with it from now on
      const gen = typeof saved.gen === 'string' && saved.gen ? saved.gen : '';
      // one kept before the DFD check existed is checked now, as one just read is
      setModel(TMParse.finish(Object.assign({}, saved.model, { flows: flows.filter(f => !loop(f)) })),
        { savedHome: saved.home, gen: gen || newGen(), write: !gen || loops > 0, dfd: saved.dfd === undefined ? undefined : saved.dfd, recon: reconOf(saved.dfd) });
      const checked = saved.dfd === undefined && state.dfd.fixes.length;
      if (gen && !loops && !checked) state.saved = { gen, rev: Number.isInteger(saved.rev) ? saved.rev : 0 };
      say($('#diagramStatus'), 'Restored the decomposition you were working on.'
        + (loops ? ` ${plural(loops, 'data flow')} from an element to itself ${loops === 1 ? 'was' : 'were'} left out.` : '')
        + (saved.model.source && saved.model.source.kind === 'image' ? ' (The picture isn’t kept between visits.)' : '')
        + (checked ? checkSaid() : ''));
    } catch (_) {
      store.remove(TM_KEY);
    }
  }

  /** The last run this user made in this browser, shown again if it was made from this decomposition (G1). */
  async function showLastRun() {
    const saved = await lastRun();
    if (!saved || saved.user !== USER || !state.model || state.result || state.busy) return;
    const r = saved.result;
    if (!r || !Array.isArray(r.events) || !r.stats || !r.model || !Array.isArray(r.model.elements)) {
      dropRun();
      return;
    }
    if (saved.gen !== state.gen) {
      // made from another decomposition: let it go, unless it is the one kept in this browser now (another tab's)
      if (keptGen() !== saved.gen) dropRun();
      return;
    }
    state.result = r;
    state.marks = marksIn(saved.marks);
    const v = saved.review;
    state.review = v && v.base && Array.isArray(v.proposals) && Array.isArray(v.notes) ? { base: v.base, baseMarks: marksIn(v.baseMarks),
      proposals: v.proposals, notes: v.notes, setAside: Array.isArray(v.setAside) ? v.setAside : [], catalogue: v.catalogue || [], names: v.names || {},
      partial: !!v.partial, decisions: new Map(v.decisions) } : null;
    state.lastRun = { gen: saved.gen, snapshot: saved.snapshot, profile: saved.profile, data: saved.data, text: saved.text, kind: saved.kind };
    state.stale = !sameModel(saved.snapshot, state.model) || saved.profile !== profileKey() || (state.metas.length > 0 && saved.data !== dataKey());
    try {
      renderResults();
      renderReview();
      if (state.recon) renderReach();
    } catch (e) {
      console.error(e);
      state.result = null;
      state.review = null;
      $('#results').hidden = true;
      dropRun();
      return;
    }
    let when = '';
    try { when = new Date(saved.at).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }); } catch (_) { /* no date */ }
    say($('#runStatus'), `Your last run${when ? ` (${when})` : ''}, kept in this browser: ${saved.text || ''}`
      + (state.stale ? ' The decomposition, the threat profile or the MITRE data has changed since: run the model again to update the results and downloads.' : ''),
    state.stale ? 'warn' : saved.kind || 'ok');
  }

  function wire() {
    const input = $('#fileInput');
    input.addEventListener('change', () => { const f = input.files[0]; input.value = ''; openFile(f); });
    const drop = $('#drop');
    drop.addEventListener('dragover', e => { e.preventDefault(); if (!state.busy) drop.classList.add('over'); });
    drop.addEventListener('dragleave', () => drop.classList.remove('over'));
    drop.addEventListener('drop', e => { e.preventDefault(); drop.classList.remove('over'); openFile(e.dataTransfer.files[0]); });
    $('#exampleBtn').addEventListener('click', exampleDiagram);
    $('#scratchBtn').addEventListener('click', startBlank);
    $('#claudeReadBtn').addEventListener('click', readWithClaude);
    $('#claudeUpgradeBtn').addEventListener('click', upgradeToClaude);
    $('#draftBackBtn').addEventListener('click', backToDraft);
    $('#handBtn').addEventListener('click', byHand);
    $('#keepBtn').addEventListener('click', keepCurrent);
    $('#pictureZoom').addEventListener('click', () => {
      $('#pictureZoom').setAttribute('aria-pressed', String($('#pictureFrame').classList.toggle('full')));
    });
    $('#dfdDownload').addEventListener('click', () => downloadDfd('drawio'));
    $('#dfdPng').addEventListener('click', () => downloadDfd('png'));
    $('#dfdSkill').addEventListener('click', () => downloadDfd('skill'));
    $('#dfdCopy').addEventListener('click', () => downloadDfd('summary'));
    onPick($('#pageSel'), v => { if (state.file && v && v !== $('#pageSel').dataset.shown) openFile(state.file, { page: +v }); });
    for (const [b, frame] of [['#wireZoom', '#wireFrame']]) {
      $(b).addEventListener('click', () => {
        const full = $(b).getAttribute('aria-pressed') !== 'true';
        $(b).setAttribute('aria-pressed', String(full));
        $(frame).classList.toggle('full', full);
        drawWire();
      });
    }
    for (const b of ['#stackBtn', '#markersBtn']) {
      $(b).addEventListener('click', () => { $(b).setAttribute('aria-pressed', String($(b).getAttribute('aria-pressed') !== 'true')); renderPreview(); });
    }
    $('#checks').addEventListener('toggle', () => { if (state.recon) state.open.checks = $('#checks').open; });
    // a marker on either figure goes to its row in "Check the reading"
    $('#dfdCompare').addEventListener('click', e => {
      const mk = e.target.closest && e.target.closest('.dfd-mark');
      if (!mk && state.recon) { zoneClicked(e); return; }
      if (!mk || !state.recon) return;
      const u = state.recon.uncertainties.find(x => String(x.n) === mk.getAttribute('data-n'));
      if (!u) return;
      const d = document.querySelector(`#review details.group[data-tier="${u.answered ? 'answered' : u.tier}"]`);
      if (d) d.open = true;
      highlight(u);
      const row = document.querySelector(`#review .rrow[data-n="${u.n}"]`);
      // (a question inside a bulk row sits in its closed list: every list it is in is opened, so it can be shown)
      for (let p = row && row.parentElement; p && p !== document.body; p = p.parentElement) if (p.tagName === 'DETAILS' && !p.open) p.open = true;
      if (row) { row.scrollIntoView({ block: 'center' }); row.focus({ preventScroll: true }); }
    });
    $('#dfdContext').addEventListener('click', () => downloadDfd('context'));
    $('#dfdPreview').addEventListener('toggle', () => {
      const d = $('#dfdPreview');
      if (d.dataset.auto !== String(d.open)) state.open.preview = d.open;   // the user's choice, not the page's default
      d.dataset.auto = '';
      if (d.open) drawDfd();
    });
    $('#dfdZoom').addEventListener('click', () => {   // a toggle: its name stays, pressed says which way it is
      const full = $('#dfdZoom').getAttribute('aria-pressed') !== 'true';
      $('#dfdZoom').setAttribute('aria-pressed', String(full));
      $('#dfdFrame').classList.toggle('full', full);
      drawDfd();
    });
    document.addEventListener('keydown', undoKey);
    $('#runBtn').addEventListener('click', () => { flushStp(); run(); });
    $('#stpText').addEventListener('input', stpEdited);
    $('#stpText').addEventListener('blur', flushStp);
    $('#shortChk').addEventListener('change', e => {
      writeText(SHORT_KEY, e.target.checked ? 'on' : 'off');
      shorterChanged(e.target.checked);
    });
    for (const [box, key] of [['#enrichChk', CLAUDE_KEY], ['#reviewChk', REVIEW_KEY]]) {
      $(box).addEventListener('change', e => {
        if (!key) return;
        try { localStorage.setItem(key, e.target.checked ? 'on' : 'off'); } catch (_) { /* not remembered */ }
      });
    }
    $('#dlRegister').addEventListener('click', () => download('register'));
    $('#dlDfd').addEventListener('click', () => download('dfd'));
    $('#replaceSave').addEventListener('click', () => saveDecomposition($('#replaceSaved')));
  }

  async function start() {
    // kept before decompositions and the Claude choice had an owner: whose they are can't be told, so they aren't used
    store.remove(TM_KEY_OLD);
    store.remove(CLAUDE_KEY_OLD);
    wire();
    readProfile();
    state.stp = readText(STP_KEY);
    state.shorter = readText(SHORT_KEY) === 'on';
    $('#stpText').value = state.stp;
    $('#shortChk').checked = state.shorter;
    renderStp();
    const claude = claudeStatus();
    restore();
    const rec = jobRecord();
    if (rec) setBusy(true);   // nothing else starts before that job is picked up again
    updateRun();
    try {
      await loadData();
      renderProfile();
    } catch (e) {
      state.dataError = e.message || String(e);
      $('#profileBody').replaceChildren(el('p', { class: 'busy-line err', text: `The MITRE data couldn't be loaded: ${state.dataError}` }));
    }
    if (state.model) renderCheck();
    updateRun();
    if (rec) {
      await claude;
      setBusy(false);
      resumeJob(rec);
    } else if (state.model) {
      await showLastRun();
    }
  }

  window.addEventListener('storage', e => {
    // this user's Claude choice, made in another tab (null: the browser's storage for this site was cleared)
    if (e.key === null || (CLAUDE_KEY && e.key === CLAUDE_KEY)) $('#enrichChk').checked = state.claude.available && claudeChosen();
    if (e.key === null || (REVIEW_KEY && e.key === REVIEW_KEY)) $('#reviewChk').checked = state.claude.available && claudeChosen(REVIEW_KEY);
    // the decomposition, saved or cleared in another tab of this page
    if (TM_KEY && (e.key === TM_KEY || e.key === null)) follow();
    // the STP or the register's length, changed in another tab (the box being typed in here keeps what is typed)
    if (STP_KEY && (e.key === STP_KEY || e.key === null) && document.activeElement !== $('#stpText')) {
      const text = readText(STP_KEY);
      if (text !== state.stp) {
        clearTimeout(stpTimer);
        stpTimer = 0;
        $('#stpText').value = text;
        state.stp = text;
        renderStp();
        state.rev++;
        markStale('The Sectorial Threat Profile was changed in another tab of this page since the last run. Run the model again to update the results and downloads.');
      }
    }
    if (SHORT_KEY && (e.key === SHORT_KEY || e.key === null)) {
      const on = readText(SHORT_KEY) === 'on';
      if (on !== state.shorter) { $('#shortChk').checked = on; shorterChanged(on); }
    }
    // The Hunt Planning tab may change the profile in another browser tab, also while this page is still loading the MITRE data.
    if (e.key !== SIM_KEY && e.key !== null) return;
    const before = state.selection ? profileKey() : '';
    readProfile();
    if (profileKey() === before) {
      // only the Hunt Planning tab's own settings changed; its platform filter and knowledge bases are said on the card
      if (state.loaded && simScope() !== shownScope) renderProfile();
      return;
    }
    if (state.loaded) renderProfile();
    renderStp();
    state.rev++;
    markStale('The threat profile has changed on the Hunt Planning tab since the last run. Run the model again to update the results and downloads.');
  });

  // An edit not saved yet is saved as soon as the user turns to another tab or window, so that one takes it up;
  // a tab shown again takes up what another saved meanwhile.
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) { if (saveTimer) persist(true); flushStp(); } else follow();
  });
  window.addEventListener('blur', () => { if (saveTimer) persist(true); });
  window.addEventListener('pageshow', e => { if (e.persisted) follow(); });

  window.addEventListener('pagehide', e => {
    if (readCtl) readCtl.abort();
    if (window.TMReconstruct) TMReconstruct.stop();
    if (window.TMPdf) TMPdf.close();
    if (saveTimer) persist(true);
    flushStp();
    const j = jobs.current;
    if (!e.persisted) jobs.leaving = true;   // what is still running here keeps this tab's job record for the next page
    // Leaving for good (closing, going elsewhere, reloading): stop the job rather than leave it running unwatched.
    // Its record stays in this tab, so after a reload the page picks up what the job had done; release false
    // keeps a job that ended since the last poll collectable, so its result isn't lost in the gap.
    if (!e.persisted && j && j.id && !j.stopping) cancelRequest(j.id, { keepalive: true, release: false });
  });

  start();
})();
