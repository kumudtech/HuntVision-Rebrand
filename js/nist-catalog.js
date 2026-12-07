/*
 * nist-catalog.js — the NIST SP 800-53 Rev 5 control catalogue (every control and control enhancement, with its name
 * and statement), pulled from NIST's OSCAL content on GitHub into a local IndexedDB database of its own
 * (`threatsim-nist-catalog`). The NIST Maturity Assessment export (js/nist-maturity.js) lists it in full.
 *
 * Exposes a global `NistCatalog`. Modelled on js/mappings-db.js: one pull downloads, checks and stores the file in one
 * transaction, so a pull that fails leaves the stored catalogue as it was; the Threat Library page shows it next to the CTID
 * mappings and its Clear removes it.
 *
 * Stores
 *   meta      one row: catalogue title, version and last-modified (from its metadata), OSCAL version, pulled-at, counts
 *   controls  one row per control or enhancement in compact form, keyPath 'id' ('AC-2', 'AC-2(1)'):
 *             { id, title, family, familyTitle, base (enhancements: 'AC-2'), statement (text), withdrawn, order }
 *   history   append-only log of pulls
 *
 * The statement is the control's "statement" part as plain text: its items as lines 'a. …', nested items indented
 * ('  1. …'), with each OSCAL parameter insert ({{ insert: param, <id> }}) written the way NIST prints it:
 * '[Assignment: organization-defined <label>]' or '[Selection (one or more): a; b]'. IDs use the same form as
 * MappingsDB.nistId ('AC-02(01)' -> 'AC-2(1)'), so catalogue rows join CTID's mapping exactly.
 *
 * NIST SP 800-53 Rev 5 is a publication of the National Institute of Standards and Technology, a work of the US
 * government (https://github.com/usnistgov/oscal-content).
 */
(function (global) {
  'use strict';

  const DB_NAME = 'threatsim-nist-catalog';
  const DB_VERSION = 1;
  const SOURCE = 'nist-800-53-r5-catalog';
  const REPO = 'usnistgov/oscal-content';
  const PATH = 'nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json';
  const CATALOG_URL = 'https://raw.githubusercontent.com/' + REPO + '/main/' + PATH;
  const SITE = 'https://github.com/' + REPO;
  const INFO = {
    id: SOURCE, title: 'NIST SP 800-53 Rev 5 control catalogue', short: 'NIST 800-53 catalogue', enabled: true, url: CATALOG_URL, site: SITE,
    note: "NIST's OSCAL catalogue of SP 800-53 Rev 5: every control and control enhancement with its name and statement. "
      + 'The NIST Maturity Assessment export of the Hunt Planning tab lists it in full. One file of about 10 MB, from the main branch '
      + 'of usnistgov/oscal-content.',
  };

  // limits that keep a hostile or broken file from swamping the page
  const MAX_BYTES = 64 * 1048576;
  const MAX_CONTROLS = 5000;
  const MAX_TEXT = 20000;
  const MAX_NAME = 300;

  // ---------- database ----------

  let dbPromise = null;

  function open() {
    if (!dbPromise) {
      dbPromise = new Promise((resolve, reject) => {
        const q = indexedDB.open(DB_NAME, DB_VERSION);
        q.onupgradeneeded = () => {
          const db = q.result;
          if (!db.objectStoreNames.contains('meta')) db.createObjectStore('meta', { keyPath: 'source' });
          if (!db.objectStoreNames.contains('controls')) db.createObjectStore('controls', { keyPath: 'id' });
          if (!db.objectStoreNames.contains('history')) db.createObjectStore('history', { keyPath: 'seq', autoIncrement: true });
        };
        q.onsuccess = () => {
          q.result.onversionchange = () => { q.result.close(); dbPromise = null; };
          resolve(q.result);
        };
        q.onerror = () => reject(openError(q.error));
        q.onblocked = () => reject(new Error("The NIST catalogue database can't be upgraded while another HuntVision tab has it open: close the other tabs."));
      }).catch(e => { dbPromise = null; throw e; });
    }
    return dbPromise;
  }

  function openError(e) {
    const why = e && e.name === 'VersionError' ? ': it was created by a newer version of HuntVision.'
      : ' (' + oneLine(e && e.message ? e.message : String(e), 200) + ').';
    return Object.assign(new Error("The NIST catalogue database in this browser can't be opened" + why), { name: (e && e.name) || 'Error', cause: e });
  }

  function req(r) {
    return new Promise((resolve, reject) => {
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
  }

  function txDone(tx) {
    return new Promise((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error('Transaction aborted'));
    });
  }

  // ---------- text and IDs ----------

  const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
  const cap = (s, max) => (s.length > max ? s.slice(0, max - 1).trimEnd() + '…' : s);
  // control characters and the bidirectional formatting characters (they make text display differently from its characters)
  const STRIP = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f؜‎‏‪-‮⁦-⁩]/g;
  /** One line of plain text: formatting characters removed, whitespace collapsed, capped. Non-strings give ''. */
  function oneLine(v, max = MAX_NAME) {
    if (typeof v !== 'string') return '';
    return cap(v.replace(STRIP, ' ').replace(/\s+/g, ' ').trim(), max);
  }

  /** 'AC-02' -> 'AC-2', 'ac-2 (1)' -> 'AC-2(1)' (MappingsDB.nistId's rule); anything else null. */
  function nistId(v) {
    if (typeof v !== 'string') return null;
    const m = /^([A-Za-z]{2})-0*(\d{1,3})(?:\s*\(0*(\d{1,3})\))?$/.exec(v.trim());
    return m ? m[1].toUpperCase() + '-' + Number(m[2]) + (m[3] ? '(' + Number(m[3]) + ')' : '') : null;
  }

  const props = o => (Array.isArray(o && o.props) ? o.props.filter(isObj) : []);
  const prop = (o, name, cls) => props(o).find(p => p.name === name && (cls === undefined ? !p.class : p.class === cls));
  const INSERT = /\{\{\s*insert:\s*param,\s*([A-Za-z0-9_.-]+)\s*\}\}/g;

  /**
   * A parameter as NIST prints it: '[Assignment: organization-defined <label>]', or for a choice
   * '[Selection (one or more): a; b]' / '[Selection: a; b]' (choices may hold parameters themselves).
   */
  function paramText(id, params, depth = 0) {
    const p = params.get(id);
    if (!p || depth > 5) return '[Assignment: ' + id + ']';
    if (isObj(p.select)) {
      const choices = (Array.isArray(p.select.choice) ? p.select.choice : []).map(c => inline(c, params, depth + 1)).filter(Boolean);
      return '[' + (p.select['how-many'] === 'one-or-more' ? 'Selection (one or more)' : 'Selection') + ': ' + choices.join('; ') + ']';
    }
    const label = oneLine(p.label);
    return '[Assignment: ' + (/^organization-defined\b/i.test(label) ? label : 'organization-defined ' + label) + ']';
  }

  /** Prose with its parameter inserts written out, on one line. */
  function inline(s, params, depth = 0) {
    if (typeof s !== 'string') return '';
    return oneLine(s.replace(INSERT, (_, id) => paramText(id, params, depth)), MAX_TEXT);
  }

  /** A control's statement part as text: prose, then items 'a. …', nested items indented two spaces a level. */
  function statementText(control, params) {
    const st = (Array.isArray(control.parts) ? control.parts : []).find(p => isObj(p) && p.name === 'statement');
    if (!st) return '';
    const lines = [];
    const walk = (part, depth) => {
      for (const sub of Array.isArray(part.parts) ? part.parts : []) {
        if (!isObj(sub) || sub.name !== 'item') continue;
        const label = oneLine((prop(sub, 'label') || {}).value || '', 20);
        const text = inline(sub.prose, params);
        if (label || text) lines.push('  '.repeat(depth) + [label, text].filter(Boolean).join(' '));
        walk(sub, depth + 1);
      }
    };
    const lead = inline(st.prose, params);
    if (lead) lines.push(lead);
    walk(st, 0);
    return cap(lines.join('\n'), MAX_TEXT);
  }

  /**
   * An OSCAL catalogue document -> { meta fields, controls: [compact rows] } in catalogue order (family groups as the
   * catalogue gives them, each control followed by its enhancements). Throws when it is not the SP 800-53 catalogue.
   */
  function normalizeCatalog(doc) {
    const cat = isObj(doc) && isObj(doc.catalog) ? doc.catalog : null;
    if (!cat || !isObj(cat.metadata) || !Array.isArray(cat.groups)) throw new Error('The file is not an OSCAL catalogue (no catalog, metadata or groups).');
    const md = cat.metadata;
    const title = oneLine(md.title);
    if (!/800-53/.test(title)) throw new Error('The catalogue is "' + cap(title, 80) + '", not NIST SP 800-53.');
    // every parameter of the catalogue, by id (a few statements insert a parameter defined on another control)
    const params = new Map();
    const collect = list => {
      for (const c of Array.isArray(list) ? list : []) {
        if (!isObj(c)) continue;
        for (const p of Array.isArray(c.params) ? c.params : []) if (isObj(p) && typeof p.id === 'string' && !params.has(p.id)) params.set(p.id, p);
        collect(c.controls);
      }
    };
    for (const g of cat.groups) if (isObj(g)) collect(g.controls);

    const controls = [];
    let skipped = 0;
    const walk = (list, family, familyTitle, base) => {
      for (const c of Array.isArray(list) ? list : []) {
        if (!isObj(c)) { skipped++; continue; }
        const label = prop(c, 'label');
        const id = nistId(label && typeof label.value === 'string' ? label.value : '');
        if (!id || id.slice(0, 2) !== family || controls.length >= MAX_CONTROLS) { skipped++; continue; }
        const status = prop(c, 'status');
        const withdrawn = !!(status && String(status.value).toLowerCase() === 'withdrawn');
        controls.push({
          id, title: oneLine(c.title), family, familyTitle, base: base || null,
          statement: withdrawn ? '' : statementText(c, params), withdrawn, order: controls.length,
        });
        walk(c.controls, family, familyTitle, id);
      }
    };
    for (const g of cat.groups) {
      if (!isObj(g) || typeof g.id !== 'string' || !/^[a-z]{2}$/i.test(g.id)) { skipped++; continue; }
      walk(g.controls, g.id.toUpperCase(), oneLine(g.title), null);
    }
    if (!controls.length) throw new Error('The catalogue has no controls.');
    const active = controls.filter(c => !c.withdrawn);
    return {
      title, version: oneLine(md.version, 40), lastModified: oneLine(md['last-modified'], 40), oscalVersion: oneLine(md['oscal-version'], 40),
      published: oneLine(md.published, 40) || null,
      controls,
      counts: { all: controls.length, active: active.length, withdrawn: controls.length - active.length,
        controls: active.filter(c => !c.base).length, enhancements: active.filter(c => c.base).length,
        families: new Set(controls.map(c => c.family)).size, skipped },
    };
  }

  // ---------- pull ----------

  const fmtMB = n => (n / 1048576).toFixed(1) + ' MB';
  const failure = (message, brief) => Object.assign(new Error(message), { brief });
  const nextTick = () => new Promise(r => setTimeout(r, 0));

  /** Streams the file: { text, bytes }. onProgress(bytes so far). */
  async function download(url, onProgress) {
    let res;
    try {
      res = await fetch(url, { cache: 'no-store' });
    } catch (_) {
      throw failure('could not be downloaded (network error)', 'network error');
    }
    if (!res.ok) throw failure('could not be downloaded (HTTP ' + res.status + ')', 'HTTP ' + res.status);
    if (!res.body || !res.body.getReader) {
      const text = await res.text();
      if (text.length > MAX_BYTES) throw failure('is too large (over ' + fmtMB(MAX_BYTES) + ')', 'the file is too large');
      return { text, bytes: text.length };
    }
    const reader = res.body.getReader();
    const chunks = [];
    let received = 0;
    for (;;) {
      let step;
      try {
        step = await reader.read();
      } catch (_) {
        throw failure('could not be downloaded (the connection was cut off)', 'the connection was cut off');
      }
      if (step.done) break;
      received += step.value.length;
      if (received > MAX_BYTES) { reader.cancel().catch(() => {}); throw failure('is too large (over ' + fmtMB(MAX_BYTES) + ')', 'the file is too large'); }
      chunks.push(step.value);
      onProgress(received);
    }
    const buf = new Uint8Array(received);
    let off = 0;
    for (const c of chunks) { buf.set(c, off); off += c.length; }
    return { text: new TextDecoder('utf-8').decode(buf), bytes: received };
  }

  /** 'Rev 5.2.0 · 22 Oct 2026' for a meta row (or '' without one). */
  function versionLabel(meta) {
    if (!isObj(meta)) return '';
    const day = /^\d{4}-\d{2}-\d{2}/.test(meta.lastModified || '')
      ? new Date(meta.lastModified.slice(0, 10) + 'T00:00:00Z').toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }) : '';
    return ['Rev ' + (meta.version || '5'), day].filter(Boolean).join(' · ');
  }

  /**
   * Download, check and store the catalogue. onProgress(stage text, fraction 0..1 | null). Everything is written in one
   * transaction that replaces the stored catalogue, so a pull that fails leaves it as it was. Returns the new meta row.
   */
  async function pull(onProgress = () => {}) {
    const prev = await getMeta().catch(() => null);
    onProgress('Downloading the catalogue…', null);
    let got;
    try {
      got = await download(CATALOG_URL, n => onProgress('Downloading the catalogue — ' + fmtMB(n), null));
    } catch (e) {
      throw new Error('The NIST catalogue file ' + e.message + '.', { cause: e });
    }
    onProgress('Checking the catalogue…', null);
    await nextTick();
    let doc;
    try {
      doc = JSON.parse(got.text);
    } catch (e) {
      throw new Error('The NIST catalogue file is not valid JSON.', { cause: e });
    }
    const n = normalizeCatalog(doc);
    onProgress('Writing to local database…', null);
    await nextTick();
    const meta = {
      source: SOURCE, title: n.title, version: n.version, lastModified: n.lastModified, oscalVersion: n.oscalVersion, published: n.published,
      url: CATALOG_URL, bytes: got.bytes, pulledAt: new Date().toISOString(), previousVersion: prev ? prev.version : null, counts: n.counts,
    };
    meta.label = versionLabel(meta);
    const db = await open();
    const tx = db.transaction(['controls', 'meta', 'history'], 'readwrite');
    const cs = tx.objectStore('controls');
    cs.clear();
    for (const c of n.controls) cs.put(c);
    tx.objectStore('meta').put(meta);
    tx.objectStore('history').add({ source: SOURCE, version: meta.version, label: meta.label, previousVersion: meta.previousVersion,
      pulledAt: meta.pulledAt, counts: meta.counts });
    await txDone(tx);
    return meta;
  }

  // ---------- reads ----------

  async function getMeta() {
    const db = await open();
    return (await req(db.transaction('meta').objectStore('meta').get(SOURCE))) || null;
  }

  async function getHistory(limit = 50) {
    const db = await open();
    const all = await req(db.transaction('history').objectStore('history').getAll());
    return all.reverse().slice(0, limit);
  }

  /** Everything stored: { meta (null when not pulled), controls: [row] in catalogue order }. */
  async function load() {
    const db = await open();
    const tx = db.transaction(['meta', 'controls']);
    const [meta, controls] = await Promise.all([req(tx.objectStore('meta').get(SOURCE)), req(tx.objectStore('controls').getAll())]);
    controls.sort((a, b) => a.order - b.order);
    return { meta: meta || null, controls: meta ? controls : [] };
  }

  async function clearAll() {
    const db = await open();
    const stores = ['meta', 'controls', 'history'];
    const tx = db.transaction(stores, 'readwrite');
    for (const s of stores) tx.objectStore(s).clear();
    await txDone(tx);
  }

  global.NistCatalog = {
    DB_NAME, SOURCE, URL: CATALOG_URL, SITE, INFO,
    open, pull, getMeta, getHistory, load, clearAll, versionLabel,
    // exposed for tests
    normalizeCatalog, statementText, paramText, nistId,
  };
})(window);
