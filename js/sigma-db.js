/*
 * sigma-db.js — the open SigmaHQ detection rules (Windows, Linux, network and web rule folders), pulled from GitHub
 * into a local IndexedDB database of their own (`threatsim-sigma`).
 *
 * Exposes a global `SigmaDB`. The Cyber Simulation evaluates these rules in the browser (SigmaEval) against the
 * synthetic events it composes for each move: a match means "this public rule matches this synthetic event", never
 * that the rule is deployed anywhere or that real logging would capture the event.
 *
 * Stores
 *   meta     one row, source 'sigmahq': release tag, pulled-at, counts, skipped files     keyPath 'source'
 *   rules    one row per rule, normalized (see normalizeRule), `detection` kept verbatim   keyPath 'id'
 *   history  append-only log of pulls                                                      autoIncrement 'seq'
 *
 * Sigma rules © their authors, SigmaHQ, Detection Rule License (DRL) 1.1: every rule keeps its `author`, and
 * every rule links its file in the SigmaHQ repository.
 *
 * Loads in the browser (window.SigmaDB) and in Node (module.exports: the pure helpers; there is no IndexedDB there).
 */
(function (global) {
  'use strict';

  const DB_NAME = 'threatsim-sigma';
  const DB_VERSION = 1;
  const SOURCE = 'sigmahq';

  const REPO = 'SigmaHQ/sigma';
  const REPO_URL = 'https://github.com/SigmaHQ/sigma';
  const LICENSE_URL = 'https://github.com/SigmaHQ/Detection-Rule-License';
  const LICENSE = 'DRL-1.1';
  const LICENSE_NAME = 'Detection Rule License 1.1';
  const API_BASE = 'https://api.github.com/repos/' + REPO;
  const LATEST_URL = API_BASE + '/releases/latest';
  const RAW_BASE = 'https://raw.githubusercontent.com/' + REPO + '/';

  /** The rule folders pulled: the log sources the Cyber Simulation composes synthetic events for. */
  const RULE_DIRS = Object.freeze([
    'rules/windows/process_creation', 'rules/windows/builtin/security', 'rules/windows/builtin/system',
    'rules/windows/process_access', 'rules/windows/network_connection', 'rules/windows/dns_query',
    'rules/linux/process_creation', 'rules/linux/auditd', 'rules/network/zeek',
    'rules/network/dns', 'rules/web/webserver_generic', 'rules/web/proxy_generic',
  ]);

  const LEVELS = ['critical', 'high', 'medium', 'low', 'informational'];
  const STATUSES = ['stable', 'test', 'experimental', 'deprecated', 'unsupported'];
  const EXCLUDED_STATUSES = ['deprecated', 'unsupported'];

  const CONCURRENCY = 6;
  const TRIES = 3;                       // a file is asked for at most this many times (429, 5xx, network error, timeout)
  // ms before the 2nd and 3rd try, plus up to half as much again at random (jitter, so 6 parallel retries spread out).
  // Retry-After is not read: raw.githubusercontent.com sends no Access-Control-Expose-Headers, so a page never sees it.
  const RETRY_DELAYS = [600, 1800];
  const REQUEST_TIMEOUT = 20000;         // ms one request may take, body included, before it is abandoned (and retried)
  // a pull with more download failures than this is incomplete: it never replaces an earlier pull
  const INCOMPLETE_SHARE = 0.02;         // more than 2% of the files…
  const INCOMPLETE_MAX = 25;             // …or more than 25 files
  const MAX_FILES = 5000;                // a listing with more rule files than this is refused
  const MAX_FILE_BYTES = 1048576;        // one rule file
  const MAX_DESCRIPTION = 600;
  const MAX_REFS = 5;
  const MAX_SKIPPED_LISTED = 20;         // skipped files kept by path in the meta row (all are counted)
  const LATEST_KEY = 'threatsim.sigmaLatest';   // this browser's copy of the last release check

  const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
  const str = v => (typeof v === 'string' ? v.trim() : '');
  /** At most max UTF-16 units with the ellipsis; a cut never leaves half of a surrogate pair. */
  const cap = (s, max) => {
    if (s.length <= max) return s;
    let cut = s.slice(0, max - 1);
    if (/[\uD800-\uDBFF]$/.test(cut)) cut = cut.slice(0, -1);
    return cut.trimEnd() + '…';
  };
  const fmtN = n => Number(n || 0).toLocaleString('en');

  /** An Error with a plain sentence and a short code ('rate-limit', 'http', 'network', 'timeout', 'reply', 'cancelled', 'incomplete', …). */
  const failure = (message, code, extra) => Object.assign(new Error(message), { code }, extra || {});
  const cancelled = () => failure('The pull was cancelled.', 'cancelled');
  const isAborted = signal => !!(signal && signal.aborted);
  const throwIfAborted = signal => { if (isAborted(signal)) throw cancelled(); };
  const secs = ms => Math.max(1, Math.round(ms / 1000)) + ' s';

  /** Wait ms; a cancel ends the wait at once (rejecting with the 'cancelled' error). */
  const sleep = (ms, signal) => new Promise((resolve, reject) => {
    if (isAborted(signal)) { reject(cancelled()); return; }
    const onAbort = () => { clearTimeout(t); reject(cancelled()); };
    const t = setTimeout(() => { if (signal) signal.removeEventListener('abort', onAbort); resolve(); }, ms);
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
  });

  /**
   * One request's abort signal: it fires after api.REQUEST_TIMEOUT ms, or when the outer signal (the user's Cancel)
   * fires. timedOut() tells the two apart; done() must be called once the reply, body included, has been read.
   */
  function timed(outer) {
    const ac = new AbortController();
    let late = false;
    const ms = api.REQUEST_TIMEOUT > 0 ? api.REQUEST_TIMEOUT : REQUEST_TIMEOUT;
    const t = setTimeout(() => { late = true; ac.abort(); }, ms);
    const onAbort = () => ac.abort();
    if (outer) { if (outer.aborted) ac.abort(); else outer.addEventListener('abort', onAbort, { once: true }); }
    return {
      signal: ac.signal, ms,
      timedOut: () => late && !isAborted(outer),
      done() { clearTimeout(t); if (outer) outer.removeEventListener('abort', onAbort); },
    };
  }

  /** The pause before try i+1 (i ≥ 1): RETRY_DELAYS[i-1] plus 0–50% jitter. rand is injectable for tests. */
  function retryDelay(i, rand = Math.random) {
    const d = api.RETRY_DELAYS;
    const base = Number(d[i - 1] != null ? d[i - 1] : d[d.length - 1]) || 0;
    return Math.round(base * (1 + 0.5 * rand()));
  }

  /** Download failures above which a pull is incomplete: more than 2% of the files or more than 25 files. */
  const isIncomplete = (failed, total) => failed > INCOMPLETE_MAX || failed > total * INCOMPLETE_SHARE;

  // ---------- names and links ----------

  /** A release tag as GitHub gives it ('r2026-11-13'); anything that could break out of a URL path is refused. */
  const validTag = t => typeof t === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(t);

  /** A rule file path inside one of RULE_DIRS ('rules/windows/process_creation/proc_creation_win_whoami_all.yml'). */
  function ruleDirOf(path) {
    if (typeof path !== 'string' || path.length > 300 || !/\.yml$/.test(path)) return null;
    if (!/^[A-Za-z0-9_./-]+$/.test(path) || path.split('/').some(s => s === '..' || s === '.' || s === '')) return null;
    return RULE_DIRS.find(d => path.startsWith(d + '/')) || null;
  }

  const encPath = p => p.split('/').map(encodeURIComponent).join('/');
  const treeUrl = tag => API_BASE + '/git/trees/' + encodeURIComponent(tag) + '?recursive=1';
  const rawUrl = (tag, path) => RAW_BASE + encodeURIComponent(tag) + '/' + encPath(path);
  const blobUrl = (tag, path) => REPO_URL + '/blob/' + encodeURIComponent(tag) + '/' + encPath(path);
  const releaseUrl = tag => REPO_URL + '/releases/tag/' + encodeURIComponent(tag);

  /** Newer release first. SigmaHQ tags releases rYYYY-MM-DD; other tags compare by their publication date. */
  function compareReleases(a, b) {
    const da = /^r(\d{4}-\d{2}-\d{2})$/.exec(a && a.tag || ''), db = /^r(\d{4}-\d{2}-\d{2})$/.exec(b && b.tag || '');
    if (da && db && da[1] !== db[1]) return da[1] < db[1] ? 1 : -1;
    const pa = Date.parse(a && a.published) || 0, pb = Date.parse(b && b.published) || 0;
    return pb - pa;
  }

  /**
   * The stored tag is older than the latest release: true, false, or null when that can't be told (two different
   * tags that are not both rYYYY-MM-DD and whose publication dates are missing or equal).
   */
  function isNewer(latest, meta) {
    if (!latest || !meta || !validTag(latest.tag) || !validTag(meta.version)) return null;
    if (latest.tag === meta.version) return false;
    const da = /^r(\d{4}-\d{2}-\d{2})$/.exec(latest.tag), db = /^r(\d{4}-\d{2}-\d{2})$/.exec(meta.version);
    if (da && db && da[1] !== db[1]) return da[1] > db[1];
    const pa = Date.parse(latest.published), pb = Date.parse(meta.published);
    if (pa > 0 && pb > 0 && pa !== pb) return pa > pb;
    return null;
  }

  // ---------- GitHub API ----------

  /** The hh:mm (local time) a rate-limit window reopens, from X-RateLimit-Reset (epoch seconds); '' if unknown. */
  function resetTime(res) {
    const s = Number(res.headers.get('x-ratelimit-reset'));
    if (!(s > 0)) return '';
    return new Date(s * 1000).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  }

  /**
   * GitHub's REST API, unauthenticated: the parsed JSON reply, or an Error whose message says plainly what failed.
   * The request is abandoned after REQUEST_TIMEOUT ms (code 'timeout'; API calls are not retried: each costs one of
   * the 60 an hour) or when signal fires (code 'cancelled').
   */
  async function apiJson(url, what, signal) {
    throwIfAborted(signal);
    const tm = timed(signal);
    try {
      let res;
      try {
        res = await fetch(url, { headers: { Accept: 'application/vnd.github+json' }, signal: tm.signal });
      } catch (_) {
        throwIfAborted(signal);
        if (tm.timedOut()) throw failure("GitHub's API didn't answer within " + secs(tm.ms) + ' when asked to ' + what + '.', 'timeout');
        throw failure("GitHub's API couldn't be reached to " + what + ' (network error).', 'network');
      }
      let body = null, bodyOk = true;
      try { body = await res.json(); } catch (_) {
        throwIfAborted(signal);
        if (tm.timedOut()) throw failure("GitHub's API didn't finish its answer within " + secs(tm.ms) + ' when asked to ' + what + '.', 'timeout');
        bodyOk = false;
      }
      // unauthenticated calls: 60 an hour per network address, shared by everything behind that address. It is that
      // limit only when GitHub says so: a 429, or a 403 with X-RateLimit-Remaining 0 or a "rate limit" message (the
      // secondary limit). Any other 403 (a filtering proxy, an access rule) is reported as what it is.
      const msg = isObj(body) && typeof body.message === 'string' ? body.message : '';
      if (res.status === 429 || (res.status === 403 && (res.headers.get('x-ratelimit-remaining') === '0' || /rate limit/i.test(msg)))) {
        const at = resetTime(res);
        throw failure("GitHub's API refused to " + what + ' (HTTP ' + res.status + '): it allows 60 requests an hour without ' +
          'signing in, per network address and shared by everything behind it, and that limit has been reached. ' +
          (at ? 'Try again after ' + at + '.' : 'Try again in an hour.'), 'rate-limit', { status: res.status });
      }
      if (res.status === 403) {
        throw failure("GitHub's API refused to " + what + ' (HTTP 403' + (msg ? ': ' + msg.slice(0, 160) : '') + ').', 'http', { status: 403 });
      }
      if (!res.ok) throw failure("GitHub's API couldn't " + what + ' (HTTP ' + res.status + ').', 'http', { status: res.status });
      if (!bodyOk) throw failure("GitHub's API sent an unexpected reply when asked to " + what + '.', 'reply');
      return body;
    } finally {
      tm.done();
    }
  }

  function readLatestCopy() {
    try {
      const v = JSON.parse(global.localStorage.getItem(LATEST_KEY));
      const at = isObj(v) ? Number(v.at) : NaN;
      if (isObj(v) && validTag(v.tag) && at > 0 && at <= Date.now()) {
        return { tag: v.tag, published: typeof v.published === 'string' ? v.published : null, url: releaseUrl(v.tag), at };
      }
    } catch (_) { /* nothing stored, or storage unavailable */ }
    return null;
  }

  function saveLatestCopy(r, at) {
    try {
      global.localStorage.setItem(LATEST_KEY, JSON.stringify({ tag: r.tag, published: r.published, at }));
    } catch (_) { /* storage full or unavailable: the next check asks GitHub again */ }
  }

  /** What this browser last heard of the latest release, without asking GitHub: fetchLatest's shape, or null. */
  function latestSeen() {
    const copy = readLatestCopy();
    return copy && { tag: copy.tag, published: copy.published, url: copy.url, checkedAt: new Date(copy.at).toISOString(), cached: true };
  }

  /**
   * The latest SigmaHQ release: { tag, published (ISO or null), url, checkedAt (ISO), cached?: true, stale?: true,
   * error?: why GitHub couldn't be asked (with stale) }. With maxAge (ms), this browser's copy of an earlier check is
   * used when it is younger than that (one API call saved: GitHub allows 60 an hour). When GitHub can't be asked,
   * an earlier copy, whatever its age, is returned marked stale with the error; without one, the error is thrown.
   */
  async function fetchLatest({ maxAge = 0, signal } = {}) {
    const copy = readLatestCopy();
    if (copy && maxAge > 0 && Date.now() - copy.at < maxAge) {
      return { tag: copy.tag, published: copy.published, url: copy.url, checkedAt: new Date(copy.at).toISOString(), cached: true };
    }
    let j;
    try {
      j = await apiJson(LATEST_URL, 'say which SigmaHQ release is the latest', signal);
      if (!isObj(j) || !validTag(j.tag_name)) throw failure("GitHub's API sent an unexpected reply about the latest SigmaHQ release.", 'reply');
    } catch (e) {
      if (e.code === 'cancelled') throw e;
      if (copy) {
        return { tag: copy.tag, published: copy.published, url: copy.url, checkedAt: new Date(copy.at).toISOString(),
          cached: true, stale: true, error: e.message, code: e.code };
      }
      throw e;
    }
    const published = typeof j.published_at === 'string' && Date.parse(j.published_at) ? new Date(Date.parse(j.published_at)).toISOString() : null;
    const at = Date.now();
    const out = { tag: j.tag_name, published, url: releaseUrl(j.tag_name), checkedAt: new Date(at).toISOString() };
    saveLatestCopy(out, at);
    return out;
  }

  /**
   * The rule files of a release: { paths: [{ path, size }], truncated }. One API call (the git trees API, recursive),
   * filtered to .yml files under RULE_DIRS.
   */
  async function fetchListing(tag, signal) {
    const j = await apiJson(treeUrl(tag), 'list the files of SigmaHQ release ' + tag, signal);
    if (!isObj(j) || !Array.isArray(j.tree)) throw failure("GitHub's API sent an unexpected file listing for SigmaHQ release " + tag + '.', 'reply');
    return { paths: rulePaths(j.tree), truncated: j.truncated === true };
  }

  /** git tree entries -> the rule files under RULE_DIRS, sorted by path. */
  function rulePaths(tree) {
    const out = [];
    const seen = new Set();
    for (const e of Array.isArray(tree) ? tree : []) {
      if (!isObj(e) || e.type !== 'blob' || !ruleDirOf(e.path) || seen.has(e.path)) continue;
      seen.add(e.path);
      out.push({ path: e.path, size: Number.isFinite(e.size) && e.size > 0 ? e.size : null });
    }
    return out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  }

  // ---------- one rule ----------

  /** ATT&CK technique IDs and tactic short names from Sigma tags ('attack.t1059.001', 'attack.credential-access'). */
  function attackFromTags(tags) {
    const techniques = [], tactics = [];
    for (const t of tags) {
      const s = t.toLowerCase();
      let m;
      if ((m = /^attack\.(t\d{4}(?:\.\d{3})?)$/.exec(s))) {
        const id = m[1].toUpperCase();
        if (!techniques.includes(id)) techniques.push(id);
      } else if ((m = /^attack\.([a-z]+(?:[-_][a-z]+)*)$/.exec(s))) {
        const tac = m[1].replace(/_/g, '-');
        if (!tactics.includes(tac)) tactics.push(tac);
      }
    }
    return { techniques, tactics };
  }

  function httpUrl(v) {
    if (typeof v !== 'string') return null;
    const s = v.trim();
    if (!/^https?:\/\//i.test(s) || s.length > 2000) return null;
    try {
      const u = new URL(s);
      // validated with URL, stored as written (u.href would re-case the host, escape spaces, add a trailing '/')
      return u.protocol === 'https:' || u.protocol === 'http:' ? s : null;
    } catch (_) { return null; }
  }

  /**
   * The author as written. Sigma writes one text; a YAML list of names is joined with ', ' (String() would join
   * with a bare ','), a number or boolean becomes its text, anything else its JSON — never dropped, never reworded.
   */
  function authorText(a) {
    if (a == null) return '';
    if (typeof a === 'string') return a;
    if (Array.isArray(a)) return a.map(authorText).join(', ');
    if (typeof a === 'object') { try { return JSON.stringify(a); } catch (_) { return String(a); } }
    return String(a);
  }

  /** A YAML scalar Sigma writes as a date (CORE_SCHEMA keeps it text): the text, or null. */
  const dateText = v => (typeof v === 'string' && v.trim() && v.length <= 40 ? v.trim() : null);

  /**
   * One parsed rule file -> { rule } | { skip: reason } | { excluded: status }.
   * The rule: { id, title, status, level, description (≤600 chars), author, date, modified, tags[], attack:
   * { techniques[], tactics[] }, logsource, detection (verbatim), falsepositives[], references (≤5 http(s)),
   * path, dir, url }. `author` and `title` are kept exactly as the file has them (DRL 1.1: authors are never altered).
   */
  function normalizeRule(doc, path, tag) {
    if (!isObj(doc)) return { skip: 'not a Sigma rule (no mapping at the top level)' };
    const id = str(doc.id);
    if (!id) return { skip: 'no id' };
    if (id.length > 64 || !/^[A-Za-z0-9][A-Za-z0-9-]*$/.test(id)) return { skip: 'the id is not an identifier' };
    if (!str(doc.title)) return { skip: 'no title' };
    if (!isObj(doc.detection)) return { skip: 'no detection' };
    const cond = doc.detection.condition;
    if (cond == null) return { skip: 'no condition in the detection' };
    const condText = c => typeof c === 'string' && c.trim() !== '';
    if (!(condText(cond) || (Array.isArray(cond) && cond.length && cond.every(condText)))) {
      return { skip: 'the condition is not a non-empty text (or a list of them)' };
    }
    if (!isObj(doc.logsource)) return { skip: 'no logsource' };
    if (!['product', 'category', 'service'].some(k => str(doc.logsource[k]))) return { skip: 'the logsource names no product, category or service' };
    const status = str(doc.status).toLowerCase();
    if (EXCLUDED_STATUSES.includes(status)) return { excluded: status };

    const tags = Array.isArray(doc.tags) ? doc.tags.filter(t => typeof t === 'string').map(t => t.trim()).filter(Boolean) : [];
    const list = v => (Array.isArray(v) ? v : v == null ? [] : [v]);
    const references = [];
    for (const r of list(doc.references)) {
      const u = httpUrl(r);
      if (u && !references.includes(u)) references.push(u);
      if (references.length >= MAX_REFS) break;
    }
    const level = str(doc.level).toLowerCase();
    const author = authorText(doc.author);
    return {
      rule: {
        id,
        title: doc.title.trim(),
        status: STATUSES.includes(status) ? status : null,
        level: LEVELS.includes(level) ? level : null,
        description: cap(str(doc.description).replace(/\s+/g, ' '), MAX_DESCRIPTION),
        author,
        date: dateText(doc.date),
        modified: dateText(doc.modified),
        tags,
        attack: attackFromTags(tags),
        logsource: doc.logsource,
        detection: doc.detection,
        falsepositives: list(doc.falsepositives).filter(v => typeof v === 'string' || typeof v === 'number').map(v => String(v).trim()).filter(Boolean).slice(0, 20),
        references,
        path,
        dir: ruleDirOf(path),
        url: blobUrl(tag, path),
      },
    };
  }

  /** YAML text of one rule file -> normalizeRule's result (a parse failure is a skip with the reason). */
  function parseRule(text, path, tag) {
    const Y = global.jsyaml || (typeof globalThis !== 'undefined' ? globalThis.jsyaml : undefined);
    if (!Y || typeof Y.load !== 'function') throw new Error('The YAML reader (js-yaml) is not loaded.');
    let doc;
    try {
      doc = Y.load(text, { schema: Y.CORE_SCHEMA, json: false });
    } catch (e) {
      return { skip: /single document/i.test(e && e.message) ? 'more than one YAML document' : 'not valid YAML' };
    }
    return normalizeRule(doc, path, tag);
  }

  // ---------- download ----------

  /**
   * One raw file, asked for up to TRIES times (429, 5xx, network errors and requests that take longer than
   * REQUEST_TIMEOUT are retried after a pause; other answers are final): { text, bytes } or { error: short reason }.
   * A cancel (signal) throws the 'cancelled' error.
   */
  async function downloadRule(url, signal) {
    let last = 'network error';
    for (let i = 0; i < TRIES; i++) {
      if (i) await sleep(retryDelay(i), signal);
      throwIfAborted(signal);
      const tm = timed(signal);
      try {
        let res;
        try {
          res = await fetch(url, { signal: tm.signal });
        } catch (_) {
          throwIfAborted(signal);
          last = tm.timedOut() ? 'no answer within ' + secs(tm.ms) : 'network error';
          continue;
        }
        if (res.ok) {
          let buf;
          try { buf = await res.arrayBuffer(); } catch (_) {
            throwIfAborted(signal);
            last = tm.timedOut() ? 'not finished within ' + secs(tm.ms) : 'the connection was cut off';
            continue;
          }
          if (buf.byteLength > MAX_FILE_BYTES) return { error: 'larger than 1 MB' };
          let text;
          try { text = new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch (_) { return { error: 'not UTF-8 text' }; }
          return { text, bytes: buf.byteLength };
        }
        last = 'HTTP ' + res.status;
        if (res.status === 429 || res.status >= 500) continue;
        return { error: last };
      } finally {
        tm.done();
      }
    }
    return { error: last + ' after ' + TRIES + ' tries' };
  }

  // ---------- database ----------

  let dbPromise = null;

  function open() {
    if (!dbPromise) {
      dbPromise = new Promise((resolve, reject) => {
        if (typeof indexedDB === 'undefined') { reject(new Error("This browser has no IndexedDB, so the detection rules can't be stored.")); return; }
        let q;
        try {
          q = indexedDB.open(DB_NAME, DB_VERSION);
        } catch (e) {
          // some browsers throw at once (storage blocked, a sandboxed frame): the same plain sentence as onerror
          reject(Object.assign(new Error("The detection rules database in this browser can't be opened (" + String(e && e.message || e).slice(0, 200) + ').'),
            { name: (e && e.name) || 'Error' }));
          return;
        }
        q.onupgradeneeded = () => {
          const db = q.result;
          if (!db.objectStoreNames.contains('meta')) db.createObjectStore('meta', { keyPath: 'source' });
          if (!db.objectStoreNames.contains('rules')) db.createObjectStore('rules', { keyPath: 'id' });
          if (!db.objectStoreNames.contains('history')) db.createObjectStore('history', { keyPath: 'seq', autoIncrement: true });
        };
        q.onsuccess = () => {
          q.result.onversionchange = () => { q.result.close(); dbPromise = null; };
          resolve(q.result);
        };
        q.onerror = () => {
          const e = q.error;
          reject(Object.assign(new Error("The detection rules database in this browser can't be opened" +
            (e && e.name === 'VersionError' ? ': it was created by a newer version of HuntVision.' : ' (' + String(e && e.message || e).slice(0, 200) + ').')),
          { name: (e && e.name) || 'Error' }));
        };
        q.onblocked = () => reject(new Error("The detection rules database can't be upgraded while another HuntVision tab has it open: close the other tabs."));
      }).catch(e => { dbPromise = null; throw e; });
    }
    return dbPromise;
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

  // ---------- pull ----------

  /**
   * Download the rule folders of the latest SigmaHQ release (or opts.latest, a fetchLatest() result the page already
   * has) and store them, replacing the previous pull in one transaction: a pull that fails at any point before the
   * write leaves the stored rules as they were. onProgress(done, total, bytes, stage) reports each file (stage:
   * 'release', 'listing', 'download', 'store'). Files that can't be downloaded after TRIES tries, or aren't usable
   * rules, are counted as skipped (the first MAX_SKIPPED_LISTED kept by path and reason); deprecated and
   * unsupported rules are left out and counted as excluded. Returns the new meta row.
   *
   * Every request is abandoned after REQUEST_TIMEOUT ms (a raw file is then retried like a 5xx). opts.signal (an
   * AbortSignal) cancels the pull at any point before the write: it throws code 'cancelled', nothing is written.
   *
   * Incomplete pulls: when more than 2% of the files, or more than 25, could not be downloaded, and a previous pull is
   * stored, nothing is written and the error has code 'incomplete' with { version, total, downloaded, failed, kept,
   * keptRuleCount, skippedFiles } — an incomplete set never replaces the stored one. A first pull that is incomplete is
   * stored, marked `incomplete: true` in its meta row, so the page can say how much is missing.
   * onProgress's 'store' stage reports the number of rules being written as `done`.
   */
  async function pull(onProgress = () => {}, opts = {}) {
    const progress = (d, t, b, s) => { try { onProgress(d, t, b, s); } catch (_) { /* a page's progress display never stops a pull */ } };
    const signal = opts.signal || null;
    throwIfAborted(signal);
    // the database first: if it can't be opened, nothing is asked of GitHub and nothing is downloaded for nothing
    await open();
    const prev = await getMeta();
    progress(0, 0, 0, 'release');
    let latest = opts.latest;
    if (!isObj(latest) || !validTag(latest.tag) || latest.stale) latest = await fetchLatest({ signal });
    if (latest.stale) throw failure(latest.error, latest.code);
    const tag = latest.tag;

    throwIfAborted(signal);
    progress(0, 0, 0, 'listing');
    const listing = await fetchListing(tag, signal);
    const files = listing.paths;
    if (!files.length) {
      throw failure('SigmaHQ release ' + tag + ' has no rule files in the ' + RULE_DIRS.length + ' folders HuntVision reads' +
        (listing.truncated ? " (GitHub's file listing was cut short)" : '') + '.', 'empty');
    }
    if (files.length > MAX_FILES) throw failure('SigmaHQ release ' + tag + ' lists ' + fmtN(files.length) + ' rule files, more than the ' + fmtN(MAX_FILES) + ' HuntVision accepts.', 'too-many');

    const total = files.length;
    const rules = new Map();
    const skippedFiles = [];
    const skippedBy = { download: 0, invalid: 0, duplicate: 0 };
    const excluded = { deprecated: 0, unsupported: 0 };
    let firstFailed = null;   // the first file that couldn't be downloaded, for the 'incomplete' message
    const skip = (path, kind, reason) => {
      skippedBy[kind]++;
      if (kind === 'download' && !firstFailed) firstFailed = { path, reason };
      if (skippedFiles.length < MAX_SKIPPED_LISTED) skippedFiles.push({ path, reason });
    };
    let done = 0, bytes = 0, next = 0;
    const results = new Array(total);
    progress(0, total, 0, 'download');

    async function worker() {
      while (next < total) {
        throwIfAborted(signal);
        const i = next++;
        const f = files[i];
        results[i] = await downloadRule(rawUrl(tag, f.path), signal);
        if (results[i].bytes) bytes += results[i].bytes;
        done++;
        progress(done, total, bytes, 'download');
      }
    }
    const n = Math.max(1, Math.min(api.CONCURRENCY | 0 || CONCURRENCY, total));
    await Promise.all(Array.from({ length: n }, worker));
    throwIfAborted(signal);

    // in path order, so which of two files with the same id is kept never depends on download timing
    for (let i = 0; i < total; i++) {
      const f = files[i], got = results[i];
      if (got.error) { skip(f.path, 'download', got.error); continue; }
      const r = parseRule(got.text, f.path, tag);
      if (r.excluded) { excluded[r.excluded]++; continue; }
      if (r.skip) { skip(f.path, 'invalid', r.skip); continue; }
      if (rules.has(r.rule.id)) { skip(f.path, 'duplicate', 'the same id as ' + rules.get(r.rule.id).path); continue; }
      rules.set(r.rule.id, r.rule);
    }
    const skipped = skippedBy.download + skippedBy.invalid + skippedBy.duplicate;
    if (!rules.size) {
      const why = skippedBy.download === total ? 'none of the ' + fmtN(total) + ' rule files could be downloaded'
        : 'none of the ' + fmtN(total) + ' rule files is a usable rule';
      throw failure('Nothing was stored: ' + why + (skippedFiles[0] ? ' (' + skippedFiles[0].path + ': ' + skippedFiles[0].reason + ').' : '.'), 'empty');
    }
    const failed = skippedBy.download;
    const incomplete = isIncomplete(failed, total);
    // keep the stored set only when it is the better one: a complete stored pull, or an incomplete one with at least as
    // many rules (an incomplete retry that recovers more rules replaces a worse incomplete set, still marked incomplete)
    if (incomplete && prev && !(prev.incomplete && rules.size > (prev.ruleCount || 0))) {
      const first = firstFailed;
      throw failure('Only ' + fmtN(total - failed) + ' of the ' + fmtN(total) + ' rule files of SigmaHQ release ' + tag +
        ' could be downloaded: ' + fmtN(failed) + ' failed' + (first ? ' (for example ' + first.path + ': ' + first.reason + ')' : '') +
        '. That is more than HuntVision accepts (2% of the files or 25 files), so the rules stored before (' + prev.version + ', ' +
        fmtN(prev.ruleCount) + ' rules' + (prev.incomplete ? ', itself incomplete but with at least as many rules' : '') + ') were kept: ' +
        (prev.incomplete ? 'this pull would not have improved on them.' : 'an incomplete set would make the Cyber Simulation name fewer rules than the release has.'), 'incomplete',
      { version: tag, total, downloaded: total - failed, failed, kept: prev.version, keptRuleCount: prev.ruleCount, skippedFiles: skippedFiles.slice() });
    }
    throwIfAborted(signal);

    progress(rules.size, total, bytes, 'store');
    const byLevel = {}, byDir = {};
    for (const r of rules.values()) {
      byLevel[r.level || 'none'] = (byLevel[r.level || 'none'] || 0) + 1;
      byDir[r.dir] = (byDir[r.dir] || 0) + 1;
    }
    const meta = {
      source: SOURCE,
      title: 'SigmaHQ detection rules',
      version: tag,
      published: latest.published || null,
      releaseUrl: releaseUrl(tag),
      pulledAt: new Date().toISOString(),
      previousVersion: prev ? prev.version : null,
      ruleCount: rules.size,
      files: total,
      bytes,
      skipped,
      skippedBy,
      skippedFiles,
      excluded,
      byLevel,
      byDir,
      truncated: listing.truncated,
      incomplete,
      dirs: RULE_DIRS.slice(),
      license: LICENSE,
      licenseUrl: LICENSE_URL,
      repoUrl: REPO_URL,
    };

    const db = await open();
    const tx = db.transaction(['rules', 'meta', 'history'], 'readwrite');
    const done$ = txDone(tx);
    try {
      const rs = tx.objectStore('rules');
      rs.clear();
      for (const r of rules.values()) rs.put(r);
      tx.objectStore('meta').put(meta);
      tx.objectStore('history').add({
        source: SOURCE, version: tag, label: tag, previousVersion: meta.previousVersion, pulledAt: meta.pulledAt,
        ruleCount: meta.ruleCount, files: total, skipped, incomplete, excluded: excluded.deprecated + excluded.unsupported,
      });
    } catch (e) {
      // a request that throws as it is made (a value that can't be stored, say) would otherwise leave the
      // transaction to commit what was issued before it — the clear included
      try { tx.abort(); } catch (_) { /* already finished */ }
      done$.catch(() => {});
      throw failure('Nothing was stored: writing the rules to the local database failed (' + String(e && e.message || e).slice(0, 200) + ').', 'store');
    }
    await done$;
    return meta;
  }

  // ---------- reads ----------

  async function getMeta() {
    const db = await open();
    return (await req(db.transaction('meta').objectStore('meta').get(SOURCE))) || null;
  }

  /** { meta (null when not pulled), rules: [rule] } — both read in one transaction, so they always agree. */
  async function loadRules() {
    const db = await open();
    const tx = db.transaction(['meta', 'rules']);
    const [meta, rules] = await Promise.all([
      req(tx.objectStore('meta').get(SOURCE)),
      req(tx.objectStore('rules').getAll()),
    ]);
    return { meta: meta || null, rules: meta ? rules : [] };
  }

  async function getHistory(limit = 50) {
    const db = await open();
    const all = await req(db.transaction('history').objectStore('history').getAll());
    return all.reverse().slice(0, limit);
  }

  /** Remove the stored rules and the pull history. */
  async function clear() {
    const db = await open();
    const stores = ['meta', 'rules', 'history'];
    const tx = db.transaction(stores, 'readwrite');
    for (const s of stores) tx.objectStore(s).clear();
    await txDone(tx);
  }

  const api = {
    DB_NAME, SOURCE, REPO, REPO_URL, LICENSE, LICENSE_NAME, LICENSE_URL, LATEST_URL, RAW_BASE, RULE_DIRS, LEVELS,
    LATEST_KEY, CONCURRENCY, TRIES, RETRY_DELAYS: RETRY_DELAYS.slice(), REQUEST_TIMEOUT, INCOMPLETE_SHARE, INCOMPLETE_MAX,
    open, fetchLatest, latestSeen, pull, getMeta, loadRules, getHistory, clear,
    // exposed for tests and for pages that link rules
    compareReleases, isNewer, isIncomplete, retryDelay, rulePaths, ruleDirOf, normalizeRule, parseRule, attackFromTags,
    treeUrl, rawUrl, blobUrl, releaseUrl,
  };
  global.SigmaDB = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : this);
