/*
 * cybersim-tmseq.js — the Cyber Simulation's "Threat model sequences" walk mode, data side (step 14). Global
 * `CyberTMSeq`. Reads the signed-in user's last Threat Modeling run (kept by js/threatmodel.js in this browser's
 * IndexedDB 'threatsim-tm', store 'runs', key = the username) READ-ONLY, and turns its attack sequences into walkable
 * steps: element → the technique Threat Modeling cites at that step → its step title. No DOM; Node-loadable for tests.
 *
 * Honesty (load-bearing): every element, technique and title comes from the saved run (or, for a run saved before
 * step 14, from its own narrative's cites); nothing is invented. A TM sequence is an assumed path from the threat model,
 * never a verified or predicted one. A step with no technique is a gap (null), never protection.
 */
(function (global) {
  'use strict';

  const RUN_DB = 'threatsim-tm';   // js/threatmodel.js RUN_DB (version 1, object store 'runs', key = username)
  const STORE = 'runs';

  /**
   * The user's saved Threat Modeling run, read-only.
   * → Promise<{ status: 'ok' | 'none' | 'unavailable' | 'error', run, error }>
   *   'none'        no signed-in user, no record, or a record with no usable result
   *   'unavailable' IndexedDB is not available here (private window / blocked storage)
   */
  function readRun(user, idb) {
    const db = idb || (typeof indexedDB !== 'undefined' ? indexedDB : null);
    if (!db || typeof db.open !== 'function') return Promise.resolve({ status: 'unavailable', run: null, error: '' });
    if (!user) return Promise.resolve({ status: 'none', run: null, error: 'not signed in' });
    return new Promise(resolve => {
      let q;
      try { q = db.open(RUN_DB, 1); } catch (e) { resolve({ status: 'unavailable', run: null, error: (e && e.message) || String(e) }); return; }
      // exactly as threatmodel.js does on a first open (this page never writes a record)
      q.onupgradeneeded = () => { if (!q.result.objectStoreNames.contains(STORE)) q.result.createObjectStore(STORE); };
      q.onblocked = () => resolve({ status: 'error', run: null, error: 'the Threat Modeling store is busy in another tab' });
      q.onerror = () => resolve({ status: 'unavailable', run: null, error: (q.error && q.error.message) || 'IndexedDB could not be opened' });
      q.onsuccess = () => {
        const conn = q.result;
        conn.onversionchange = () => conn.close();
        let tx;
        try { tx = conn.transaction(STORE, 'readonly'); } catch (e) { conn.close(); resolve({ status: 'none', run: null, error: '' }); return; }
        const g = tx.objectStore(STORE).get(user);
        g.onsuccess = () => {
          const rec = g.result;
          conn.close();
          const ok = rec && rec.user === user && rec.result && Array.isArray(rec.result.sequences)
            && rec.result.model && Array.isArray(rec.result.model.elements);
          resolve(ok ? { status: 'ok', run: rec, error: '' } : { status: 'none', run: null, error: '' });
        };
        g.onerror = () => { conn.close(); resolve({ status: 'error', run: null, error: (g.error && g.error.message) || 'the saved run could not be read' }); };
      };
    });
  }

  // ---------- technique ids ----------
  /** 'T1190' / 'T1021.004' / 'T0866' / 'AML.T0051.000' → normalised (upper case, trimmed); '' when not an id. */
  function normTech(id) {
    const s = String(id == null ? '' : id).trim();
    return /^(T\d{4}(\.\d{3})?|AML\.T\d{4}(\.\d{3})?)$/i.test(s) ? s.toUpperCase().replace(/^AML\./, 'AML.') : '';
  }
  // attackId → technique object, per model (cached)
  const techIndex = new WeakMap();
  function techByAttackId(model, attackId) {
    if (!model || !attackId) return null;
    let idx = techIndex.get(model);
    if (!idx) {
      idx = new Map();
      // SimEngine.loadModel keeps byKind as a plain object ({ technique: [...] }); a Map is read too
      const bk = model.byKind;
      const list = (bk && (typeof bk.get === 'function' ? bk.get('technique') : bk.technique)) || [];
      for (const t of list) {
        if (!t || !t.attackId) continue;
        const prev = idx.get(t.attackId);
        if (!prev || (prev.active === false && t.active !== false)) idx.set(t.attackId, t);   // an active record wins
      }
      techIndex.set(model, idx);
    }
    return idx.get(attackId) || null;
  }
  /**
   * The ATT&CK / ATLAS domain an id belongs to: AML.* → atlas; T0xxx → ics-attack; else enterprise-attack — or
   * mobile-attack when `models` show the id only in the Mobile matrix. null for anything that is not a technique id.
   */
  function domainOf(id, models) {
    const a = normTech(id);
    if (!a) return null;
    if (/^AML\./.test(a)) return 'atlas';
    if (/^T0\d{3}/.test(a)) return 'ics-attack';
    if (models) {
      const ent = models['enterprise-attack'], mob = models['mobile-attack'];
      if (mob && techByAttackId(mob, a) && !(ent && techByAttackId(ent, a))) return 'mobile-attack';
    }
    return 'enterprise-attack';
  }

  // ---------- the sequences ----------
  const CITE = /\((T\d{4}(?:\.\d{3})?)\b/g;
  /** A pre-step-14 narrative's cites, in order, each with the text it tells the step by (back to the last " — "). */
  function citesOf(narrative) {
    const out = [];
    const s = String(narrative || '');
    let m;
    CITE.lastIndex = 0;
    while ((m = CITE.exec(s))) {
      const before = s.slice(0, m.index);
      const dash = before.lastIndexOf(' — ');
      let title = (dash >= 0 ? before.slice(dash + 3) : '').trim();
      if (title.length > 160) title = '';
      out.push({ technique: m[1], title: title ? title[0].toUpperCase() + title.slice(1) : '' });
    }
    return out;
  }
  const kindAt = (k, n) => (k === 0 ? 'entry' : k === n - 1 ? 'objective' : 'action');
  /**
   * The run's sequences, normalised for walking:
   *   [{ id, ai, title, actor, entry, narrative, fromNarrative, origin, crownJewel, coverage, likelihood,
 *      steps: [{ element, label, technique, title, kind, pivotTo, cves, observed, against }] }]
   * From `walk` (step 14 runs); for a run saved before step 14, from the narrative's cites (one per step, in order;
   * an AI sequence cites none → technique null). Nothing is invented: a step the run does not cite stays null.
   */
  function sequencesOf(run) {
    const result = run && run.result ? run.result : run;
    if (!result || !Array.isArray(result.sequences)) return [];
    const els = result.model && Array.isArray(result.model.elements) ? result.model.elements : [];
    const labelOf = new Map(els.map(e => [String(e.id), String(e.label == null ? e.id : e.label)]));
    return result.sequences.filter(s => s && Array.isArray(s.path) && s.path.length).map(s => {
      const path = s.path.map(String);
      const n = path.length;
      const walk = Array.isArray(s.walk) && s.walk.length === n && s.walk.every((w, k) => w && String(w.element) === path[k]) ? s.walk : null;
      let steps;
      if (walk) {
        // seqcons: the step's KEV examples (null for a run saved before they were kept) and whether MITRE ATT&CK records
        // its technique for the profile's actors pass through; the step's STRIDE-LM category never does (Threat Modeling only)
        steps = walk.map((w, k) => ({ element: path[k], label: labelOf.get(path[k]) || path[k], technique: normTech(w.technique) || null,
          title: String(w.title || ''), kind: ['entry', 'pivot', 'action', 'objective', 'transit'].indexOf(w.kind) >= 0 ? w.kind : kindAt(k, n),
          pivotTo: w.pivotTo != null ? String(w.pivotTo) : null,
          cves: Array.isArray(w.cves) ? w.cves.filter(c => c && /^CVE-\d{4}-\d+$/.test(String(c.id))).map(c => ({ id: String(c.id), name: String(c.name || ''),
            tier: c.tier === 1 || c.tier === 4 ? c.tier : null, match: c.match === 'product' || c.match === 'technique' ? c.match : null, cls: c.cls || null })) : null,
          observed: typeof w.observed === 'boolean' ? w.observed : null, against: typeof w.against === 'boolean' ? w.against : null,
          // the sequence's origin step (an external entity, or an element drawn outside the system such as the Internet)
          originStep: k === 0 && w.kind === 'origin' }));
      } else {
        const cites = s.ai ? [] : citesOf(s.narrative);
        steps = path.map((el, k) => {
          const c = cites.length === n ? cites[k] : null;   // only a one-cite-per-step narrative is read step by step
          const pivot = !!(c && /^pivot to\b/i.test(c.title) && k > 0 && k < n - 1);
          return { element: el, label: labelOf.get(el) || el, technique: c ? c.technique : null, title: c ? c.title : '',
            kind: pivot ? 'pivot' : kindAt(k, n), pivotTo: pivot ? path[k + 1] : null };
        });
      }
      const o = s.origin && typeof s.origin === 'object' && s.origin.id != null ? s.origin : null;
      return { id: String(s.id), ai: !!s.ai, title: String(s.title || ''), actor: String(s.actor || ''), entry: String(s.entry || ''),
        narrative: String(s.narrative || ''), fromNarrative: !walk, steps,
        // seqcons: the exposure point it starts at, the crown jewel it ends at, possible / probable (null on older runs)
        origin: o ? { id: String(o.id), kind: String(o.kind || ''), label: String(o.label || ''), element: o.element != null ? String(o.element) : null,
          entry: o.entry != null ? String(o.entry) : null, via: o.via != null ? String(o.via) : null } : null,
        crownJewel: s.crownJewel != null ? String(s.crownJewel) : null, coverage: !!s.coverage,
        likelihood: s.likelihood && (s.likelihood.rating === 'probable' || s.likelihood.rating === 'possible')
          ? { rating: s.likelihood.rating, why: String(s.likelihood.why || '') } : null };
    });
  }

  /** The goal a sequence's title names ('… to Government Data theft (extrapolated)' → 'Government Data theft'). */
  function goalOf(title) {
    const t = String(title || '').replace(/\s*\((?:extrapolated)\)\s*$/i, '').trim();
    const at = t.lastIndexOf(' to ');
    return at >= 0 ? t.slice(at + 4).trim() : t;
  }

  // ---------- does the saved run describe the diagram on screen? ----------
  const DIFFERENT = 'The saved threat model was run on a different diagram — run Threat Modeling on this diagram first';
  /**
   * → { ok, reason, missing: [labels] }. ok only when the estate is an uploaded / example diagram and EVERY element on
   * every sequence path is an estate node (by elementRef) with the same label (trimmed, case-sensitive).
   */
  const unstar = l => String(l == null ? '' : l).trim().replace(/\s*★\s*$/u, '');
  function matchDiagram(run, estate) {
    if (!estate || estate.source !== 'drawio') {
      return { ok: false, reason: 'Generated estate — the threat model’s sequences run over your diagrammed elements. Upload your architecture or use the example.', missing: [] };
    }
    const result = run && run.result ? run.result : null;
    if (!result || !Array.isArray(result.sequences)) return { ok: false, reason: 'No saved Threat Modeling run — run Threat Modeling first.', missing: [] };
    const nodes = new Map();
    for (const sub of estate.domains || []) {
      for (const band of sub.bands || []) for (const n of (band.nodes || []).concat(band.overflow || [])) if (n && n.elementRef != null) nodes.set(String(n.elementRef), n);
      for (const c of sub.preStrip || []) if (c && c.elementRef != null) nodes.set(String(c.elementRef), c);
    }
    const els = new Map(((result.model && result.model.elements) || []).map(e => [String(e.id), e]));
    const missing = [];
    const seen = new Set();
    for (const s of result.sequences) {
      for (const id of (s && Array.isArray(s.path) ? s.path : [])) {
        const k = String(id);
        if (seen.has(k)) continue;
        seen.add(k);
        const e = els.get(k), n = nodes.get(k);
        // the crown-jewel ★ Threat Modeling's DFD check takes off a label does not make it another element
        const tmLabel = String(e && e.label != null ? e.label : k).trim();
        if (!n || unstar(n.label) !== unstar(tmLabel)) missing.push(tmLabel);
      }
    }
    if (!missing.length) return { ok: true, reason: '', missing: [] };
    const shown = missing.slice(0, 3).map(l => '“' + l + '”').join(', ') + (missing.length > 3 ? ' and ' + (missing.length - 3) + ' more' : '');
    return { ok: false, reason: DIFFERENT + ' (not on this diagram, or renamed: ' + shown + ').', missing };
  }

  // ---------- seqcons: the run's attack surface, when it describes the diagram on screen ----------
  const flowKeys = model => {
    const out = new Set();
    for (const f of (model && Array.isArray(model.flows) ? model.flows : [])) {
      if (!f || f.source == null || f.target == null || f.source === f.target) continue;
      out.add(String(f.source) + '>' + String(f.target));
      if (f.bidirectional) out.add(String(f.target) + '>' + String(f.source));
    }
    return out;
  };
  // a label's trailing ★ is the crown-jewel mark: Threat Modeling's DFD check takes it off an element it marks as a crown
  // jewel ("Domain Controller ★" → "Domain Controller", crown jewel), so the same diagram reads the same in both tabs
  const elKeys = model => new Set((model && Array.isArray(model.elements) ? model.elements : []).filter(e => e && e.id != null)
    .map(e => [String(e.id), unstar(e.label), String(e.type || '')].join('\u0001')));
  const sameSet = (a, b) => a.size === b.size && [...a].every(x => b.has(x));
  /**
   * The saved run's attack surface (result.surface — exposure points, crown jewels, valid moves, step techniques, KEV
   * examples), only when the run was made on the diagram on screen: every element (id, label, type) and every data flow
   * the same. → { surface, reason } (surface null with the reason in words otherwise).
   */
  function surfaceOf(run, parsed) {
    const result = run && run.result ? run.result : run;
    if (!result || !Array.isArray(result.sequences)) return { surface: null, reason: 'no saved Threat Modeling run' };
    const s = result.surface;
    if (!s || s.version !== 1 || !Array.isArray(s.exposurePoints) || !Array.isArray(s.hops) || !s.stepTech || typeof s.stepTech !== 'object') {
      return { surface: null, reason: 'the saved Threat Modeling run was made before exposure points were kept — run Threat Modeling again' };
    }
    if (!parsed || !Array.isArray(parsed.elements)) return { surface: null, reason: 'no diagram on screen' };
    if (!sameSet(elKeys(result.model), elKeys(parsed)) || !sameSet(flowKeys(result.model), flowKeys(parsed))) {
      return { surface: null, reason: 'the saved Threat Modeling run was made on a different version of this diagram' };
    }
    return { surface: s, reason: '' };
  }

  // ---------- is it the same threat profile? ----------
  /**
   * '' when the run's actors (result.profile.actors attack ids) equal the current threat profile's picks (groups,
   * software, campaigns, ATLAS case studies / entities / software, as [{ attackId, name }]); else a one-line caveat.
   */
  function profileNote(run, current) {
    const result = run && run.result ? run.result : null;
    const was = (result && result.profile && Array.isArray(result.profile.actors) ? result.profile.actors : []).filter(a => a && a.attackId);
    const now = (Array.isArray(current) ? current : []).filter(a => a && a.attackId);
    const key = list => [...new Set(list.map(a => String(a.attackId)))].sort().join('|');
    if (key(was) === key(now)) return '';
    const words = list => (list.length ? list.map(a => (a.name ? a.name + ' (' + a.attackId + ')' : a.attackId)).join(', ') : 'no threat profile (a generic attacker)');
    return 'Your Threat Modeling run used ' + words(was) + '; your current threat profile is ' + words(now)
      + ' — the sequences and their techniques are the run’s; each step is judged with your current profile’s data and controls.';
  }

  // ---------- the technique a step is judged on ----------
  /**
   * The technique entry a step is judged with, in domain result `r` (SimEngine.analyzeDomain shape):
   *   { entry, outOfScope } — the in-scope entry whose tech.attackId matches; else one built from r.model exactly as
   *   analyzeDomain builds it (mitigations: model.to(stixId, 'mitigates', 'mitigation'); detections:
   *   model.to(stixId, 'detects', 'detection-strategy')), marked outOfScope (not attributed to the profile in ATT&CK);
   *   or { entry: null } when the id is not in the domain's data.
   */
  function techniqueEntry(r, attackId) {
    const a = normTech(attackId);
    if (!r || !a) return { entry: null, outOfScope: false };
    if (r.techniques && typeof r.techniques.forEach === 'function') {
      for (const t of r.techniques.values()) if (t && t.tech && t.tech.attackId === a) return { entry: t, outOfScope: false };
    }
    const m = r.model;
    const tech = techByAttackId(m, a);
    if (!tech || typeof m.to !== 'function') return { entry: null, outOfScope: false };
    const entry = { tech, roots: new Set(), evidence: [], mitigations: [], detections: [], assets: [], cves: [], outOfScope: true };
    for (const rel of m.to(tech.id, 'mitigates', 'mitigation')) if (rel && rel.source && m.byId.get(rel.source)) entry.mitigations.push(rel.source);
    for (const rel of m.to(tech.id, 'detects', 'detection-strategy')) if (rel && rel.source && m.byId.get(rel.source)) entry.detections.push(rel.source);
    return { entry, outOfScope: true };
  }
  /**
   * A result object that reads like `r` but also knows an out-of-scope entry's mitigations / detection strategies (their
   * names, analytics and data components from r.model) — so the verdict, the coverage words and the telemetry read it
   * the way they read an in-scope technique. Pure: `r` is never modified.
   */
  function shadowResult(r, entry) {
    if (!r || !entry) return r;
    const out = Object.create(r);
    out.techniques = new Map([[entry.tech.id, entry]]);
    out.inScope = r.techniques;
    if (!entry.outOfScope) return out;
    const m = r.model;
    const mits = new Map(r.mitigations || []);
    for (const id of entry.mitigations) if (!mits.has(id)) mits.set(id, { obj: m.byId.get(id), techniques: new Set([entry.tech.id]), guidance: new Map() });
    out.mitigations = mits;
    const dets = new Map(r.detections || []);
    for (const id of entry.detections) {
      if (dets.has(id)) continue;
      const ds = m.byId.get(id);
      const analytics = ((ds && ds.analyticRefs) || []).map(x => m.byId.get(x)).filter(x => x && x.active !== false);
      const dcs = new Set();
      for (const an of analytics) for (const l of an.logSources || []) if (l && l.dataComponent) dcs.add(l.dataComponent);
      dets.set(id, { obj: ds, techniques: new Set([entry.tech.id]), analytics, dataComponents: dcs });
    }
    out.detections = dets;
    const dcMap = new Map(r.dataComponents || []);
    for (const d of dets.values()) {
      (d.dataComponents || []).forEach(dcId => { if (!dcMap.has(dcId) && m.byId.get(dcId)) dcMap.set(dcId, { obj: m.byId.get(dcId) }); });
    }
    out.dataComponents = dcMap;
    return out;
  }

  global.CyberTMSeq = { RUN_DB, readRun, sequencesOf, citesOf, matchDiagram, surfaceOf, profileNote, domainOf, normTech, techByAttackId,
    techniqueEntry, shadowResult, goalOf, DIFFERENT };
})(typeof window !== 'undefined' ? window : this);
