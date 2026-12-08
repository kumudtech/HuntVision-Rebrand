/*
 * cybersim-load.js — the Cyber Simulation data loader.
 *
 * Global `CyberLoad`. The Cyber Simulation tab is a SEPARATE page, so it has no in-memory access to the
 * Hunt Planning tab's state (simulator.js keeps `state` module-local). This loader does EXACTLY what the Hunt Planning
 * tab does, through the shared engine: read the signed-in user's namespaced browser profile, load the
 * MITRE models from AttackDB, index the CTID mappings, and re-run SimEngine.runProfile — so its results are
 * identical to simulator.js's analyze() (the loader-parity test is the release gate, PHASE-AB-DESIGN.md §8/§12).
 *
 * No DOM. No new analysis, no second coverage model, no server, no LLM. It reproduces simulator.restore() /
 * loadMappings() and, crucially, the page's platformsFor/familyPlatforms narrowing via the shared engine helper
 * (§12 must-fix: a cross-family platform filter must not empty a cross-family domain).
 */
(function (global) {
  'use strict';

  const STORE_KEY = global.HuntVisionStorage.key('threatsim.sim.v1');
  // ATT&CK domains a saved profile could have known before ATLAS was added (simulator.js PRE_ATLAS_DOMAINS).
  const PRE_ATLAS_DOMAINS = ['enterprise-attack', 'ics-attack', 'mobile-attack'];
  const SELECTION_KEYS = ['groups', 'software', 'campaigns', 'caseStudies', 'entities', 'atlasSoftware'];

  const domainInfo = id => (typeof AttackDB !== 'undefined' && Array.isArray(AttackDB.DOMAINS)
    ? AttackDB.DOMAINS.find(d => d.id === id) : null) || { id, title: id, enabled: true };
  const domainTitle = id => domainInfo(id).title || id;

  function emptyState(kind, message, cta) {
    return { kind, message, cta };
  }

  /**
   * Rebuild the saved profile exactly as simulator.restore() does (simulator.js:253-275): six selection Sets of
   * STIX ids, opts{viaSoftware,viaCampaigns,platforms:Set}, inPlace{mitigations:Set,detections:Set} of
   * '<domain>|<id>', and the active domain Set (honouring the newly-pulled-domain-defaults-on rule). Returns
   * { restored, selection, opts, inPlace, domains } — restored:false when there is no readable saved profile.
   */
  function restoreProfile(available) {
    const selection = {};
    for (const k of SELECTION_KEYS) selection[k] = new Set();
    const opts = { viaSoftware: true, viaCampaigns: true, platforms: new Set() };
    const inPlace = { mitigations: new Set(), detections: new Set() };
    let domains = new Set();

    let s = null;
    try { s = JSON.parse(localStorage.getItem(STORE_KEY)); } catch (_) { /* unreadable / parse error -> no profile */ }
    if (!s) return { restored: false, selection, opts, inPlace, domains };

    if (Array.isArray(s.domains)) {
      const known = Array.isArray(s.known) ? s.known : PRE_ATLAS_DOMAINS;
      const added = available.filter(d => !known.includes(d) && domainInfo(d).enabled !== false);
      domains = new Set([...s.domains.filter(d => available.includes(d)), ...added]);
    }
    for (const k of SELECTION_KEYS) selection[k] = new Set((s.selection && s.selection[k]) || []);
    if (s.opts) {
      opts.viaSoftware = s.opts.viaSoftware !== false;
      opts.viaCampaigns = s.opts.viaCampaigns !== false;
      opts.platforms = new Set(s.opts.platforms || []);
    }
    if (s.inPlace) {
      inPlace.mitigations = new Set(s.inPlace.mitigations || []);
      inPlace.detections = new Set(s.inPlace.detections || []);
    }
    return { restored: true, selection, opts, inPlace, domains };
  }

  /**
   * Read the pulled CTID mapping sources and index them against the loaded models — the body of
   * simulator.loadMappings() (simulator.js:340-371), so t.cves is identical. Never throws. Returns a
   * mappingIndex(source, domain) closure (null when a source isn't pulled; empty index when it has no rows).
   */
  async function buildMappingIndex(models) {
    const MAP = SimEngine.MAPPING_SOURCES;   // { nist:{id,domains}, kev:{id,domains} }
    const sources = {};   // sourceId -> { indexes: { domain: Index } }
    if (typeof MappingsDB !== 'undefined') {
      let metas = [];
      try { metas = await MappingsDB.getAllMeta(); } catch (_) { metas = []; }
      for (const key of Object.keys(MAP)) {
        const id = MAP[key].id;
        if (!metas.some(m => m && m.source === id)) continue;
        try {
          const { meta, rows } = await MappingsDB.loadSource(id);
          if (!meta) continue;
          const byDomain = new Map();
          for (const row of Array.isArray(rows) ? rows : []) {
            if (!row || typeof row.domain !== 'string') continue;
            if (!byDomain.has(row.domain)) byDomain.set(row.domain, []);
            byDomain.get(row.domain).push(row);
          }
          const indexes = {};
          for (const domain of MAP[key].domains) {
            if (!models[domain]) continue;
            indexes[domain] = SimEngine.indexMappings(models[domain], byDomain.get(domain) || []);
            indexes[domain].source = id;
          }
          sources[id] = { indexes };
        } catch (_) { /* a source that can't be read leaves t.cves [] (no fabricated id) */ }
      }
    }
    return (key, domain) => {
      const src = sources[MAP[key] ? MAP[key].id : null];
      return src ? (src.indexes[domain] || null) : null;
    };
  }

  /**
   * The full load. Returns { results, selection, opts, inPlace, domains, metas, models, mappingIndex, platformsFor,
   * emptyState? }. On an empty state (no data / no Enterprise / no profile) it returns { emptyState } and no results.
   */
  async function load() {
    // 1. metas
    let metas = [];
    try { metas = await AttackDB.getAllMeta(); } catch (_) { metas = []; }
    if (!metas.length) {
      return { emptyState: emptyState('no-data',
        'No ATT&CK or ATLAS data is stored in this browser yet. The simulation reads the same models the Hunt Planning tab does.',
        { href: 'index.html', text: 'Pull the data on the Threat Library page' }) };
    }
    if (!metas.some(m => m && m.domain === 'enterprise-attack')) {
      return { emptyState: emptyState('no-enterprise',
        'The simulation needs ATT&CK Enterprise, which is not pulled yet.',
        { href: 'index.html', text: 'Pull it on the Threat Library page' }) };
    }

    // 2. load every model (incl. inactive — §12 needs them for the platform narrowing)
    const order = AttackDB.DOMAINS.map(d => d.id);
    metas = metas.slice().sort((a, b) => order.indexOf(a.domain) - order.indexOf(b.domain));
    const models = {};
    for (const m of metas) models[m.domain] = await SimEngine.loadModel(m.domain);
    const available = metas.map(m => m.domain).filter(d => models[d]);

    // 3. restore the saved profile
    const prof = restoreProfile(available);
    let domains = prof.domains;
    if (!prof.restored || !domains.size) {
      domains = new Set(available.filter(d => domainInfo(d).enabled !== false));
      if (!domains.size) domains = new Set(available);
    }
    const selection = prof.selection, opts = prof.opts, inPlace = prof.inPlace;

    const selectionSize = SELECTION_KEYS.reduce((n, k) => n + selection[k].size, 0);
    if (!selectionSize) {
      return { emptyState: emptyState('no-selection',
        'No threat profile yet. Pick the groups, software, campaigns or ATLAS case studies the sector faces on the Hunt Planning tab, then come back.',
        { href: 'simulator.html', text: 'Build a profile on the Hunt Planning tab' }),
        selection, opts, inPlace, domains: [...domains], metas, models };
    }

    // 4. mappings index, 5. platform narrowing, 6. run the shared profile analysis
    const mappingIndex = await buildMappingIndex(models);
    const platformsFor = SimEngine.makePlatformsFor(Object.values(models), opts.platforms);
    const activeModels = available.filter(d => domains.has(d)).map(d => models[d]);

    // first active-domain record for a STIX id, falling back to any loaded domain (simulator.entity)
    const activeModelList = activeModels;
    const resolve = id => {
      for (const m of activeModelList) { const o = m.byId.get(id); if (o) return o; }
      for (const m of Object.values(models)) { const o = m.byId.get(id); if (o) return o; }
      return null;
    };

    const results = SimEngine.runProfile(activeModels, {
      selection, opts, inPlace, resolve, mappingIndex, platformsFor,
    });

    // Adversaries are selected (selectionSize checked above), but none resolve to a technique in any switched-on
    // domain (e.g. an ATLAS-only selection with only Enterprise active). Guide the user, not a blank zero-board page.
    if (selectionSize > 0 && results.length === 0) {
      return { emptyState: emptyState('no-match',
        'None of your selected threats appear in the domains you have switched on. Turn on another domain, or pick different threats on the Hunt Planning tab.',
        { href: 'simulator.html', text: 'Adjust your profile on the Hunt Planning tab' }) };
    }

    return { results, selection, opts, inPlace, domains: [...domains], metas, models, mappingIndex, platformsFor };
  }

  global.CyberLoad = { load, restoreProfile, buildMappingIndex, STORE_KEY, domainTitle };
})(window);
