/*
 * cybersim-estate.js — the shared estate contract for the Cyber Simulation tab, plus its seeded PRNG.
 *
 * Global `CyberEstate`. Pure and standalone: no DOM, no engine, no data. The generator (phase A), the
 * .drawio path (phase B) and the colouring (phase C) all emit / consume the one estate shape below;
 * `validate()` is the gate each later step calls to assert it built or received a well-formed estate.
 * This file defines and checks the shape only — it builds and renders nothing yet (steps 2-4).
 *
 * Estate shape (PHASE-AB-DESIGN.md §2; phase C adds the paint-time fields noted at the end):
 *
 *   estate = {
 *     source:    'generated' | 'drawio',
 *     seed,                      uint32; DECORATION ONLY. seed = hashSeed(profileKey, shuffleNonce)
 *     profileKey,                stable identity = hash(sorted selection ids + active domain ids + platforms)
 *     results,                   [ r ] per active domain — the analyzeDomain -> applyPosture -> mapExternal
 *                                objects the estate was built from, carried so phase C can resolve each t
 *     domains:   [ SubEstate ],  one per active domain, NON-CONNECTED, fixed order
 *                                enterprise-attack -> ics-attack -> mobile-attack -> atlas
 *     meta: { versions, system?, elementCount?, flowCount?, dfdWarnings? }   provenance + drawio-HUD inputs
 *   }
 *
 *   SubEstate = {
 *     domain,                    'enterprise-attack' | 'ics-attack' | 'mobile-attack' | 'atlas'
 *     title,                     AttackDB title; drawio: the user's system name
 *     preStrip:  [ Node ],       pre-attack techniques (recon / resource-development), off-estate chips
 *     bands:     [ Band ],        only populated bands, in kill-chain order
 *     unplaced:  [ techId ],     DRAWIO ONLY: in-scope techniques that fit no element; generated: []
 *     wires:     [ Wire ]         DRAWIO ONLY: the diagram's data flows; generated: []  (name picked here —
 *                                §2 leaves wire storage loose; a wire never spans sub-estates, so it nests
 *                                under the sub-estate it belongs to)
 *   }
 *
 *   Band = { key, index, label, kind: 'tactic'|'zone', nodes: [ Node ], overflow: [ Node ] }
 *                                index 0..3 (generated) or draw order (drawio); node.band == Band.index
 *
 *   Node = {
 *     id,                        deterministic + stable
 *     domain,                    echoes SubEstate.domain
 *     band,                      the band this node sits in (== Band.index); absent for a preStrip chip
 *     x, y,                      layout coords within the sub-estate's viewBox
 *     iconType,                  one of the icon keys
 *     label,                     'T1190 · Exploit Public-Facing Application' | element.label
 *     source,                    'generated' | 'drawio' (== estate.source)
 *     elementRef?,               DRAWIO only: { elementId, type, zone, context, crownJewel, ai }
 *     bandLens?                  DRAWIO only: { tactics, zoneWords, platforms }
 *     crownJewel?, crownWhy?     DRAWIO only (seqcons): Threat Modeling's crown-jewel rule (AttackSurface.crownJewels:
 *                                'flag' | 'word:<w>'); the band lens still reads the explicit flag only
 *   }
 *     techId?                    the technique this node stands for: SET BY PHASE A on a generated node (one
 *                                node per technique, §11.4); null/absent on a drawio node until phase C's
 *                                assignTechnique fills it. Allowed on an A/B estate.
 *                                phase C ADDS at paint time (A/B never write these; validate() rejects them):
 *                                kevId, coverage, direct (◆), ariaLabel.
 *
 *   Wire = { sourceId, targetId, kind: 'flow', bidirectional? }   DRAWIO ONLY; both ends in one sub-estate
 */
(function (global) {
  'use strict';

  // The four domains, in the fixed order a valid estate lists them (§11.7 / A-B decision 7).
  const DOMAIN_ORDER = ['enterprise-attack', 'ics-attack', 'mobile-attack', 'atlas'];
  const SOURCES = ['generated', 'drawio'];
  // Paint-time fields phase C attaches when it colours a node: kevId (from the technique's t.cves), coverage,
  // direct (the ◆ "used directly by a selected actor" mark) and ariaLabel. An A/B estate — the output this gate
  // checks, before colouring — must carry none of them. techId is NOT here: a generated node legitimately carries
  // its technique id from phase A (one node per technique, §11.4), and a drawio node has techId null/absent until
  // phase C's assignTechnique fills it. So techId is allowed; the CVE and colour fields are not.
  const FORBIDDEN_NODE_FIELDS = ['kevId', 'cve', 'cves', 'coverage', 'direct', 'ariaLabel'];

  /**
   * Validate an estate's shape. Pure; returns { ok, errors:[string] } and NEVER throws (a cyclic or exotic value
   * is reported, not raised). Checks: source and seed present; results, when present, is an array (the phase-C
   * hand-off field); the fixed domain order and distinct domains; bands in ascending kill-chain order with unique
   * indexes; each node echoes its sub-estate domain and the estate source, sits in a band that exists, and carries
   * no paint-time field (kevId / coverage / direct / ariaLabel / cve) — techId is allowed; an off-estate pre-attack
   * chip carries no band; generated estates leave unplaced and wires empty; and each wire joins two drawn band
   * nodes of one sub-estate (never an overflow node, a pre-attack chip, or another sub-estate — no cross-domain edge).
   */
  // Stringify a value for an error message without ever throwing (a cyclic or exotic value must not break the
  // validator — it is a "never throws" gate). Falls back to String(), then to a placeholder.
  function show(v) {
    try { const s = JSON.stringify(v); if (s !== undefined) return s; } catch (_) { /* cyclic / exotic */ }
    try { return String(v); } catch (_) { return '<unprintable>'; }
  }

  function validate(estate) {
    const errors = [];
    const err = m => errors.push(m);
    try {
      validateInto(estate, err);
    } catch (e) {
      // belt and braces: whatever slips past, the gate reports a failure rather than throwing.
      err('estate could not be validated (' + (e && e.message ? e.message : 'threw') + ')');
    }
    return { ok: errors.length === 0, errors };
  }

  function validateInto(estate, err) {
    if (!estate || typeof estate !== 'object' || Array.isArray(estate)) {
      err('estate is not an object');
      return;
    }
    if (!SOURCES.includes(estate.source)) err('estate.source must be ' + SOURCES.join(' | ') + ' (got ' + show(estate.source) + ')');
    if (typeof estate.seed !== 'number' || !Number.isFinite(estate.seed)) err('estate.seed is required (a uint32 number)');
    // results carries the per-domain SimEngine results phase C needs (the (estate, resultsByDomain) hand-off); when
    // present it must be an array. Phase A populates it; an estate before the loader runs may omit it.
    if ('results' in estate && !Array.isArray(estate.results)) err('estate.results must be an array (the per-domain analysis results carried for phase C)');

    const subs = estate.domains;
    if (!Array.isArray(subs)) {
      err('estate.domains must be an array of sub-estates');
      return;
    }

    let lastRank = -1;
    const seenDomains = new Set();
    subs.forEach((sub, si) => {
      const at = 'domains[' + si + ']';
      if (!sub || typeof sub !== 'object') { err(at + ' is not an object'); return; }

      const rank = DOMAIN_ORDER.indexOf(sub.domain);
      if (rank === -1) err(at + '.domain is not a known domain: ' + show(sub.domain));
      if (seenDomains.has(sub.domain)) err(at + '.domain ' + show(sub.domain) + ' is repeated; sub-estates must be distinct');
      seenDomains.add(sub.domain);
      if (rank !== -1) {
        if (rank <= lastRank) err(at + '.domain ' + show(sub.domain) + ' breaks the fixed order ' + DOMAIN_ORDER.join(' -> '));
        lastRank = rank;
      }

      const nodeIds = new Set();       // every node id in the sub-estate (band nodes, overflow, pre-attack chips)
      const bandNodeIds = new Set();   // only the placed band nodes — the ids a wire may join (§7: data flows between drawn nodes)
      // kind: 'band' (a placed band node, wire-eligible), 'overflow', or 'chip' (an off-estate pre-attack chip).
      const checkNode = (node, nat, expectBand, kind) => {
        if (!node || typeof node !== 'object') { err(nat + ' is not an object'); return; }
        if (node.id == null || node.id === '') err(nat + '.id is required');
        else {
          if (nodeIds.has(node.id)) err(nat + '.id ' + show(node.id) + ' is repeated in ' + at);
          nodeIds.add(node.id);
          if (kind === 'band') bandNodeIds.add(node.id);
        }
        if (node.domain !== sub.domain) err(nat + '.domain ' + show(node.domain) + ' must echo the sub-estate domain ' + show(sub.domain));
        if (node.source !== estate.source) err(nat + '.source ' + show(node.source) + ' must match estate.source ' + show(estate.source));
        if (!node.iconType) err(nat + '.iconType is required');
        if (!node.label) err(nat + '.label is required');
        for (const f of FORBIDDEN_NODE_FIELDS) {
          if (f in node) err(nat + ' carries ' + show(f) + ', a technique / CVE field phase C attaches later; a step-1 estate must not carry it');
        }
        if (kind === 'chip') {
          if ('band' in node && node.band != null) err(nat + ' is an off-estate pre-attack chip and must not carry a band (got ' + show(node.band) + ')');
        } else if (expectBand != null && node.band !== expectBand) {
          err(nat + '.band ' + show(node.band) + ' must equal its band index ' + expectBand);
        }
      };

      const bands = sub.bands;
      const bandIndexes = new Set();
      let lastBandIndex = -Infinity;
      if (!Array.isArray(bands)) {
        err(at + '.bands must be an array');
      } else {
        bands.forEach((band, bi) => {
          const bat = at + '.bands[' + bi + ']';
          if (!band || typeof band !== 'object') { err(bat + ' is not an object'); return; }
          if (band.key == null || band.key === '') err(bat + '.key is required');
          if (typeof band.index !== 'number') err(bat + '.index is required (a number)');
          else {
            if (bandIndexes.has(band.index)) err(bat + '.index ' + band.index + ' is repeated in this sub-estate');
            bandIndexes.add(band.index);
            // bands are listed in kill-chain order: the index rises down the list (§2 / A-B decision).
            if (band.index <= lastBandIndex) err(bat + '.index ' + band.index + ' is not after the previous band (' + lastBandIndex + '); bands must be in ascending kill-chain order');
            lastBandIndex = band.index;
          }
          for (const listName of ['nodes', 'overflow']) {
            const list = band[listName];
            if (list == null) continue;
            if (!Array.isArray(list)) { err(bat + '.' + listName + ' must be an array'); continue; }
            const kind = listName === 'nodes' ? 'band' : 'overflow';
            list.forEach((node, ni) => checkNode(node, bat + '.' + listName + '[' + ni + ']', typeof band.index === 'number' ? band.index : null, kind));
          }
        });
      }

      if (sub.preStrip != null) {
        if (!Array.isArray(sub.preStrip)) err(at + '.preStrip must be an array');
        else sub.preStrip.forEach((node, ni) => checkNode(node, at + '.preStrip[' + ni + ']', null, 'chip'));
      }

      if (sub.unplaced != null) {
        if (!Array.isArray(sub.unplaced)) err(at + '.unplaced must be an array of technique ids');
        else if (estate.source === 'generated' && sub.unplaced.length) err(at + '.unplaced must be empty for a generated estate');
      }

      if (sub.wires != null) {
        if (!Array.isArray(sub.wires)) err(at + '.wires must be an array');
        else if (estate.source === 'generated' && sub.wires.length) err(at + '.wires must be empty for a generated estate (it draws no inter-node wires)');
        else sub.wires.forEach((w, wi) => {
          const wat = at + '.wires[' + wi + ']';
          if (!w || typeof w !== 'object') { err(wat + ' is not an object'); return; }
          // a wire joins two drawn band nodes of this sub-estate: never an overflow node, a pre-attack chip, or a
          // node in another sub-estate (no cross-domain edge).
          if (!bandNodeIds.has(w.sourceId)) err(wat + '.sourceId ' + show(w.sourceId) + ' is not a drawn band node in this sub-estate');
          if (!bandNodeIds.has(w.targetId)) err(wat + '.targetId ' + show(w.targetId) + ' is not a drawn band node in this sub-estate');
        });
      }
    });
  }

  // ---------- phase A generator: build a fictitious estate from the engine results ----------

  // AttackDB titles for the board headings; kept local so this module stays standalone (opts.titleFor overrides).
  const DOMAIN_TITLES = {
    'enterprise-attack': 'Enterprise ATT&CK', 'ics-attack': 'ICS ATT&CK',
    'mobile-attack': 'Mobile ATT&CK', 'atlas': 'ATLAS',
  };
  const VISIBLE_PER_BAND = 8;   // a band shows its first K nodes; the rest collapse behind one disclosure (§3.4)
  // Layout geometry, in the sub-estate's own viewBox units (the render scales it to the container; resize never
  // re-randomises because every coord is baked here, deterministically, from the seed — §3.6).
  const VIEW_W = 1000, BAND_W = VIEW_W / 4, ROW_H = 96, TOP = 76, BOTTOM = 48;

  const idCollator = new Intl.Collator(undefined, { numeric: true });
  const byAttackId = (a, b) => idCollator.compare(String(a.attackId || ''), String(b.attackId || ''));

  /** Every selected STIX id across the six selection sets, sorted — one half of the profile identity. */
  function selectionIdsSorted(selection) {
    const ids = [];
    for (const k of Object.keys(selection || {})) {
      const v = selection[k];
      if (v && typeof v.forEach === 'function') v.forEach(id => ids.push(id));   // Set
      else if (Array.isArray(v)) for (const id of v) ids.push(id);
    }
    return ids.slice().sort();
  }

  /**
   * The stable profile identity: hash(sorted selection ids | sorted active domains | sorted platforms). Drives
   * "did composition change?" vs "only posture changed?" on live re-colour, and is the base of the decoration seed.
   */
  function profileKeyFor({ selection, domains, platforms }) {
    const sel = selectionIdsSorted(selection);
    const doms = [...(domains || [])].slice().sort();
    const plats = [...(platforms || [])].slice().sort();
    return hash(sel.join(',') + '|' + doms.join(',') + '|' + plats.join(','));
  }

  /** Deterministic Fisher–Yates over a copy of xs, driven by a seeded prng (no Math.random). */
  function seededShuffle(xs, prng) {
    const a = xs.slice();
    for (let i = a.length - 1; i > 0; i--) {
      const j = Math.floor(prng() * (i + 1));
      const t = a[i]; a[i] = a[j]; a[j] = t;
    }
    return a;
  }

  /**
   * Build the generated estate: ONE node per in-scope technique (§3.4), bucketed by CyberMap's band lens, with
   * pure pre-attack techniques as off-estate chips. Composition / band / count are seed-INDEPENDENT (pure data);
   * the seed drives decoration only (icon, position jitter, which K are visible vs overflow). Emits ZERO wires and
   * leaves unplaced []. Carries the per-domain engine `results` for phase C's (estate, resultsByDomain) hand-off.
   *   results: [ r ] from SimEngine.runProfile (each r has .domain, .techniques Map, .statusCounts, .model)
   *   opts: { profileKey, seed, titleFor? }
   * Needs CyberMap (loaded before this module). Every estate it emits passes validate().
   */
  function buildGeneratedEstate(results, opts) {
    const map = (typeof global !== 'undefined' && global.CyberMap) || (typeof CyberMap !== 'undefined' ? CyberMap : null);
    if (!map) throw new Error('CyberMap (the band lens) must load before cybersim-estate');
    opts = opts || {};
    const profileKey = opts.profileKey != null ? opts.profileKey : 0;
    const seed = opts.seed != null ? opts.seed : hashSeed(profileKey, 0);
    const titleFor = typeof opts.titleFor === 'function' ? opts.titleFor : (d => DOMAIN_TITLES[d] || d);

    const ordered = (results || []).slice().sort((a, b) =>
      DOMAIN_ORDER.indexOf(a.domain) - DOMAIN_ORDER.indexOf(b.domain));

    const versions = [];
    const domains = ordered.map(r => {
      const d = r.domain;
      const version = r.model && r.model.meta ? r.model.meta.version : null;
      versions.push(titleFor(d) + (version != null ? ' v' + version : ''));

      // one spec per in-scope technique; split pre-attack chips from banded host nodes
      const chips = [];
      const banded = [[], [], [], []];   // by band index 0..3
      for (const t of r.techniques.values()) {
        const tech = t.tech;
        const attackId = tech.attackId;
        const label = (attackId ? attackId + ' · ' : '') + (tech.name || attackId || tech.id);
        if (map.isPreAttack(tech)) {
          chips.push({ attackId, label, techId: tech.id });
        } else {
          const band = map.bandForTechnique(tech);
          banded[band].push({ attackId, label, techId: tech.id, band });
        }
      }

      // pre-attack strip: chips, ascending attackId, carrying no band (the validator enforces this)
      chips.sort(byAttackId);
      const preStrip = chips.map(c => {
        const id = d + '#pre#' + (c.attackId || c.techId);
        return {
          id, domain: d, source: 'generated', techId: c.techId, label: c.label,
          iconType: map.iconFor(0, d, rng(hash(seed + '|' + id))()),
        };
      });

      // bands: ascending kill-chain order; within a band, canonical order is ascending attackId
      const bands = [];
      for (let bi = 0; bi < 4; bi++) {
        const all = banded[bi];
        if (!all.length) continue;
        all.sort(byAttackId);
        let visibleSpecs = all, overflowSpecs = [];
        if (all.length > VISIBLE_PER_BAND) {
          // seed picks WHICH K are visible (decoration); both lists stay in ascending attackId order for DOM order
          const bandPrng = rng(hash(seed + '|' + d + '|band' + bi));
          const pick = new Set(seededShuffle(all.map((_, i) => i), bandPrng).slice(0, VISIBLE_PER_BAND));
          visibleSpecs = all.filter((_, i) => pick.has(i));
          overflowSpecs = all.filter((_, i) => !pick.has(i));
        }
        const centerX = bi * BAND_W + BAND_W / 2;
        const place = (spec, row) => {
          const id = d + '#b' + bi + '#' + (spec.attackId || spec.techId);
          const nrng = rng(hash(seed + '|' + id));
          const iconType = map.iconFor(bi, d, nrng());
          const jitterX = (nrng() * 2 - 1) * 16;
          const jitterY = (nrng() * 2 - 1) * 10;
          return {
            id, domain: d, band: bi, source: 'generated', techId: spec.techId, label: spec.label, iconType,
            x: Math.round(centerX + jitterX), y: Math.round(TOP + row * ROW_H + jitterY),
          };
        };
        const nodes = visibleSpecs.map((s, i) => place(s, i));
        const overflow = overflowSpecs.map((s, i) => place(s, VISIBLE_PER_BAND + i));
        const bm = map.bandMeta(bi);
        bands.push({ key: 'band-' + bi, index: bi, label: bm.label, kind: 'tactic', kindNote: bm.kindNote, nodes, overflow });
      }

      const maxRows = bands.reduce((n, b) => Math.max(n, b.nodes.length), 0);
      const viewH = Math.max(TOP + BOTTOM, TOP + maxRows * ROW_H + BOTTOM);
      return {
        domain: d, title: titleFor(d), preStrip, bands, unplaced: [], wires: [],
        viewBox: { w: VIEW_W, h: viewH },
      };
    });

    return {
      source: 'generated', seed, profileKey, results: (results || []).slice(), domains,
      meta: { versions },
    };
  }

  // ---------- phase B (step 4): uploaded .drawio → estate ----------

  // The drawio honesty sub-lines (reconciliation #2 + §1): the band is a tactic grouping, not the user's topology;
  // the wires are the diagram's DATA flows, never attacker-reachable paths.
  const DRAWIO_BAND_NOTE = 'grouped from your diagram’s zones — a tactic grouping, not your network topology';
  const DRAWIO_FLOW_NOTE = 'your data flows (tm-parse), not attacker-reachable paths';

  // §3b label refinements — stable, cosmetic, never coverage. Matched as whole-ish substrings on the element label.
  const hasAny = (low, words) => words.some(w => low.indexOf(w) !== -1);
  // whole-word match for short/ambiguous acronyms (waf, lb, ot, …) so they can't fire inside another word.
  const hasWord = (low, words) => words.some(w => new RegExp('(^|[^a-z0-9])' + w.replace(/[-/\\^$*+?.()|[\]{}]/g, '\\$&') + '([^a-z0-9]|$)').test(low));

  /**
   * §3b (step 8) a standard NETWORK-DEVICE icon from the element label, or null when it is not a recognisable
   * device. Pure + deterministic (label-driven only). The icon is DECORATION — colour + the glyph (✓ M D ✕ · ∅)
   * carry coverage, never the icon. First match wins; firewall/WAF before gateway/proxy (a WAF is a firewall);
   * load-balancer before server. Every returned key has an SVG under assets/sim-icons/.
   */
  function deviceIcon(low) {
    low = String(low == null ? '' : low).toLowerCase();   // null-safe: it is exported for callers/tests
    if (hasAny(low, ['firewall', 'ngfw']) || hasWord(low, ['waf', 'fw'])) return 'firewall';
    if (hasAny(low, ['load balancer', 'load-balancer', 'loadbalancer', 'haproxy']) || hasWord(low, ['lb', 'elb', 'alb', 'nlb'])) return 'load-balancer';
    if (hasAny(low, ['api gateway', 'apigateway', 'api management', 'apim', 'gateway', 'ingress', 'egress', 'reverse proxy', 'proxy']) || hasWord(low, ['vpn'])) return 'gateway';
    // 'tor' (The Onion Router) is a common cyber label, so NOT a whole-word trigger for a top-of-rack switch;
    // a real ToR switch carries 'switch' or 'top-of-rack' and still matches.
    if (hasAny(low, ['switch', 'top-of-rack', 'top of rack'])) return 'switch';
    if (hasAny(low, ['router', 'routing'])) return 'router';
    if (hasAny(low, ['workstation', 'laptop', 'desktop', 'endpoint'])) return 'endpoint';
    if (hasAny(low, ['sensor', 'scada', 'historian', 'actuator']) || hasWord(low, ['iot', 'ot', 'plc', 'hmi', 'ics'])) return 'iot';
    return null;
  }

  /**
   * §3b element → icon key (cosmetic, stable per element + seed; never coverage). Applies the type/label table,
   * falling back to the band's icon set so every key resolves. `rand01` (seeded, per element) only breaks the
   * zone-0 surface tie; everything else is label-driven and deterministic. Step 8 differentiates standard network
   * devices (server/database, firewall, gateway, switch, router, load-balancer, user, endpoint, IoT) via deviceIcon.
   */
  function drawioIcon(element, band, domain, rand01, map, meta) {
    const low = String(element.label || '').toLowerCase();
    const ctx = element.context && typeof element.context === 'object' ? element.context : {};
    if (element.ai === true || ctx.ai) return hasAny(low, ['model', 'llm', 'weights', 'embedding']) ? 'model' : 'ai';
    // a crown-jewel / datastore is the database (vault variant for secrets) before the device table reads 'proxy' etc.
    if (element.type === 'datastore' || element.crownJewel === true) {
      return hasAny(low, ['vault', 'secret', 'secure', 'safe', 'key', 'hsm', 'crown']) ? 'data-center' : 'data';
    }
    // an ENTITY is an actor/person/org, never a network device — resolve it (user/partners/identity) BEFORE the
    // device/service label table, so 'Firewall Admin' / 'Desktop Support' / a person named 'Wan Li' stay 'user'.
    if (element.type === 'entity') {
      // an external SENSOR/OT source is a device, not a person — keep the IoT icon (only IoT: 'Desktop Support' etc.
      // must still read as people, so the rest of the device table does not apply to entities)
      if (deviceIcon(low) === 'iot') return 'iot';
      if (hasAny(low, ['partner', 'third party', 'third-party', 'vendor', 'supplier', 'collaborator'])) return 'partners';
      if (hasAny(low, ['identity', 'directory', 'active directory', 'ldap', 'okta', 'sso']) || hasWord(low, ['iam', 'idp', 'ad'])) return 'identity';
      return 'user';   // an external actor/person (step 8: was 'identity')
    }
    // standard network devices win over the coarse DFD type (a firewall/switch may be parsed as process/boundary)
    const dev = deviceIcon(low);
    if (dev) return dev;
    // a few apt service icons (cosmetic): a SOC/SIEM, a cloud, and a generic networking block. The 'network' catch
    // excludes common ML 'network' phrasings (neural/adversarial/bayesian/deep learning) so an un-flagged AI element
    // is not mislabelled as networking (the ai branch above already caught flagged ones).
    if (hasAny(low, ['siem', 'security operations', 'security ops']) || hasWord(low, ['soc'])) return 'soc';
    if (hasAny(low, ['cloud'])) return 'public-cloud';
    if (hasAny(low, ['connectivity', 'sd-wan', 'backbone'])
      || (hasWord(low, ['network', 'vlan', 'vpc', 'lan', 'wan', 'subnet']) && !hasAny(low, ['neural', 'adversarial', 'bayesian', 'deep learning']))) return 'network';
    if (element.type === 'cluster') return 'components';
    if (element.type === 'process') {
      if (hasAny(low, ['server', 'host', 'virtual machine', 'compute', 'hypervisor', 'instance']) || hasWord(low, ['vm', 'ec2'])) return 'server-infrastructure';
      return 'application';
    }
    if (band === 0) {
      if (hasAny(low, ['cloud'])) return 'public-cloud';
      if (hasAny(low, ['attack', 'exposure', 'surface'])) return 'attack-surface';
      return 'internet';
    }
    // anything unresolved → the band's cosmetic set (same mask machinery as generated); flagged so nothing reads a
    // product class from a decorative icon (step 12 KEVs)
    if (meta) meta.cosmetic = true;
    return map.iconFor(band, domain, rand01);
  }

  /** The tactic shortnames that fold to a band, from CyberMap's lens — a bandLens hint carried for parity with the
   *  generated node shape (drawio assigns at build, so this is informational). */
  function bandTactics(band, map) {
    const tb = (map && map.TACTIC_BAND) || {};
    return Object.keys(tb).filter(k => tb[k] === band);
  }

  /**
   * PHASE B (step 4): an uploaded architecture → a `source:'drawio'` estate of the user's REAL elements, each with a
   * deterministically-assigned in-scope technique (or inert). Mirrors buildGeneratedEstate's node/band/x,y machinery
   * and the same seeded-layout + icon helpers. Reconciliations (PHASE-AB decisions 5 + §11.5 / reconciliation #2):
   *   • ALWAYS the seeded band layout — element.geometry is IGNORED; only the element set, types, zones→bands and
   *     flows→wires come from the diagram.
   *   • the 4 kill-chain bands via CyberMap.elementLayer (not literal per-zone bands); the element's REAL zone is
   *     surfaced per-node (node.zone) so no zone data is lost, but the board never implies the sim read the topology.
   *
   *   parsed:  TMParse model { name, page, zones, elements, flows, notes, warnings }
   *   results: [ r ] per active domain (the SAME handoff generated uses) — candidates come from results' techniques
   *   opts:    { profileKey, seed, titleFor? }
   *
   * Determinism: composition (which technique on which element, bands, counts, unplaced) is seed-INDEPENDENT; the
   * seed drives only icon choice + position jitter. No Math.random. Every estate it emits passes validate().
   */
  function buildDrawioEstate(parsed, results, opts) {
    const map = (typeof global !== 'undefined' && global.CyberMap) || (typeof CyberMap !== 'undefined' ? CyberMap : null);
    if (!map) throw new Error('CyberMap (the band lens) must load before cybersim-estate');
    parsed = parsed && typeof parsed === 'object' ? parsed : {};
    opts = opts || {};
    const profileKey = opts.profileKey != null ? opts.profileKey : 0;
    const seed = opts.seed != null ? opts.seed : hashSeed(profileKey, 0);
    const titleFor = typeof opts.titleFor === 'function' ? opts.titleFor : (d => DOMAIN_TITLES[d] || d);

    const byDomain = {};
    for (const r of results || []) if (r && r.domain) byDomain[r.domain] = r;
    const systemName = (parsed.name && String(parsed.name).trim())
      || (parsed.page && parsed.page.name) || 'your system';

    // resolve an element's zone id → the zone's human label (classification + per-node display both use the LABEL,
    // which is what the user saw on the Threat Modeling tab; element.zone is a zone id, not a label).
    const zoneLabel = new Map();
    for (const z of Array.isArray(parsed.zones) ? parsed.zones : []) if (z && z.id != null) zoneLabel.set(z.id, z.label || '');
    const zoneLabelOf = el => (el && el.zone != null && zoneLabel.has(el.zone)) ? zoneLabel.get(el.zone) : '';

    const elements = Array.isArray(parsed.elements) ? parsed.elements : [];
    // seqcons: the crown jewels by Threat Modeling's own rule (AttackSurface.crownJewels: the explicit flag wins, else a
    // crown-jewel word in the element's purpose or sensitivity), with why — so both tabs hold the same set. The band
    // lens still reads only the explicit flag, so the board layout and the assigned techniques (board colours, the
    // tour) are unchanged.
    const AS = (typeof global !== 'undefined' && global.AttackSurface) || null;
    const crownOf = AS && typeof AS.crownJewels === 'function' ? AS.crownJewels(parsed) : null;

    // ---- 1. partition elements by domain (enterprise bands 0..3, or the ATLAS sub-estate) ----
    const ENT = 'enterprise-attack', ATL = 'atlas';
    const entItems = [], atlasItems = [];   // { el, zone, band, note }
    for (const el of elements) {
      if (!el || el.id == null) continue;
      const zone = zoneLabelOf(el);
      const lay = map.elementLayer(el.type, zone, Object.assign({}, el.context, {
        ai: el.ai === true, crownJewel: el.crownJewel === true, label: el.label,
      }));
      if (lay.atlas) atlasItems.push({ el, zone, band: null, note: lay.note });
      else entItems.push({ el, zone, band: lay.band, note: lay.note });
    }

    // ---- 2. candidates per domain: that domain's in-scope techniques, ascending attackId ----
    const candidatesFor = domain => {
      const r = byDomain[domain];
      if (!r || !r.techniques) return [];
      const out = [];
      for (const [techId, t] of r.techniques) out.push({ techId, tech: t.tech, attackId: t.tech ? t.tech.attackId : '' });
      out.sort(byAttackId);
      return out;
    };
    const entCandidates = candidatesFor(ENT);
    const atlasCandidates = candidatesFor(ATL);

    // ---- 3. deterministic technique assignment (at build; seed-independent) ----
    // Enterprise: each element (stable order) takes the first candidate that fits its band and is not already used
    // (round-robin via `used`, so two same-band elements get DISTINCT techniques); none fits → inert, never force-fit.
    const usedEnt = new Set();
    const famByBand = [new Set(), new Set(), new Set(), new Set()];
    for (const it of entItems) {
      // step 12: role-aware (an edge gateway prefers initial-access techniques, a data store collection …) when the map
      // offers it; same contract — fits the band, never reused, never invented, inert when nothing fits
      it.techId = map.assignTechniqueFor
        ? map.assignTechniqueFor({ label: it.el.label, type: it.el.type, zone: it.zone, context: it.el.context }, it.band, entCandidates, usedEnt, famByBand[it.band] || null)
        : map.assignTechnique(it.band, entCandidates, usedEnt);
      if (it.techId) {
        usedEnt.add(it.techId);   // round-robin: a placed technique is not reused on a same-band element
        const c = entCandidates.find(x => x.techId === it.techId);
        if (c && famByBand[it.band]) famByBand[it.band].add(String(c.attackId || '').split('.')[0]);
      }
    }
    // ATLAS: no per-zone band, so assign over the candidates in order (band taken from the next unused candidate's own
    // tactics — §3d/§5c), round-robin; the node's layout band is that technique's band (fallback mid-band when inert).
    const usedAtlas = new Set();
    const nextAtlas = () => { for (const c of atlasCandidates) if (!usedAtlas.has(c.techId)) return c; return null; };
    for (const it of atlasItems) {
      const c0 = nextAtlas();
      const askBand = c0 ? map.bandForTechnique(c0.tech) : map.FALLBACK_BAND;
      it.techId = map.assignTechnique(askBand, atlasCandidates, usedAtlas);
      if (it.techId) usedAtlas.add(it.techId);
      it.band = it.techId ? map.bandForTechnique((atlasCandidates.find(c => c.techId === it.techId) || {}).tech) : map.FALLBACK_BAND;
    }

    // ---- 4. nodes + bands + wires + unplaced, per sub-estate ----
    const placedById = new Map();   // elementId → { domain, band } (wire eligibility: same sub-estate band nodes)

    function subEstate(domain, title, items, candidates, used) {
      // bucket by band (0..3); drawio has no overflow (keeps every element a wire-eligible band node)
      const banded = [[], [], [], []];
      for (const it of items) {
        const b = (typeof it.band === 'number' && it.band >= 0 && it.band <= 3) ? it.band : map.FALLBACK_BAND;
        banded[b].push(it);
      }
      let assigned = 0, inert = 0;
      const bands = [];
      for (let bi = 0; bi < 4; bi++) {
        const list = banded[bi];
        if (!list.length) continue;
        const centerX = bi * BAND_W + BAND_W / 2;
        const nodes = list.map((it, row) => {
          const el = it.el;
          const id = el.id;
          const nrng = rng(hash(seed + '|' + domain + '|' + id));
          const iconMeta = {};
          const iconType = drawioIcon(el, bi, domain, nrng(), map, iconMeta);
          const jitterX = (nrng() * 2 - 1) * 16;
          const jitterY = (nrng() * 2 - 1) * 10;
          if (it.techId) assigned++; else inert++;
          placedById.set(id, { domain, band: bi });
          return {
            id, domain, band: bi, source: 'drawio',
            x: Math.round(centerX + jitterX), y: Math.round(TOP + row * ROW_H + jitterY),
            iconType, iconCosmetic: !!iconMeta.cosmetic, label: el.label || id, techId: it.techId || null,
            elementRef: el.id, elemType: el.type || '', zone: it.zone || '', zoneNote: it.note || '',
            // step 12: the modelled-route inputs — the objective (★) and the user's own trust / sensitivity words
            crownJewel: crownOf ? !!(crownOf.get(el.id) && crownOf.get(el.id).crown) && el.type !== 'entity' : el.crownJewel === true,
            crownWhy: crownOf && crownOf.get(el.id) && crownOf.get(el.id).crown ? crownOf.get(el.id).why : (el.crownJewel === true ? 'flag' : null),
            trust: (el.context && typeof el.context.trust === 'string') ? el.context.trust : '',
            sensitivity: (el.context && typeof el.context.sensitivity === 'string') ? el.context.sensitivity : '',
            bandLens: { tactics: bandTactics(bi, map), zoneWords: it.zone || '', platforms: [] },
          };
        });
        bands.push({ key: 'band-' + bi, index: bi, label: map.bandMeta(bi).label, kind: 'tactic', kindNote: DRAWIO_BAND_NOTE, nodes, overflow: [] });
      }
      const unplaced = candidates.filter(c => !used.has(c.techId)).map(c => c.techId);
      const maxRows = bands.reduce((n, b) => Math.max(n, b.nodes.length), 0);
      const viewH = Math.max(TOP + BOTTOM, TOP + maxRows * ROW_H + BOTTOM);
      return {
        sub: { domain, title, preStrip: [], bands, unplaced, wires: [], viewBox: { w: VIEW_W, h: viewH } },
        counts: { elements: items.length, assigned, inert, K: candidates.length },
      };
    }

    const subs = [];
    const perDomain = {};
    if (entItems.length || !atlasItems.length) {
      const e = subEstate(ENT, systemName, entItems, entCandidates, usedEnt);
      subs.push(e.sub); perDomain[ENT] = e.counts;
    }
    if (atlasItems.length) {
      const a = subEstate(ATL, 'AI / ML components (ATLAS)', atlasItems, atlasCandidates, usedAtlas);
      subs.push(a.sub); perDomain[ATL] = a.counts;
    }

    // ---- wires: a flow becomes one wire only when both endpoints are placed band nodes of the SAME sub-estate;
    // a cross-board flow (e.g. an ai endpoint now on ATLAS) is DROPPED, never drawn cross-board (§3c / C §7) ----
    const subByDomain = {};
    for (const s of subs) subByDomain[s.domain] = s;
    let flowCount = 0;
    const crossWires = [];   // step 12: cross-board flows are never DRAWN, but the modelled route still uses them
    for (const f of Array.isArray(parsed.flows) ? parsed.flows : []) {
      if (!f) continue;
      const a = placedById.get(f.source), b = placedById.get(f.target);
      if (a && b && a.domain !== b.domain) crossWires.push({ sourceId: f.source, targetId: f.target, kind: 'flow', bidirectional: !!f.bidirectional });
      if (!a || !b || a.domain !== b.domain) continue;   // endpoint dropped, or cross-board → drop the flow
      const s = subByDomain[a.domain];
      if (!s) continue;
      s.wires.push({ sourceId: f.source, targetId: f.target, kind: 'flow', bidirectional: !!f.bidirectional });
      flowCount++;
    }

    const versions = subs.map(s => {
      const r = byDomain[s.domain];
      const version = r && r.model && r.model.meta ? r.model.meta.version : null;
      return titleFor(s.domain) + (version != null ? ' v' + version : '');
    });
    const elementCount = entItems.length + atlasItems.length;

    return {
      source: 'drawio', seed, profileKey, results: (results || []).slice(), domains: subs,
      meta: {
        versions, system: systemName, elementCount, flowCount, crossWires,
        dfdWarnings: Array.isArray(parsed.warnings) ? parsed.warnings.slice() : [],
        perDomain,
      },
    };
  }

  // ---------- step 7: the Wire Diagram graph layout (drawio only; pure + deterministic) ----------
  // Lay every PLACED BAND NODE of a sub-estate out as a FREE-FORM 2D network-graph spread in a normalized
  // coordinate space the SVG viewBox matches, so the data-flow wires (drawn between the same gx,gy) actually
  // CONNECT the node buttons and read as the prominent visual (the spread-graph look, not tight columns). Pure: a
  // function of (the sub-estate's band nodes, the band indexes, the estate seed) — the seed drives DECORATION only
  // (the scatter), exactly like the band layout. NO Math.random, so a resize/re-render from the STORED seed
  // reproduces identical positions (position-stable, no jump). The wire view gets its OWN graph coords; node.x/
  // node.y stay the band-view flow coords, untouched — §B of the step-7 brief + the spread-graph refinement.
  //   • x carries a LOOSE left→right kill-chain tendency: each band is centred in its quarter of the width, but a
  //     wide seeded x-scatter lets the bands' nodes interleave into a field (so the stage walk still reads
  //     left→right while the picture is a network graph, not columns). The walk GLOW ORDER and the a11y TAB ORDER
  //     stay kill-chain/band order regardless of x — that is enforced in the DOM emit, not here.
  //   • y spreads each band's nodes across the FULL canvas height (deterministic order: ascending elementRef /
  //     attackId / id) with a seeded y-scatter, so the nodes distribute across the whole canvas, not into rows.
  // Returns { viewBox:{w,h}, positions: Map(nodeId → {gx,gy}), cols, colW } — gx in 0..w, gy in 0..h.
  const GRAPH_W = VIEW_W;          // 1000 — one coordinate space shared by the SVG viewBox and the % node positions
  const GRAPH_COLS = 4;            // the 4 kill-chain bands = 4 horizontal zones (a tendency, not hard columns)
  const GRAPH_COL_W = GRAPH_W / GRAPH_COLS;   // 250
  const GRAPH_ROW_STEP = 92;       // nominal vertical room per node, sizes the canvas height
  const GRAPH_TOP = 76, GRAPH_BOT = 56, GRAPH_MIN_H = 300;
  const GRAPH_X_SCATTER = 0.40;    // x-jitter as a fraction of the column width — wide, for the spread-graph field
  const GRAPH_Y_SCATTER = 0.42;    // y-jitter as a fraction of a node's vertical slot

  function graphLayout(sub, seed) {
    const bands = (sub && Array.isArray(sub.bands)) ? sub.bands : [];
    const s = (typeof seed === 'number' && Number.isFinite(seed)) ? seed : 0;
    let maxN = 0;
    for (const band of bands) maxN = Math.max(maxN, (band.nodes || []).length);
    const h = Math.max(GRAPH_MIN_H, GRAPH_TOP + maxN * GRAPH_ROW_STEP + GRAPH_BOT);
    const usableH = h - GRAPH_TOP - GRAPH_BOT;
    const positions = new Map();
    const keyOf = n => String(n.elementRef || n.attackId || n.techId || n.id || '');
    for (const band of bands) {
      const bi = (typeof band.index === 'number') ? band.index : 0;
      const centerX = bi * GRAPH_COL_W + GRAPH_COL_W / 2;
      // deterministic vertical order within the band (independent of array order) — the stage walk still reads
      // DOM order (band order), so this only sets where each node SITS, never its tab position.
      const ordered = (band.nodes || []).slice().sort((a, b) =>
        idCollator.compare(keyOf(a), keyOf(b)) || idCollator.compare(String(a.id), String(b.id)));
      const n = ordered.length;
      const slot = usableH / n;   // each band spreads its nodes across the FULL height (a 2D field, not rows)
      ordered.forEach((node, i) => {
        const prng = rng(hash(s + '|gxy|' + node.id));
        const jx = (prng() * 2 - 1) * (GRAPH_COL_W * GRAPH_X_SCATTER);   // wide horizontal scatter → the spread look
        const jy = (prng() * 2 - 1) * (slot * GRAPH_Y_SCATTER);
        const baseY = GRAPH_TOP + (i + 0.5) * slot;
        // clamp into the canvas so no node escapes the viewBox (wires stay inside; buttons stay on-canvas)
        const gx = Math.max(28, Math.min(GRAPH_W - 28, centerX + jx));
        const gy = Math.max(GRAPH_TOP * 0.5, Math.min(h - GRAPH_BOT * 0.5, baseY + jy));
        positions.set(node.id, { gx: Math.round(gx), gy: Math.round(gy) });
      });
    }
    return { viewBox: { w: GRAPH_W, h: Math.round(h) }, positions, cols: GRAPH_COLS, colW: GRAPH_COL_W };
  }

  // ---------- seeded PRNG (no Math.random anywhere) ----------

  /** FNV-1a over a string -> uint32. The building block for profileKey and hashSeed. */
  function hash(str) {
    let h = 2166136261 >>> 0;
    const s = String(str);
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return h >>> 0;
  }

  /** The decoration seed for a profile and shuffle nonce: hash(profileKey | nonce) -> uint32. */
  function hashSeed(profileKey, nonce) {
    return hash(String(profileKey) + '|' + String(nonce == null ? 0 : nonce));
  }

  /** mulberry32: a small deterministic PRNG. rng(seed)() returns a float in [0, 1); same seed, same run. */
  function rng(seed) {
    let a = seed >>> 0;
    return function () {
      a = (a + 0x6D2B79F5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  global.CyberEstate = {
    DOMAIN_ORDER, SOURCES, validate, hash, hashSeed, rng,
    profileKeyFor, buildGeneratedEstate, buildDrawioEstate, graphLayout, VISIBLE_PER_BAND,
    deviceIcon, drawioIcon,   // step 8: exposed pure for the icon-classification tests
  };
})(window);
