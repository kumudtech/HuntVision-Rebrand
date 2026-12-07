/*
 * cybersim-path.js — the Cyber Simulation MODELLED ROUTE (step 12, option 1; step 15: modelled block rates). Global
 * `CyberPath`. Pure: no DOM, no fetch, no randomness — the same estate + per-step rates always give the same run.
 *
 * ARTEX's modus operandi — breach the perimeter, pivot laterally, reach the crown-jewel data — rebuilt as a MODEL in
 * the browser:
 *   • the adversary starts outside, next to the external parties you drew (ORIGINS: external entities — never
 *     "compromised"), and its first modelled step is the first element inside your boundary (an ENTRY);
 *   • it moves only along your diagram's data flows (either direction — an ASSUMPTION that a flow means network
 *     reach; your lines stay data flows, not verified attacker paths);
 *   • step 15: a checked mitigation does not guarantee a block. Each step carries a modelled BLOCK RATE p — the chance
 *     the defence stops the adversary there — from the model the user set (stepRate): None 0; Baseline c × x, where
 *     x is the share of the step technique's relevant (preventive) mitigations in place; Virtual Patching
 *     (hypothetical) v on a perimeter step, else c × x. A step the model cannot evaluate has p = 0 (a gap).
 *     CTRLEFF: c and v are the user's "Control Effectiveness" (setEffectiveness: c 0.60–0.90, default 0.80; v 0.91–0.98,
 *     default 0.95; steps of 0.01) — the ONE source of truth for both coefficients; no other module hard-codes them;
 *   • the modelled route is the data-flow route the adversary is MOST likely to get through: the highest
 *     P_reach = Π(1 − p) (a shortest path with weight −ln(1 − p) on the entered element). P_stop = 1 − P_reach.
 * Honesty (load-bearing): nothing is executed; every rate is the user's modelled assumption, labelled so (step 16: the UI
 * shows the rates in words, never the formulae — they are documented in the README) — never a measured likelihood or a test result; an element the model cannot evaluate is never reported as protection.
 * RULES are published verbatim in the UI.
 * seqcons: given opts.surface (AttackSurface — the threat model's exposure points, crown jewels, valid moves and step
 * techniques, or the same surface built from the diagram alone), planRun plans ONE exposure point's route to a crown
 * jewel (planSurface): each step is judged with ITS technique, and the max-chance search is edge-weighted
 * (AttackSurface.bestPath, cost −ln(1 − p) per step). Under None it equals the threat-model sequence for that exposure
 * point. Without a surface, the step-12–16 planner below is kept (RULES_FALLBACK).
 */
(function (global) {
  'use strict';

  // step 15: the user's block-rate model (an assumption the user set, not a measured likelihood). CTRLEFF: RATE is the
  // DEFAULTS of the two "Control Effectiveness" coefficients; the values in use are EFF (setEffectiveness), clamped to
  // RATE_RANGE and rounded to its step.
  const RATE = Object.freeze({ baseline: 0.8, vpPerimeter: 0.95 });
  const RATE_RANGE = Object.freeze({ baseline: Object.freeze([0.6, 0.9]), vpPerimeter: Object.freeze([0.91, 0.98]), step: 0.01 });
  const MAX_P = 0.999999;   // p < 1 always (−ln(1 − p) stays finite)
  let EFF = Object.freeze({ baseline: RATE.baseline, vpPerimeter: RATE.vpPerimeter });
  /** One coefficient, normalised: a finite number (or numeric string) rounded to 0.01 and clamped to its range; anything
   *  else (NaN, ±Infinity, null, an object, a non-numeric string) → the default. */
  function normEff(key, v) {
    const n = typeof v === 'number' ? v : (typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN);
    if (!isFinite(n)) return RATE[key];
    const r = RATE_RANGE[key];
    const k = Math.round(n * 100);   // integer hundredths: no float drift (0.67 stays 0.67)
    return Math.min(Math.round(r[1] * 100), Math.max(Math.round(r[0] * 100), k)) / 100;
  }
  /** A full { baseline, vpPerimeter } from a partial / untrusted object; a key left out takes `base`'s value. */
  function effFrom(o, base) {
    base = base || RATE;
    const out = {};
    for (const key of ['baseline', 'vpPerimeter']) out[key] = o && typeof o === 'object' && key in o ? normEff(key, o[key]) : base[key];
    return Object.freeze(out);
  }
  /** CTRLEFF: set the coefficients in use ({ baseline, vpPerimeter }, either may be left out — it keeps its value);
   *  returns them. Out-of-range values are clamped, values are rounded to 0.01, invalid ones fall back to the default. */
  function setEffectiveness(o) {
    if (o && typeof o === 'object') EFF = effFrom(o, EFF);
    return getEffectiveness();
  }
  /** CTRLEFF: the coefficients in use (a copy). */
  function getEffectiveness() { return { baseline: EFF.baseline, vpPerimeter: EFF.vpPerimeter }; }

  // step 12–16: the rules of the route planned without a shared surface (kept for that fallback). CTRLEFF: built for the
  // current coefficients (rulesFor) — at the defaults every rule is byte-identical to the fixed text before the control.
  function rulesFor(effIn) {
    const eff = effFrom(effIn, EFF);
    const cP = fmtPct(eff.baseline), vP = fmtPct(eff.vpPerimeter);
    // the worked example exactly: the coefficient is a whole percent, so (1 − c)⁴ is a whole number of 1e-8 — the float
    // product would fall just under 0.01% at 90% and print "< 0.01%" beside "99.99%" (CTRLEFF review)
    const miss = Math.round((1 - eff.baseline) * 100);
    const four = { pReach: Math.pow(miss, 4) / 1e8 };
    const RULES_BASE = [
      'Start: the adversary starts outside your system, next to the external parties you drew (people, partners, suppliers, other systems outside your boundary). External parties are starting points only — the model never marks them compromised and gives them no rate. The first modelled step is the first element inside your boundary.',
      'Movement: only between elements joined by a data flow in your diagram, in either direction. The model ASSUMES a data flow means network reach between the two elements — your lines are still data flows, not verified attacker paths.',
      'Each element carries ONE technique that this tool assigned from your selected adversaries’ in-scope techniques by kill-chain stage — not derived from the element’s product or configuration. The step’s rate reflects that one technique only; another technique against the same element could fare differently.',
      'Relevant mitigations of a step: the mitigations ATT&CK (or ATLAS) maps to its technique, excluding awareness-, recovery- and assessment-type ones (e.g. Audit, User Training, Vulnerability Scanning, Data Backup) — those are shown but never counted. What matters is the share of the relevant mitigations in place under the scenario (no share when none is mapped).',
      'Modelled block rate of a step — the chance the defence stops the adversary there. A mitigation in place does not guarantee a block, so the rate is the model you set: None → 0% (your marked controls are set aside); Baseline → the rate grows with the share of the step’s relevant mitigations in place, reaching ' + cP + ' when all of them are; Virtual Patching (hypothetical) → ' + vP + ' on a perimeter step, applied by the scenario whatever is in place, and the Baseline rate on every other step.',
      'Not modelled: no in-scope technique on an element, or a person inside your boundary → the model cannot evaluate it, so its block rate is 0% — a gap in the model, NOT protection.',
      'Detections do not change a rate: a detection you marked is shown as information (an alert would plausibly be raised). Response is not modelled.',
      'The modelled route: among every data-flow route from an entry to the objective (including flows to elements on your AI / ATLAS board, evaluated with their own ATLAS technique), the one the adversary is MOST likely to get through — the highest chance of reaching the objective over its steps. Ties go to fewer steps, then the lower element ids, so every run is reproducible.',
      'Cumulative, over the route’s steps: the step chances combine into the modelled chance the defence stops it at some step, and the chance it reaches the objective (together they make 100%). Example: four steps at ' + cP + ' each → the defence stops it somewhere ' + fmtStop(four.pReach) + ' of the time and it reaches the objective ' + fmtPct(four.pReach) + '.',
      'Objective: your most sensitive crown jewel (★) — data stores first, ranked by the sensitivity you gave it (Secret > Restricted > Confidential > Internal > Public), then the nearest. Without ★ elements: the most sensitive data store, then the nearest; otherwise the deepest-stage element. It stays the same across scenarios, so the runs compare like for like.',
      'Nothing is executed. The rates are the model you set — an assumption, not a measured likelihood, a test result or a prediction — and the route is an assumed path over your diagram’s data flows.',
    ];
    const RULES_FALLBACK = RULES_BASE;
    // seqcons: the rules of the route over the shared attack surface (the threat model's exposure points, crown jewels,
    // valid moves and step techniques). Words only (step 16); STRIDE-LM never appears in this tab.
    const RULES = [
      'Start: each exposure point is its own starting point — an external party you drew (user group, partner, supplier, vendor, cloud or AI service, other system, carrier network, OT source, management path, or the Internet drawn as an element) with the zone it enters (one exposure point per party and zone; a party that reaches your system only through a carrier network enters “via” it), and an exposed element nothing you drew feeds, marked “not drawn”. Internet and public-user exposure points are primary, the others secondary (the threat model gives the secondary ones whose paths converge one shared sequence). A zone named for a network or security device (an Internet firewall, a core switch) is part of your system, never a starting point. Pick one; its route runs from there. External parties are starting points only — the model never marks them compromised and gives them no rate. A person inside your boundary (e.g. privileged administrators on a management path) is not evaluated: a gap, not protection.',
      'Carrier networks: a route may cross a carrier or transit network between your sites (MPLS, WAN, SD-WAN, a VPN tunnel — never the Internet itself) once, and an exposure point whose only way in is such a network enters through it. The crossing is an ASSUMPTION; the network is an external party outside your control — not rated, not counted as a rated step, and no KEV examples.',
      'Movement: only between elements joined by a data flow in your diagram, and — with a saved threat model for this diagram — only where the threat model found, at the element being left, a threat that enables the move: posing as the external party to come in, moving on along the flow, or credentials or knowledge exposed there that open the next element (a move against the flow’s direction rests on that exposure and is flagged as an assumption). The model ASSUMES a data flow means network reach between the two elements — your lines are still data flows, not verified attacker paths.',
      'Technique per step: the technique the threat model cites for the step’s role — the way in at the entry, the move toward the next element, the action that opens it, the goal at the objective — the same technique its attack sequences cite. With no saved threat model for this diagram, each step is judged with the ONE technique this tool assigned to the element from your selected adversaries’ in-scope techniques by kill-chain stage — not derived from the element’s product or configuration. A step’s rate reflects its one technique only; another technique against the same element could fare differently.',
      RULES_BASE[3],
      RULES_BASE[4],
      'Not modelled: a technique that is not in the loaded data or the profile’s scope, an element with no in-scope technique (no saved threat model), or a person inside your boundary → the model cannot evaluate it, so its block rate is 0% — a gap in the model, NOT protection.',
      RULES_BASE[6],
      'The modelled route: among every valid route from the exposure point to the objective (including elements on your AI / ATLAS board), the one the adversary is MOST likely to get through — the highest chance of reaching the objective over its steps. Ties go to fewer steps, then fewer moves against a flow’s direction, then the lower element ids, so every run is reproducible. Under None every step’s rate is 0%, so the route is the threat-model sequence for that exposure point; under another scenario it may differ, and the panel names the threat-model sequence it differs from.',
      RULES_BASE[8],
      'Objective: the crown jewel (★) the threat model’s sequence for this exposure point ends at. Crown jewels are the elements you flagged, or whose purpose or sensitivity names restricted, classified, personal, payment, financial, health, secret or credential data — the same rule as Threat Modeling. Ranked by the sensitivity you gave it (Secret > Restricted > Confidential > Internal > Public), then the fewest steps. You can pick another objective. Without ★ elements: the most sensitive data store; otherwise the deepest-stage element.',
      'KEV examples per step: CISA Known Exploited Vulnerabilities the CTID mapping links to THE STEP’S technique — first those naming a product of the element’s kind (from its label); if none, technique-only examples marked “not product-specific”; at most 3, newest first. CISA catalogue examples — not checked against your asset, never a finding that it is vulnerable.',
      RULES_BASE[10],
    ];
    return { RULES, RULES_FALLBACK };
  }

  /**
   * Step 15: one step's modelled block rate (the user's model). o = { preset, perimeter, mIn, mRel, modelled, eff? } —
   * CTRLEFF: the coefficients in use, or o.eff ({ baseline?, vpPerimeter? }, normalised) for this one call.
   * Returns { p, x, pSource: 'none' | 'baseline' | 'vp-perimeter' | 'not-modelled' }.
   */
  function stepRate(o) {
    o = o || {};
    if (!o.modelled) return { p: 0, x: 0, pSource: 'not-modelled' };
    const mRel = Math.max(0, Number(o.mRel) || 0), mIn = Math.max(0, Math.min(mRel, Number(o.mIn) || 0));
    const x = mRel > 0 ? mIn / mRel : 0;
    // CTRLEFF: the coefficients in use (o.eff overrides them for this one call — tests)
    const eff = o.eff ? effFrom(o.eff, EFF) : EFF;
    if (o.preset === 'none') return { p: 0, x, pSource: 'none' };
    if (o.preset === 'virtual-patching' && o.perimeter) return { p: eff.vpPerimeter, x, pSource: 'vp-perimeter' };
    return { p: eff.baseline * x, x, pSource: 'baseline' };
  }
  /** Step 15: the cumulative rates over steps with rates ps: { pReach: Π(1 − p), pStop: 1 − pReach, n }. */
  function cumulative(ps) {
    let reach = 1, n = 0;
    for (const p of (ps || [])) { if (p == null || isNaN(p)) continue; reach *= (1 - Math.max(0, Math.min(MAX_P, Number(p)))); n++; }
    return { pReach: reach, pStop: 1 - reach, n };
  }
  /** A rate as a percentage, up to 2 decimals — never "0%" for a non-zero rate or "100%" for a rate below 1. */
  function fmtPct(v) {
    v = Number(v);
    if (!isFinite(v) || v <= 0) return '0%';
    if (v >= 1) return '100%';
    if (v < 0.0001) return '< 0.01%';
    if (v > 0.9999) return '> 99.99%';
    let t = (v * 100).toFixed(2);
    if (t === '0.00') return '< 0.01%';
    if (t === '100.00') return '> 99.99%';
    t = t.replace(/\.?0+$/, '');
    return t + '%';
  }
  /** P_stop as a percentage, from P_reach: a P_reach above 0 never shows P_stop as "100%" (1 − a tiny P_reach rounds to
   *  1 in floating point). */
  function fmtStop(pReach) {
    pReach = Number(pReach);
    if (!(pReach < 1)) return '0%';
    if (pReach > 0 && 1 - pReach > 0.9999) return '> 99.99%';
    return fmtPct(1 - pReach);
  }
  /** A rate as a decimal (up to 8 places) — never "0" for a non-zero rate or "1" for a rate below 1. */
  function fmtDec(v, places) {
    v = Number(v);
    const k = places || 8;
    if (!isFinite(v) || v <= 0) return '0';
    if (v >= 1) return '1';
    let t = v.toFixed(k).replace(/0+$/, '').replace(/\.$/, '');
    if (t === '0') return '< 0.' + '0'.repeat(k - 1) + '1';
    if (t === '1') return '> 0.' + '9'.repeat(k);
    return t;
  }
  /** "1 − (0.2 × 0.2 × 0.2 × 0.2) = 0.9984" — the cumulative formula with the step factors (1 − pᵢ). Step 16: kept for
   *  the tests and the README only — the app never displays it. */
  function formulaText(ps) {
    const list = (ps || []).filter(p => p != null && !isNaN(p));
    const c = cumulative(list);
    if (!list.length) return 'no evaluated step — P_stop = 0';
    const factors = list.length <= 12 ? list.map(p => fmtDec(1 - p, 4)).join(' × ') : 'Π(1 − pᵢ) over ' + list.length + ' steps';
    const stop = c.pReach > 0 && c.pStop >= 1 ? '> 0.99999999' : fmtDec(c.pStop);
    return 'P_stop = 1 − (' + factors + ') = ' + stop + ' · P_reach = ' + fmtDec(c.pReach);
  }
  /** Step 15 addendum: "(1 − 0.8)(1 − 0.64)" — the factors (1 − pᵢ), each pᵢ rounded for display (up to 4 places).
   *  Step 16: kept for the tests only — the app never displays it. */
  function factorsText(ps) {
    const list = (ps || []).filter(p => p != null && !isNaN(p));
    if (!list.length) return '';
    if (list.length > 12) return 'Π(1 − pᵢ) over ' + list.length + ' steps';
    return list.map(p => { p = Math.max(0, Math.min(MAX_P, Number(p))); const t = fmtDec(p, 4); return '(1 − ' + (/^[<>]/.test(t) ? fmtDec(p, 8) : t) + ')'; }).join('');
  }
  /**
   * Step 16: the Security Analyst's running line at step k of n (without the "[Σ]" tag) — ONLY the threat actor's chance
   * of still succeeding (no block rate, no "stopped" chance, no formula). o = { k, n, label?, result:
   * 'origin'|'not-modelled'|'attempt', midway?, ps } — ps = the rates of the evaluated steps up to and including this one
   * (an origin adds none; a not-modelled step adds 0, so the value carries over). The value is P_reach(k) = Π_{i≤k}(1 − pᵢ),
   * formatted as the panel formats its "chance it reaches …" value.
   */
  function runningLine(o) {
    o = o || {};
    const ps = (o.ps || []).filter(p => p != null && !isNaN(p));
    const note = o.result === 'origin' ? ' (' + (o.midway ? 'external party' : 'starting point') + ' — not rated)'
      : o.result === 'not-modelled' ? ' (not modelled — a gap, counted as no block)' : '';
    return (o.label || 'step ' + o.k + '/' + o.n) + ' · chance the threat actor is still succeeding: ' + fmtPct(cumulative(ps).pReach) + note;
  }
  /**
   * Step 16: the Security Analyst's concluding line at the Outcome step (without the "[=]" tag) — the threat actor's
   * estimated chance of success only. o = { endLabel, ps, scenario, ofTotal? } — ps = every evaluated step's rate.
   */
  function successLine(o) {
    o = o || {};
    const ps = (o.ps || []).filter(p => p != null && !isNaN(p));
    const n = ps.length;
    return 'estimated chance the threat actor succeeds at its objective (' + (o.endLabel || 'the objective') + '): ' + fmtPct(cumulative(ps).pReach)
      + ' — under ' + (o.scenario || 'the active scenario') + ', over ' + (n ? n + (o.ofTotal && o.ofTotal !== n ? ' rated step' + (n === 1 ? '' : 's') + ' of ' + o.ofTotal : ' step' + (n === 1 ? '' : 's')) : 'no rated step')
      + '; a modelled estimate you set, not a measured likelihood; nothing is executed';
  }
  /** The p band for colour + the forced-colors glyph: gap (0) · low (0, 0.5) · mid [0.5, 0.9) · high ≥ 0.9. */
  function rateBand(p) {
    p = Number(p) || 0;
    if (p <= 0) return 'gap';
    if (p < 0.5) return 'low';
    if (p < 0.9) return 'mid';
    return 'high';
  }
  const BAND_GLYPH = { gap: '○', low: '△', mid: '▲', high: '●' };
  const BAND_WORDS = { gap: 'no modelled block (a gap)', low: 'low modelled block rate', mid: 'medium modelled block rate', high: 'high modelled block rate' };

  const collator = new Intl.Collator(undefined, { numeric: true });
  const byId = (a, b) => collator.compare(String(a), String(b));

  // whole words; 'non-public' / 'non-external' are not external
  const EXTERNAL_WORDS = /(?<![a-z])(?<!\bnon-)(external|internet|untrusted|semi-trusted|third[- ]part(y|ies)|public|partners?|suppliers?|vendors?|dmz|perimeter|outside)\b/i;
  const INSIDER_WORDS = /\b(insiders?|trusted internal|employees?|staff|administrators?|admins?)\b/i;
  const ENTRY_ZONE = /(?<![a-z])(?<!\bnon-)(dmz|internet|perimeter|public|external)\b/i;
  // tokens, most severe first; negated forms ('unrestricted', 'unclassified', 'non-public') never count
  const SENSITIVITY = [['top secret', 6], ['secret', 5], ['restricted', 4], ['confidential', 3], ['internal', 2], ['public', 1]];

  /** All placed band nodes of a sub-estate, keyed by id (string). */
  function nodesOf(sub) {
    const m = new Map();
    for (const band of (sub && Array.isArray(sub.bands) ? sub.bands : [])) {
      for (const n of (band.nodes || [])) if (n && n.id != null) m.set(String(n.id), n);
    }
    return m;
  }

  /** Undirected adjacency from the data-flow wires, plus each wire's direction (for "against the flow" notes). */
  function graphOf(sub, nodes) {
    const adj = new Map(), dir = new Map();   // dir: 'a>b' → true when a flow runs a→b (or is bidirectional)
    for (const id of nodes.keys()) adj.set(id, new Set());
    for (const w of (sub && Array.isArray(sub.wires) ? sub.wires : [])) {
      const a = String(w.sourceId), b = String(w.targetId);
      if (a === b || !adj.has(a) || !adj.has(b)) continue;
      adj.get(a).add(b); adj.get(b).add(a);
      dir.set(a + '>' + b, true);
      if (w.bidirectional) dir.set(b + '>' + a, true);
    }
    const out = new Map();
    for (const [id, set] of adj) out.set(id, [...set].sort(byId));
    return { adj: out, withFlow: (a, b) => dir.has(a + '>' + b) };
  }

  const textOf = n => [n.zone, n.trust, n.label].filter(Boolean).join(' ');
  /** An external party you drew (a starting point, never "compromised"). */
  function isOrigin(n) {
    return n.elemType === 'entity' && !INSIDER_WORDS.test(String(n.trust || '') + ' ' + String(n.label || ''))
      && (n.domain === 'atlas' || (n.band === 0) || EXTERNAL_WORDS.test(textOf(n)));   // ATLAS bands are technique-derived
  }
  /** A person / party inside your boundary (e.g. administrators): not a network hop the model evaluates. */
  function isInsider(n) { return n.elemType === 'entity' && !isOrigin(n); }
  /** An exposure point's kind that is a party inside your boundary (the management path, an internal user group). */
  function insiderKind(kind) { return kind === 'management' || kind === 'internal'; }

  function sensitivityTier(n) {
    const s = String(n.sensitivity || '').toLowerCase();
    let best = 0;
    for (const [w, v] of SENSITIVITY) {
      // only real negations are excluded ('non-public', 'unrestricted', 'unclassified'); 'Top-Secret' / 'Highly-Confidential' count
      if (new RegExp('(?<![a-z])(?<!\\bnon-)' + w.replace(' ', '[\\s-]+') + '\\b').test(s)) best = Math.max(best, v);
    }
    return best;
  }

  function bfs(sources, adj, canEnter, canExpand) {
    const dist = new Map(), parent = new Map(), q = [];
    for (const s of sources) if (!dist.has(s) && canEnter(s)) { dist.set(s, 0); parent.set(s, null); q.push(s); }
    for (let i = 0; i < q.length; i++) {
      const u = q[i];
      if (!canExpand(u)) continue;
      for (const v of adj.get(u)) {
        if (dist.has(v) || !canEnter(v)) continue;
        dist.set(v, dist.get(u) + 1); parent.set(v, u); q.push(v);
      }
    }
    return { dist, parent, pathTo: id => { const p = []; for (let c = id; c != null; c = parent.get(c)) p.unshift(c); return p; } };
  }

  /**
   * The roles of a board's elements (independent of any scenario): origins (external parties), entries (first
   * elements inside the boundary), and the RANKED objective candidates. Same for every scenario (like-for-like).
   */
  function rolesOf(sub) {
    const nodes = nodesOf(sub);
    const { adj, withFlow } = graphOf(sub, nodes);
    const origins = [...nodes.values()].filter(isOrigin).map(n => String(n.id)).sort(byId);
    const originSet = new Set(origins);
    const entry = new Map();   // entry id → origin id it is reached from (null = "from outside" by zone)
    // step 13 review: the PERIMETER (where Virtual Patching applies) is the entries next to an external party you drew
    // or whose trust ZONE reads as a perimeter zone — NOT an element that is an entry only because its band came from a
    // label word ('Public Holiday Calendar Job' in an Internal zone). The route's own entry set is unchanged.
    const perimeter = new Set();
    for (const o of origins) for (const v of adj.get(o)) {
      const n = nodes.get(v);
      if (originSet.has(v) || isInsider(n)) continue;
      const cur = entry.get(v);
      // prefer an origin whose data flow runs INTO the entry, then the lower id (no spurious "against the flow")
      if (cur === undefined || (withFlow(o, v) && !withFlow(cur, v))) entry.set(v, o);
      perimeter.add(v);
    }
    for (const n of nodes.values()) {
      const id = String(n.id);
      if (originSet.has(id) || isInsider(n) || n.elemType === 'entity') continue;
      const zoneEntry = ENTRY_ZONE.test(String(n.zone || ''));
      if (zoneEntry) perimeter.add(id);
      if (entry.has(id)) continue;
      if ((n.band === 0 && n.domain !== 'atlas') || zoneEntry) entry.set(id, null);
    }
    const entries = [...entry.keys()].sort(byId);
    // a person inside the boundary next to an external party (e.g. a phished administrator) — not a modelled hop, but
    // a route can start there: a GAP entry (used only to find routes the model cannot evaluate, never as protection)
    const gapEntry = new Map();
    for (const o of origins) for (const v of adj.get(o)) {
      const n = nodes.get(v);
      if (originSet.has(v) || !isInsider(n)) continue;
      const cur = gapEntry.get(v);
      if (cur === undefined || (withFlow(o, v) && !withFlow(cur, v))) gapEntry.set(v, o);   // prefer a flow INTO the insider
    }
    for (const n of nodes.values()) if (isInsider(n) && ENTRY_ZONE.test(String(n.zone || '')) && !gapEntry.has(String(n.id))) gapEntry.set(String(n.id), null);
    const gapEntries = [...gapEntry.keys()].sort(byId);
    // objective candidates: ranked once per board, ignoring controls
    const dEntry = bfs(entries, adj, id => !originSet.has(id), () => true).dist;
    const all = [...nodes.values()].filter(n => !originSet.has(String(n.id)) && n.elemType !== 'entity');
    let kind = 'crown-jewel';
    let cands = all.filter(n => n.crownJewel === true);
    if (!cands.length) { kind = 'data-store'; cands = all.filter(n => n.elemType === 'datastore'); }
    if (!cands.length) {
      kind = 'deepest-stage';
      const maxBand = all.reduce((m, n) => Math.max(m, typeof n.band === 'number' ? n.band : -1), -1);
      cands = all.filter(n => n.band === maxBand && maxBand > 0);
    }
    const reach = id => dEntry.has(id) ? dEntry.get(id) : Infinity;
    const objectives = cands.map(n => ({ id: String(n.id), kind, store: n.elemType === 'datastore', tier: sensitivityTier(n), dist: reach(String(n.id)) }))
      .sort((a, b) => (b.store - a.store) || (b.tier - a.tier) || ((a.dist === b.dist) ? 0 : (a.dist < b.dist ? -1 : 1)) || byId(a.id, b.id));
    return { nodes, adj, withFlow, origins, originSet, entries, entryFrom: entry, gapEntries, gapEntryFrom: gapEntry, objectives,
      perimeter: [...perimeter].sort(byId) };
  }

  /**
   * Plan one run under one scenario (step 15: the most-likely-to-get-through route under modelled block rates).
   *   sub         a sub-estate { bands[{nodes}], wires[] }
   *   verdictOf   node → { result: 'attempt'|'not-modelled', p, x, mIn, mRel, pSource, detectionInPlace, ...details }
   *               (p is the step's modelled block rate; a not-modelled step has p = 0 whatever it says)
   *   opts        { objectiveId? } — the objective (default: the top-ranked candidate)
   * Returns { supported, reason?, origins, entries, objective, objectives, hops[{id, role, result, via, againstFlow,
   *   verdict, p, x, mIn, mRel, pSource, detectionInPlace}], outcome{kind, atId, objectiveId, length, steps, pStop,
   *   pReach, reason?}, pStop, pReach, blockedIds (always [] — no step is a guaranteed block), notModelledIds, alertIds,
   *   verdicts(Map) }.
   * outcome.kind: 'modelled' | 'no-route'. The origin hop (a starting point) has p = null and is not a step.
   */
  function planRun(sub, verdictOf, opts) {
    // seqcons: over the shared attack surface (exposure point → crown jewel, valid moves, the step techniques)
    if (opts && opts.surface && AS() && typeof AS().bestPath === 'function') return planSurface(sub, verdictOf, opts);
    const base = { supported: false, origins: [], entries: [], objective: null, objectives: [], hops: [], outcome: null,
      pStop: 0, pReach: 1, blockedIds: [], notModelledIds: [], alertIds: [], verdicts: new Map() };
    const wires = sub && Array.isArray(sub.wires) ? sub.wires : [];
    const R = rolesOf(sub);
    if (!R.nodes.size) return Object.assign(base, { reason: 'empty' });
    if (!wires.length) return Object.assign(base, { reason: 'no-flows' });
    const run = Object.assign(base, { supported: true, origins: R.origins, entries: R.entries, objectives: R.objectives });
    const want = opts && opts.objectiveId != null ? String(opts.objectiveId) : null;
    run.objective = R.objectives.find(o => o.id === want) || R.objectives[0] || null;

    // the verdict + modelled rate of every element (origins + insiders are fixed roles)
    const NM = why => ({ result: 'not-modelled', why, p: 0, x: 0, mIn: 0, mRel: 0, pSource: 'not-modelled', detectionInPlace: false });
    const V = new Map();
    for (const [id, n] of R.nodes) {
      if (R.originSet.has(id)) { V.set(id, { result: 'origin', p: null }); continue; }
      if (isInsider(n)) { V.set(id, NM('insider')); continue; }
      const given = verdictOf(n) || {};
      // a verdict with a rate (or an explicit non-'not-modelled' result) is an evaluated ATTEMPT; anything else is a gap
      const evaluated = given.result ? given.result !== 'not-modelled' : typeof given.p === 'number';
      const v = Object.assign(NM('no-technique'), given);
      v.result = evaluated ? 'attempt' : 'not-modelled';
      // p < 1 always; a step the model cannot evaluate is a gap (p = 0), never protection
      v.p = v.result === 'not-modelled' ? 0 : Math.max(0, Math.min(MAX_P, Number(v.p) || 0));
      if (v.result === 'not-modelled') v.pSource = 'not-modelled';
      V.set(id, v);
    }
    run.verdicts = V;
    const res = id => V.get(id).result;
    const noRoute = reason => { run.outcome = { kind: 'no-route', reason, atId: null, objectiveId: run.objective ? run.objective.id : null, length: 0, steps: 0, pStop: 0, pReach: 1 }; return run; };
    if (!R.entries.length && !R.gapEntries.length) return noRoute('no-entry');
    if (!run.objective) return noRoute('no-objective');
    const goal = run.objective.id;
    const dGoal = bfs([goal], R.adj, id => !R.originSet.has(id), () => true).dist;   // topology only
    if (!R.entries.concat(R.gapEntries).some(e => dGoal.has(e))) return noRoute('no-path');

    const isEntry = id => R.entries.indexOf(id) !== -1;
    const notOrigin = id => !R.originSet.has(id);
    // a person inside the boundary next to an external party is a gap ENTRY (p = 0) — a route may start there
    const allStarts = R.entries.concat(R.gapEntries.filter(g => R.entries.indexOf(g) === -1));
    const best = maxReachPath(allStarts.filter(notOrigin), R.adj, id => V.get(id).p, notOrigin, id => id !== goal, goal);
    if (!best) return noRoute('no-path');
    const pathIds = best.path;

    // prefix the external party the route starts from (a starting point only)
    const first = pathIds[0];
    const origin = first == null ? null : (R.entryFrom.has(first) ? R.entryFrom.get(first) : (R.gapEntryFrom.has(first) ? R.gapEntryFrom.get(first) : null));
    const ids = (origin ? [origin] : []).concat(pathIds);
    run.hops = ids.map((id, i) => {
      const via = i === 0 ? null : ids[i - 1];
      const v = V.get(id);
      const role = R.originSet.has(id) ? 'origin' : (id === goal ? 'objective' : (isEntry(id) && (i === 0 || R.originSet.has(via)) ? 'entry' : 'pivot'));
      return { id, role, result: res(id), via, againstFlow: via != null && !R.withFlow(via, id), verdict: v,
        p: role === 'origin' ? null : v.p, x: role === 'origin' ? null : (v.x || 0), mIn: v.mIn || 0, mRel: v.mRel || 0,
        pSource: role === 'origin' ? null : v.pSource, detectionInPlace: !!v.detectionInPlace };
    });
    const c = cumulative(pathIds.map(id => V.get(id).p));
    run.pStop = c.pStop; run.pReach = c.pReach;
    run.notModelledIds = pathIds.filter(id => res(id) === 'not-modelled');
    run.alertIds = pathIds.filter(id => V.get(id).detectionInPlace).sort(byId);
    run.outcome = { kind: 'modelled', atId: goal, objectiveId: goal, length: pathIds.length, steps: pathIds.length, pStop: c.pStop, pReach: c.pReach };
    return run;
  }

  /**
   * Step 15: the path from any source to `goal` with the highest Π(1 − p) — Dijkstra with weight −ln(1 − p) on the
   * ENTERED element (the source's own rate included). Labels compare by cost (equal within 1e-12), then fewer
   * elements, then the element ids in order (collator) — deterministic. canEnter(id) gates every element; canExpand(id)
   * says whether a route may continue past it (the objective never expands). Returns { path, cost, steps } | null.
   */
  function maxReachPath(sources, adj, pOf, canEnter, canExpand, goal) {
    const EPS = 1e-12;
    const w = id => -Math.log1p(-Math.max(0, Math.min(MAX_P, Number(pOf(id)) || 0)));
    const cmpPath = (a, b) => {
      const n = Math.min(a.length, b.length);
      for (let i = 0; i < n; i++) { const c = byId(a[i], b[i]); if (c) return c; }
      return a.length - b.length;
    };
    const cmp = (a, b) => (Math.abs(a.cost - b.cost) > EPS ? a.cost - b.cost : 0) || (a.steps - b.steps) || cmpPath(a.path, b.path);
    const label = new Map(), done = new Set();
    for (const s of sources) {
      if (!canEnter(s) || !adj.has(s)) continue;
      const l = { cost: w(s), steps: 1, path: [s] };
      if (!label.has(s) || cmp(l, label.get(s)) < 0) label.set(s, l);
    }
    for (;;) {
      let u = null, lu = null;
      for (const [id, l] of label) if (!done.has(id) && (lu === null || cmp(l, lu) < 0)) { u = id; lu = l; }
      if (u === null) return null;
      done.add(u);
      if (u === goal) return lu;
      if (!canExpand(u)) continue;
      for (const v of adj.get(u)) {
        if (done.has(v) || !canEnter(v)) continue;
        const l = { cost: lu.cost + w(v), steps: lu.steps + 1, path: lu.path.concat([v]) };
        if (!label.has(v) || cmp(l, label.get(v)) < 0) label.set(v, l);
      }
    }
  }

  // ---------- seqcons: the route over the SHARED attack surface (AttackSurface — the threat model's own surface) ----------
  const AS = () => global.AttackSurface;
  // Why a route cannot start at an exposure point (or why the threat model drew no sequence from it), in this tab's own
  // words — keyed by the surface's words-free whyCode, so no STRIDE-LM category name reaches the Cyber Simulation. A
  // surface saved before the codes existed: its own sentence when it names no STRIDE-LM category, else a plain one.
  const WHY_WORDS = {
    'only-outbound': 'no data flow comes into the system from it: the system only sends data to it',
    'no-flow': 'no data flow joins it to the system',
    'no-threat-at-entry': 'the threat model raised no threat at the elements it sends to',
    'no-hop-in': 'no valid move leads from it into the system',
    'no-way-in': 'the threat model found no way in at the elements it sends to',
    'no-crown-jewel': 'the diagram has no crown jewel to end at',
    'no-crown-reach': 'no crown jewel is reachable from it over valid moves',
    'carrier-twice': 'no crown jewel is reachable from it without crossing the same carrier network again (a route crosses a carrier network at most once)',
    'no-onward-move': 'no move onward from its entry (the threat model found no way on from there)',
    'over-cap': 'over the threat model’s cap of 12 sequences',
    'unreached': 'no exposure point reaches it over valid moves',
    'outside': 'it is drawn outside the system',
    'no-threat': 'the threat model raised no threat at it',
  };
  const STRIDE_WORDS = /\b(spoofing|tampering|repudiation|information disclosure|denial of service|elevation of privilege|lateral movement|stride(-lm)?)\b/i;
  function whyWords(code, raw) {
    if (code && WHY_WORDS[code]) return WHY_WORDS[code];
    if (raw && !STRIDE_WORDS.test(String(raw))) return String(raw).replace(/\bhops?\b/g, m => (m === 'hop' ? 'move' : 'moves'));
    return raw ? 'the threat model drew no route from it' : null;
  }
  const surfaceInfo = new WeakMap();   // surface → { reach: Map originId → Map target → route (no cost), points }
  /**
   * The exposure points of a surface with what a route can do from each: { id, label, kind, element, implied, why,
   * reach: Map target → { path, steps, against } (cost-free, every element the objective list holds) }. why = null when
   * a route can start there; else why not, in words (the threat model's own reasons).
   */
  function surfacePoints(surface, objectiveIds) {
    let c = surfaceInfo.get(surface);
    const key = objectiveIds.join('|');
    if (c && c.key === key) return c.points;
    const A = AS();
    // the threat model's own reason a point starts no sequence (e.g. only back through the carrier it came through);
    // with no saved threat model, the same selection worked out here once, only when a point reaches nothing
    let unc = surface.uncovered && Array.isArray(surface.uncovered.exposurePoints) ? surface.uncovered.exposurePoints : null;
    const uncCode = id => {
      if (!unc) { try { unc = A.sequences(surface).uncovered.exposurePoints; } catch (_) { unc = []; } }
      const u = unc.find(x => x && x.id === id);
      return u && u.whyCode === 'carrier-twice' ? u.whyCode : null;
    };
    const points = (surface.exposurePoints || []).map(p => {
      const reach = p.why ? new Map() : A.routes(surface, p.id, { targets: objectiveIds });
      let why = p.why ? whyWords(p.whyCode, p.why) : null;
      if (!why && !reach.size && uncCode(p.id)) why = WHY_WORDS['carrier-twice'];
      if (!why && !reach.size) {
        const out = new Set((surface.hops || []).map(h => h.from));
        const leaves = (p.sources || []).some(s => out.has(s));
        why = !objectiveIds.length ? 'the diagram has no crown jewel, data store or deeper-stage element to end at'
          : leaves ? 'no crown jewel is reachable from it over valid moves'
          : 'no valid move leaves its entry (the threat model found no way on from there)';
      }
      return { id: p.id, label: p.label, kind: p.kind, network: !!p.network, tier: p.tier || null, element: p.element || null, implied: !!p.implied, step: !!p.step,
        sources: (p.sources || []).slice(), entries: (p.entries || []).slice(), entryZone: p.entryZone || null, entryLabel: p.entryLabel || '',
        via: p.via || null, why, reach };
    });
    surfaceInfo.set(surface, { key, points });
    return points;
  }
  /** The objective candidates over a surface: the crown jewels (★, most sensitive first), then the other data stores;
   *  without a crown jewel, the data stores; without either, the deepest-stage elements (the step-12 fallbacks). */
  function surfaceObjectives(surface, nodes) {
    const tierOf = id => { const n = nodes.get(id); return n ? sensitivityTier(n) : 0; };
    const ent = new Set(surface.entities || []);
    const inSystem = [...nodes.values()].filter(n => n.elemType !== 'entity' && !ent.has(String(n.id)) && surface.stepTech && surface.stepTech[String(n.id)]);
    const cj = (surface.crownJewels || []).filter(x => x.target && nodes.has(String(x.id)))
      .map(x => ({ id: String(x.id), kind: 'crown-jewel', store: (nodes.get(String(x.id)) || {}).elemType === 'datastore', tier: x.tier || 0, why: x.why || null }));
    const cjIds = new Set(cj.map(x => x.id));
    const stores = inSystem.filter(n => n.elemType === 'datastore' && !cjIds.has(String(n.id)))
      .map(n => ({ id: String(n.id), kind: 'data-store', store: true, tier: tierOf(String(n.id)), why: null }))
      .sort((a, b) => b.tier - a.tier || byId(a.id, b.id));
    if (cj.length || stores.length) return cj.concat(stores);
    const maxBand = inSystem.reduce((m, n) => Math.max(m, typeof n.band === 'number' ? n.band : -1), -1);
    return inSystem.filter(n => n.band === maxBand && maxBand > 0)
      .map(n => ({ id: String(n.id), kind: 'deepest-stage', store: false, tier: tierOf(String(n.id)), why: null })).sort((a, b) => byId(a.id, b.id));
  }
  /**
   * Plan one run over the shared attack surface (seqcons). The route starts at ONE exposure point (opts.originId; default
   * the first one a route can start at) and ends at the objective (opts.objectiveId; default opts.defaultObjective(originId)
   * — the crown jewel the threat model's sequence for that exposure point ends at — else that exposure point's best crown
   * jewel: most sensitive, then the fewest steps, then id). Each step is judged with ITS technique (AttackSurface.walkOf:
   * the entry's way in, the move toward the next element, the action, the goal), and the route is the one with the
   * highest chance of getting through: AttackSurface.bestPath with cost −ln(1 − p) per step (edge-weighted — the technique,
   * hence p, depends on the step's role and on the next element). Under None every p is 0 and the route IS the
   * threat-model sequence for that exposure point.
   *   sub        the merged board { bands[{nodes}], wires[] }
   *   verdictOf  node → verdict for the element's ASSIGNED technique (a step with no technique — no saved threat model)
   *   opts       { surface, originId?, objectiveId?, defaultObjective?(originId) → id, techVerdict(node, attackId) → verdict }
   * Returns the planRun shape plus { source: 'surface', surface, origin (the exposure point), points, walk }; each hop
   * carries `step` (the surface step: technique, cves, observed, role, name, goal, weakness).
   */
  function planSurface(sub, verdictOf, opts) {
    const A = AS();
    const S = opts.surface;
    const base = { supported: false, source: 'surface', surface: S, origins: [], entries: [], objective: null, objectives: [], hops: [], outcome: null,
      pStop: 0, pReach: 1, blockedIds: [], notModelledIds: [], alertIds: [], verdicts: new Map(), points: [], origin: null, walk: null };
    const nodes = nodesOf(sub);
    if (!nodes.size) return Object.assign(base, { reason: 'empty' });
    if (!(sub && Array.isArray(sub.wires) && sub.wires.length)) return Object.assign(base, { reason: 'no-flows' });
    const objectives = surfaceObjectives(S, nodes);
    const points = surfacePoints(S, objectives.map(o => o.id));
    const run = Object.assign(base, { supported: true, objectives, points, origins: points.map(p => p.id) });
    const want = opts.originId != null ? String(opts.originId) : null;
    const origin = points.find(p => p.id === want && !p.why) || points.find(p => !p.why) || null;
    run.origin = origin;
    const noRoute = reason => { run.outcome = { kind: 'no-route', reason, atId: null, objectiveId: run.objective ? run.objective.id : null, length: 0, steps: 0, pStop: 0, pReach: 1 }; return run; };
    if (!points.length) return noRoute('no-entry');
    if (!objectives.length) return noRoute('no-objective');
    if (!origin) return noRoute('no-path');
    run.entries = origin.sources.slice();
    const reachable = id => origin.reach.has(id);
    let defId = opts.defaultObjective ? opts.defaultObjective(origin.id) : null;
    if (defId == null || !reachable(String(defId))) {
      const order = objectives.filter(o => reachable(o.id));
      const cj = order.filter(o => o.kind === 'crown-jewel');
      const pool = cj.length ? cj : order;
      pool.sort((a, b) => b.tier - a.tier || origin.reach.get(a.id).steps - origin.reach.get(b.id).steps || byId(a.id, b.id));
      defId = pool.length ? pool[0].id : null;
    }
    run.defaultObjectiveId = defId != null ? String(defId) : null;
    const pick = opts.objectiveId != null ? String(opts.objectiveId) : null;
    run.objective = objectives.find(o => o.id === pick) || objectives.find(o => o.id === run.defaultObjectiveId) || null;
    if (!run.objective) return noRoute('no-objective');
    if (!reachable(run.objective.id)) return noRoute('no-path');

    // each step's verdict (memoised by element + technique): an external party is a starting point (no rate); a person
    // inside your boundary is not modelled (p 0 — a gap); a step with no technique is judged with the element's own
    const vcache = new Map();
    const NM = why => ({ result: 'not-modelled', why, p: 0, x: 0, mIn: 0, mRel: 0, pSource: 'not-modelled', detectionInPlace: false });
    const verdictAt = (id, technique) => {
      const key = id + '|' + (technique || '');
      if (vcache.has(key)) return vcache.get(key);
      const n = nodes.get(String(id));
      let v;
      if (!n) v = NM('missing');
      else if (n.elemType === 'entity') v = isOrigin(n) ? { result: 'origin', p: null } : NM('insider');
      else {
        const given = (technique && opts.techVerdict ? opts.techVerdict(n, technique) : verdictOf(n)) || {};
        const evaluated = given.result ? given.result !== 'not-modelled' : typeof given.p === 'number';
        v = Object.assign(NM(technique ? 'tm' : 'no-technique'), given);
        v.result = evaluated ? 'attempt' : 'not-modelled';
        v.p = v.result === 'not-modelled' ? 0 : Math.max(0, Math.min(MAX_P, Number(v.p) || 0));
        if (v.result === 'not-modelled') v.pSource = 'not-modelled';
      }
      vcache.set(key, v);
      return v;
    };
    // a carrier / transit network crossed on the way: an external party outside your control — no rate, not a rated step
    const TRANSIT_V = { result: 'origin', why: 'transit', transit: true, p: null, x: 0, mIn: 0, mRel: 0, pSource: null, detectionInPlace: false };
    const cost = step => {
      // the origin (an external party — an entity, or the Internet drawn as an element) and a carrier network: no rate
      if (step.role === 'transit' || step.role === 'origin') return 0;
      const v = verdictAt(step.element, step.technique);
      return v.result === 'origin' ? 0 : -Math.log1p(-Math.max(0, Math.min(MAX_P, Number(v.p) || 0)));
    };
    const best = A.bestPath(S, origin.id, run.objective.id, { cost });
    if (!best) return noRoute('no-path');
    const walk = A.walkOf(S, origin.id, best.path);
    if (!walk) return noRoute('no-path');
    run.walk = walk;
    run.hops = walk.map((w, i) => {
      const id = String(w.element);
      const transit = w.role === 'transit';
      // the origin step: an external party (the Internet drawn as an element, or an entity outside your boundary) is a
      // starting point with no rate; a drawn person inside your boundary (privileged administrators on a management path)
      // is not modelled — a gap, rated 0 and counted, as the threat-model sequence replay treats it
      // external or insider by the shared surface's point kind (management / internal: inside your boundary), the
      // reading the threat model and the picker use; the word reading only when the point carries no kind
      const n = nodes.get(id);
      const external = !n || n.elemType !== 'entity' || (origin.kind ? !insiderKind(origin.kind) : isOrigin(n));
      const v = transit ? Object.assign({}, TRANSIT_V)
        : w.role === 'origin' && external ? { result: 'origin', p: null, x: 0, mIn: 0, mRel: 0, pSource: null, detectionInPlace: false }
        // a party the point's kind puts inside your boundary: not modelled, whatever its words say (verdictAt reads words)
        : w.role === 'origin' && n && n.elemType === 'entity' && origin.kind && insiderKind(origin.kind) ? NM('insider')
        : verdictAt(id, w.technique);
      const isO = v.result === 'origin';
      const role = isO ? 'origin' : w.role === 'objective' ? 'objective' : (w.role === 'origin' || w.role === 'entry') ? 'entry' : 'pivot';
      return { id, role, stepRole: w.role, transit, result: v.result, via: i ? String(walk[i - 1].element) : null, againstFlow: !!w.against,
        // along a data flow whose direction wasn't drawn (a line without arrowheads, not yet confirmed): an assumption
        ...(w.assumedDir ? { assumedDir: true } : {}), verdict: v,
        p: isO ? null : v.p, x: isO ? null : (v.x || 0), mIn: v.mIn || 0, mRel: v.mRel || 0, pSource: isO ? null : v.pSource,
        detectionInPlace: !!v.detectionInPlace,
        step: { element: id, technique: w.technique || null, cves: Array.isArray(w.cves) ? w.cves.slice() : [], observed: !!w.observed, role: w.role,
          name: w.name || null, goal: w.goal || null, weakness: w.weakness || '' } };
    });
    run.verdicts = new Map(run.hops.map(h => [h.id, h.verdict]));
    const rated = run.hops.filter(h => h.role !== 'origin');
    const c = cumulative(rated.map(h => h.p));
    run.pStop = c.pStop; run.pReach = c.pReach;
    run.notModelledIds = rated.filter(h => h.result === 'not-modelled').map(h => h.id);
    run.alertIds = rated.filter(h => h.detectionInPlace).map(h => h.id).sort(byId);
    run.outcome = { kind: 'modelled', atId: run.objective.id, objectiveId: run.objective.id, length: rated.length, steps: rated.length, pStop: c.pStop, pReach: c.pReach };
    return run;
  }

  /** The same board under several scenarios (like-for-like). */
  function compare(sub, presets, verdictFor, opts) {
    return presets.map(preset => ({ preset, run: planRun(sub, n => verdictFor(n, preset), opts) }));
  }

  /**
   * How the scenario words "in place": None sets the user's marks aside; Virtual Patching's words depend on whether it
   * actually added a control THERE (step 13 review — it is perimeter-only and may map none of a technique's
   * mitigations). ctx (optional):
   *   { added: true }                       a control in place here is scenario-added → "including controls … adds"
   *   { added: false, offPerimeter, where } the scenario adds none here → say so (never credit it)
   *   no ctx                                 neutral: "in place under the hypothetical scenario" (credits nobody)
   */
  function placeWords(preset, ctx) {
    if (preset === 'none') return 'in place under the None scenario (it sets aside the controls you marked)';
    if (preset === 'virtual-patching') {
      if (ctx && ctx.added === true) return 'in place (including controls the hypothetical scenario adds)';
      if (ctx && ctx.added === false) {
        return 'in place' + (ctx.offPerimeter
          ? ' (Virtual Patching applies at the perimeter only, so the hypothetical scenario adds nothing ' + (ctx.where || 'here') + ')'
          : ' (the hypothetical scenario adds none of the mapped mitigations ' + (ctx.where || 'here') + ')');
      }
      return 'in place under the hypothetical scenario';
    }
    return 'marked in place';
  }
  /** A step's rate in words (step 16: words only, never the formula; never a measured likelihood). */
  function rateWords(step) {
    if (!step) return '';
    const mIn = step.mIn || 0, mRel = step.mRel || 0;
    switch (step.pSource) {
      case 'not-modelled': return 'not modelled — block rate 0% (a gap in the model, not protection)';
      case 'none': return 'None scenario — block rate 0% (your marked controls are set aside)';
      case 'vp-perimeter': return 'Virtual Patching (hypothetical) — block rate ' + fmtPct(EFF.vpPerimeter) + ' on a perimeter step, applied by the scenario at the perimeter';
      default:
        return mRel ? mIn + ' of ' + mRel + ' relevant mitigation' + (mRel === 1 ? '' : 's') + ' in place — modelled block rate ' + fmtPct(step.p != null ? step.p : EFF.baseline * (mIn / mRel))
          : 'block rate 0% (no blocking mitigation mapped to this technique)';
    }
  }
  /** One-line plain-English outcome (step 15: the cumulative modelled rates). labelOf(id) → element label. */
  function outcomeText(run, labelOf) {
    const L = id => (labelOf && id != null ? labelOf(id) : id) || '—';
    if (!run || !run.supported) {
      return run && run.reason === 'empty' ? 'No modelled route — this board has no elements.'
        : 'No modelled route — this board has no data flows to move along (upload a diagram with data flows, or use the example).';
    }
    const o = run.outcome || {};
    if (o.kind === 'modelled') {
      const n = o.steps || 0;
      return 'Most likely route to ' + L(o.objectiveId) + ' (' + n + ' step' + (n === 1 ? '' : 's') + '): modelled chance the defence stops it somewhere '
        + fmtStop(o.pReach) + ' · chance it reaches ' + L(o.objectiveId) + ' ' + fmtPct(o.pReach) + ' (the model you set, not a measured likelihood).';
    }
    return o.reason === 'no-entry' ? 'No modelled route — no element in your diagram connects to an external party or sits at the perimeter.'
      : o.reason === 'no-objective' ? 'No modelled route — no crown jewel, data store or deeper-stage element on this board.'
      : 'No route in your diagram from an entry to ' + L(o.objectiveId) + ' — your data flows may be incomplete; this is not evidence it is unreachable.';
  }

  /** CTRLEFF: on a view without the Control Effectiveness control (the generated estate), a rate it names comes with where
   *  it is set — only when it is not the default (the default is the documented model, and the texts stay as before). */
  const EFF_POINTER = 'your Control Effectiveness setting; change or reset it on an uploaded architecture';
  function effPointer(k) {
    const e = EFF;
    if (k) return e[k] === RATE[k] ? '' : EFF_POINTER;
    return e.baseline === RATE.baseline && e.vpPerimeter === RATE.vpPerimeter ? '' : EFF_POINTER;
  }

  /** CTRLEFF: the coefficients in words — "Baseline 80% · Virtual Patching (hypothetical) 95%". */
  function effectivenessWords(effIn) {
    const e = effIn ? effFrom(effIn, EFF) : EFF;
    return 'Baseline ' + fmtPct(e.baseline) + ' · Virtual Patching (hypothetical) ' + fmtPct(e.vpPerimeter);
  }

  global.CyberPath = {
    // CTRLEFF: the rules follow the coefficients in use (getters: every read is current)
    get RULES() { return rulesFor(EFF).RULES; },
    get RULES_FALLBACK() { return rulesFor(EFF).RULES_FALLBACK; },
    rulesFor, RATE, RATE_RANGE, setEffectiveness, getEffectiveness, effectivenessWords, effPointer, EFF_POINTER, planRun, planSurface, surfaceObjectives, whyWords, compare, outcomeText, placeWords, rolesOf, isOrigin, isInsider, insiderKind, sensitivityTier,
    stepRate, cumulative, fmtPct, fmtStop, fmtDec, formulaText, factorsText, runningLine, successLine, rateBand, rateWords, BAND_GLYPH, BAND_WORDS,
    _internals: { nodesOf, graphOf, bfs, maxReachPath, surfacePoints } };
})(typeof window !== 'undefined' ? window : this);
