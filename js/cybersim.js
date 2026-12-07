/*
 * cybersim.js — the Cyber Simulation tab controller and render (phase A shell).
 *
 * Global `CyberSim`. Owns the page: loads the profile (CyberLoad.load), handles empty states, builds the
 * generated estate (CyberEstate.buildGeneratedEstate), renders the SVG-underlay + HTML-button boards, wires the
 * posture strip / Refresh Architecture / Play walk, and re-reads on live Hunt Planning edits.
 *
 * Phase C honesty: per-node colour, the detail panel, the HUD and the summary table are driven by CyberMap's real
 * per-node verdict (nodeCoverage) under the active preset lens — one coverage model, the same binary M/D coverage
 * the Hunt Planning matrix/spider use, surfaced through the pure SimEngine.techniqueStatus so the shared t.status
 * is never mutated. Coverage vocabulary, never attack-outcome; the grey `unmapped` state intercepts a technique
 * ATT&CK maps no control to; the HUD reconciles with (does not equal) the matrix by the unmapped pulled out of gap
 * + the pre-attack chips. No wires are drawn (generated mode emits none). The walk draws no line between nodes and
 * is static under reduced-motion.
 */
(function (global) {
  'use strict';

  const E = global.CyberEstate, M = global.CyberMap, L = global.CyberLoad;
  const TM = global.TMParse, DC = global.DfdCheck;
  const EXAMPLE = 'examples/sovereign-ai-architecture.drawio';
  const FLOW_NOTE = 'your data flows (tm-parse), not attacker-reachable paths';

  // ---------- tiny DOM helper (same shape as simulator.js) ----------
  const $ = sel => document.querySelector(sel);
  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    if (props) for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue;
      if (k === 'class') n.className = v;
      else if (k === 'text') n.textContent = v;
      else if (k === 'html') n.innerHTML = v;
      else if (k === 'on') for (const [ev, fn] of Object.entries(v)) n.addEventListener(ev, fn);
      else if (k === 'data') Object.assign(n.dataset, v);
      else if (k === 'checked' || k === 'disabled' || k === 'hidden' || k === 'value') n[k] = v;
      else n.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat()) if (kid != null && kid !== false) n.append(kid instanceof Node ? kid : String(kid));
    return n;
  }

  const prefersReducedMotion = () => {
    try { return matchMedia('(prefers-reduced-motion: reduce)').matches; } catch (_) { return false; }
  };

  // ---------- controller state ----------
  const state = {
    loaded: null,        // last CyberLoad.load() result
    estate: null,        // the built estate (generated or drawio)
    source: 'generated', // 'generated' | 'drawio' — which branch rebuildEstate takes
    view: 'bands',       // 'bands' | 'wires' — the board layout (DRAWIO ONLY; generated is always 'bands')
    parsed: null,        // the TMParse model of the uploaded architecture (drawio mode only)
    resultByDomain: null,
    inPlace: { mitigations: new Set(), detections: new Set() },   // the user's real posture (preset lenses subset it)
    profileKey: 0,
    shuffleNonce: 0,
    preset: (M && M.DEFAULT_PRESET) || 'baseline',
    walk: { active: false, order: [], index: 0, visited: new Map(), mode: 'route', modeChosen: false, seqId: null, tm: null },   // step 9: the user-stepped walk (no timed auto-advance); step 12: mode 'route' | 'tour'; step 14: 'tmseq' (seqId = the picked TM sequence, tm = the run a walk started on)
    tm: { status: 'loading', run: null, seqs: [], error: '' },   // step 14: the user's saved Threat Modeling run (read-only)
    routeObjective: null, // step 12: the objective the user picked (null = the default: the threat model's crown jewel for the exposure point)
    routeOrigin: null,    // seqcons: the exposure point the route starts at (null = the first one a route can start at)
    panelReturn: null,   // control to refocus when the detail panel closes
  };

  // ---------- coverage helpers (per-node verdict under the ACTIVE preset; one coverage model, CyberMap) ----------
  const COV_BUCKETS = ['covered', 'mitigated', 'detected', 'gap', 'unmapped'];

  function techFor(node) {
    const r = state.resultByDomain && state.resultByDomain[node.domain];
    return r ? r.techniques.get(node.techId) : null;
  }
  function tacticsFor(node) {
    const t = techFor(node);
    return t && t.tech && Array.isArray(t.tech.tactics) ? t.tech.tactics : [];
  }
  /** The active (switched-on) domains — the estate's boards, so a forced scenario layer keys every active domain. */
  function activeDomains() {
    if (state.estate && Array.isArray(state.estate.domains)) return state.estate.domains.map(s => s.domain);
    if (state.loaded && Array.isArray(state.loaded.domains)) return state.loaded.domains;
    return [];
  }
  /** The verdict for a node under the active scenario + the user's real posture (domains thread the forced layer). */
  function covFor(node) {
    return M.nodeCoverage(node, state.resultByDomain && state.resultByDomain[node.domain], state.preset, state.inPlace, activeDomains(), scopeOf(node));
  }
  /** The ATT&CK M-ids of a node's mapped mitigations (resolved from the engine's mitigation-object ids). */
  function nodeMitAttackIds(node) {
    const r = state.resultByDomain && state.resultByDomain[node.domain];
    const t = techFor(node);
    if (!t || !Array.isArray(t.mitigations)) return [];
    const mitMap = r && r.mitigations;
    return t.mitigations.map(id => {
      const e = mitMap && mitMap.get ? mitMap.get(id) : null;
      return (e && e.obj && e.obj.attackId) || id;   // hand-built fixtures key t.mitigations by the M-id directly
    });
  }
  /** Aggregate a list of nodes into the five coverage buckets under the active preset (unmapped pulled from gap). */
  function coverageCounts(nodes) {
    const c = { covered: 0, mitigated: 0, detected: 0, gap: 0, unmapped: 0, inert: 0, total: 0 };
    for (const n of nodes) {
      const cov = covFor(n);
      c.total++;
      if (cov.state in c) c[cov.state]++;
    }
    return c;
  }
  const countWords = c => COV_BUCKETS.map(k => c[k] + ' ' + k).join(', ');
  /** Every placed band node (nodes + overflow) of a sub-estate; chips are counted separately (pre-attack). */
  function bandNodesOf(sub) {
    const out = [];
    for (const band of sub.bands) for (const n of band.nodes.concat(band.overflow)) out.push(n);
    return out;
  }
  /**
   * A coverage-worded hint from the engine's own priority order (r.mitPriority / r.detPriority, computed under the
   * user's REAL posture): the highest-priority mapped control not yet marked in place that would mark this technique
   * as mitigated / detected. Coverage vocabulary only — never "would block the attacker". null when nothing applies.
   */
  function priorityHint(node, cov) {
    const r = state.resultByDomain && state.resultByDomain[node.domain];
    const t = techFor(node);
    if (!r || !t || cov.state === 'unmapped' || cov.state === 'inert') return null;
    const pick = (ids, priority, kind) => {
      let best = null;
      for (const id of ids || []) {
        const p = priority && priority.get(id);
        if (!p || p.rank == null) continue;   // null rank == already in place, or adds nothing
        if (!best || p.rank < best.rank) best = { id, rank: p.rank, kind };
      }
      return best;
    };
    const m = cov.mInPlace === 0 ? pick(t.mitigations, r.mitPriority, 'mitigated') : null;
    const x = cov.xInPlace === 0 ? pick(t.detections, r.detPriority, 'detected') : null;
    const best = [m, x].filter(Boolean).sort((a, b) => a.rank - b.rank)[0];
    if (!best) return null;
    const ctrl = r.model && r.model.byId ? r.model.byId.get(best.id) : null;
    const ctrlId = (ctrl && ctrl.attackId) || best.id;
    return 'Marking ' + ctrlId + ' would mark this technique as ' + best.kind
      + ' in your coverage model (priority rank ' + best.rank + ') — it does not change whether an attack succeeds.';
  }

  // ---------- build ----------
  function rebuildEstate() {
    const loaded = state.loaded;
    if (!loaded || !loaded.results) { state.estate = null; return; }
    state.profileKey = E.profileKeyFor({
      selection: loaded.selection, domains: loaded.domains, platforms: loaded.opts.platforms,
    });
    const seed = E.hashSeed(state.profileKey, state.shuffleNonce);
    const titleFor = d => (L && L.domainTitle ? L.domainTitle(d) : d);
    if (state.source === 'drawio' && state.parsed) {
      // drawio branch: the user's REAL elements, each with a deterministically-assigned in-scope technique (or
      // inert). Same (estate, resultsByDomain) hand-off; nodeCoverage keys off node.techId + node.domain, which
      // drawio nodes carry — so phase C's colouring / presets / KEV / live re-colour all work identically.
      state.estate = E.buildDrawioEstate(state.parsed, loaded.results, { profileKey: state.profileKey, seed, titleFor });
    } else {
      state.estate = E.buildGeneratedEstate(loaded.results, { profileKey: state.profileKey, seed, titleFor });
    }
    state.resultByDomain = {};
    for (const r of loaded.results) state.resultByDomain[r.domain] = r;
    markPerimeter(state.estate);
  }

  /** Step 13: Virtual Patching applies at the PERIMETER only. Every placed node (band nodes + overflow) gets a boolean
   *  `perimeter`, fixed per estate (never per scenario). Step 13 review: an uploaded diagram's perimeter is an element
   *  next to an external party you drew, or whose trust ZONE is a DMZ / internet / perimeter / public / external zone
   *  (CyberPath.rolesOf → perimeter over the merged graph) — a label word alone ('Public Holiday Calendar Job' in an
   *  Internal zone) never makes an element perimeter, although the route model may still start there (its entry set is
   *  unchanged). A generated estate has no topology, so its perimeter is band 0 (the initial-foothold band). External
   *  parties are never perimeter (outside your control); pre-attack chips are off your estate (scopeOf → preAttack).
   *  The words for this definition are CyberMap.perimeterDefinition(source), used by the banner, tooltips and HUD. */
  const preAttackChips = new WeakSet();
  function markPerimeter(estate) {
    if (!estate) return;
    const all = [];
    for (const sub of estate.domains) for (const band of sub.bands) for (const n of band.nodes.concat(band.overflow || [])) all.push(n);
    for (const sub of estate.domains) for (const chip of (sub.preStrip || [])) { chip.perimeter = false; preAttackChips.add(chip); }
    let isPer;
    if (estate.source === 'drawio' && P() && P().rolesOf) {
      const wires = estate.domains.flatMap(s => s.wires || []).concat((estate.meta && estate.meta.crossWires) || []);
      const roles = P().rolesOf({ domain: 'merged', bands: estate.domains.flatMap(s => s.bands), wires });
      const per = new Set(roles.perimeter || []);
      isPer = n => per.has(String(n.id));
    } else {
      isPer = n => n.band === 0 && n.elemType !== 'entity';
    }
    for (const n of all) n.perimeter = !!isPer(n);
  }
  /** The scope a forced scenario layer applies to on this node (Virtual Patching is perimeter-only; a pre-attack chip
   *  is off-estate attacker activity, never "an element not on the perimeter"). */
  const scopeOf = node => ({ perimeter: !!(node && node.perimeter), preAttack: !!(node && preAttackChips.has(node)) });

  // ---------- render ----------
  function boardsAllVisibleNodes() {
    // band-order node buttons across boards (pre-attack chips then band 0..3, visible only), for the walk
    const out = [];
    if (!state.estate) return out;
    for (const sub of state.estate.domains) {
      for (const chip of sub.preStrip) out.push(chip.id);
      for (const band of sub.bands) for (const node of band.nodes) out.push(node.id);
    }
    return out;
  }

  function nodeButton(node, { chip = false } = {}) {
    const cov = covFor(node);
    const label = node.label || node.techId || '';
    const shortId = label.split(' · ')[0] || label;
    // coverage in WORDS + fraction + self-attestation (never colour alone) + the ◆ direct-use clause
    let aria = label + ' — ' + cov.inWords;
    if (cov.selfAttest) aria += ' — ' + cov.selfAttest;
    aria += '.';
    if (cov.direct) aria += ' ◆ directly used by a selected adversary.';
    const btn = el('button', {
      class: 'cs-node' + (chip ? ' cs-chip' : ''), type: 'button', 'aria-label': aria, title: label,
      data: { node: node.id, tech: node.techId || '', cov: cov.state },
      on: { click: () => openPanel(node, btn) },
    },
      el('span', { class: 'cs-glow', 'aria-hidden': 'true' }),
      // ABSOLUTE url: a relative url() inside a custom property resolves against the stylesheet that USES it
      // (css/app.css), which made every icon request /css/assets/… and 404. Resolve against the document instead.
      el('span', { class: 'cs-ico', 'aria-hidden': 'true',
        style: "--cs-mask:url('" + new URL('assets/sim-icons/' + node.iconType + '.svg', document.baseURI).href + "')" }),
      el('span', { class: 'cs-glyph', 'aria-hidden': 'true', text: cov.glyph }),
      el('span', { class: 'cs-nlabel', text: shortId }),
      cov.direct ? el('span', { class: 'cs-direct', 'aria-hidden': 'true', title: 'Directly used by a selected adversary' }, '◆') : null,
    );
    return btn;
  }

  function renderBoard(sub, bi) {
    const drawio = state.estate.source === 'drawio';
    const versionText = drawio ? sub.title : ((state.estate.meta.versions && state.estate.meta.versions[bi]) || sub.title);
    const board = el('section', { class: 'cs-board', 'aria-label': sub.title });
    board.append(el('h2', { class: 'cs-board-h' }, versionText));

    const r = state.resultByDomain[sub.domain];
    const cc = coverageCounts(bandNodesOf(sub));
    const presetLabel = (M.PRESETS.find(p => p.id === state.preset) || {}).label || state.preset;

    if (drawio) {
      // PER-ELEMENT HUD (PHASE-B §6): coverage across the user's diagrammed elements, NOT the whole technique
      // repertoire — it must not read as "my whole posture". An inert element is excluded from the coverage tallies
      // but counted in elementCount. The second line is the honest "M of K in-scope techniques land on an element".
      const pd = (state.estate.meta.perDomain && state.estate.meta.perDomain[sub.domain]) || { elements: cc.total, assigned: 0, inert: cc.inert, K: r && r.techniques ? r.techniques.size : 0 };
      const covered = cc.total - cc.inert;   // elements carrying a technique (the coverage-tallied ones)
      board.append(el('p', { class: 'cs-hud' },
        'Coverage across your ' + pd.elements + ' diagrammed element' + (pd.elements === 1 ? '' : 's')
        + ' under “' + presetLabel + '”: ' + countWords(cc)
        + (cc.inert ? ' (' + cc.inert + ' inert — no in-scope technique fits)' : '') + '.'));
      board.append(el('p', { class: 'cs-hud cs-hud-note' },
        pd.assigned + ' of ' + pd.K + ' in-scope technique' + (pd.K === 1 ? '' : 's')
        + ' land' + (pd.assigned === 1 ? 's' : '') + ' on an element; the rest are not shown on this board. '
        + 'The bands are a tactic grouping, not your network topology, and the lines are your data flows (tm-parse), '
        + 'not attacker-reachable paths. No exploit is run, and the colours are coverage, not a likelihood of success.'));
    } else {
      // GENERATED HUD: per-node coverage under the active preset; reconciles with (does not equal) the War
      // Room matrix by exactly the unmapped pulled out of gap + the pre-attack chips (PHASE-C §12).
      const chips = sub.preStrip.length;
      board.append(el('p', { class: 'cs-hud' },
        cc.total + ' estate technique' + (cc.total === 1 ? '' : 's') + ' under “' + presetLabel + '”: ' + countWords(cc) + '.'));
      if (r && r.techniques) {
        const matrixTotal = r.techniques.size;
        board.append(el('p', { class: 'cs-hud cs-hud-note' },
          'Reconciles with the Hunt Planning matrix (' + matrixTotal + ' technique' + (matrixTotal === 1 ? '' : 's')
          + '): add the ' + chips + ' pre-attack chip' + (chips === 1 ? '' : 's')
          + '; the ' + cc.unmapped + ' grey “unmapped” ' + (cc.unmapped === 1 ? 'node is a technique' : 'nodes are techniques')
          + ' ATT&CK maps no control to, pulled out of the matrix’s gap count. No exploit is run, and the colours are coverage, not a likelihood of success.'));
      }
    }

    // pre-attack strip (chips, off-estate, tab order first)
    if (sub.preStrip.length) {
      const strip = el('section', { class: 'cs-prestrip', 'aria-label': sub.title + ' pre-attack techniques (reconnaissance / resource development)' });
      strip.append(el('h3', { class: 'cs-prestrip-h' }, 'Pre-attack (' + sub.preStrip.length + ') — off-estate, before initial access'));
      const chips = el('div', { class: 'cs-chips' });
      for (const chip of sub.preStrip) chips.append(nodeButton(chip, { chip: true }));
      strip.append(chips);
      board.append(strip);
    }

    if (drawio && state.view === 'wires') {
      // WIRE DIAGRAM (step 7, drawio only): a network-graph canvas — the SAME focusable node buttons, absolutely
      // positioned at their deterministic graph x,y over a prominent static data-flow wire layer, so the wires
      // actually connect the nodes. Tab order = DOM order = kill-chain/band order (buttons emitted in band order
      // regardless of visual x,y). Hidden below ~560px (the summary table is the narrow fallback), like .cs-canvas.
      renderWireCanvas(board, sub);
    } else {
      // the canvas: an aria-hidden SVG decoration underlay + the band columns of HTML buttons
      const canvas = el('div', { class: 'cs-canvas' });
      const vb = sub.viewBox || { w: 1000, h: 600 };
      const svg = decorationUnderlay(sub, vb);
      canvas.append(svg);
      const cols = el('div', { class: 'cs-cols' });
      for (const band of sub.bands) cols.append(renderBand(sub, band));
      canvas.append(cols);
      board.append(canvas);
      if (drawio && (sub.wires || []).length) {
        board.append(el('p', { class: 'cs-flowcap' },
          'Lines are ' + FLOW_NOTE + '.'));
      }
    }
    return board;
  }

  // ---------- step 7: the Wire Diagram canvas (drawio only) ----------
  // Build the graph canvas for one sub-estate: an aria-hidden SVG wire layer (the diagram's DATA flows, drawn
  // static between the nodes' deterministic graph positions — NEVER an attacker path, NEVER an animated traversal)
  // + the real focusable node buttons positioned absolutely at the same graph x,y (as % of the canvas, so it
  // scales and a resize needs no re-layout). A faint band axis keeps the kill-chain stage meaning visible.
  function renderWireCanvas(board, sub) {
    const layout = E.graphLayout(sub, state.estate.seed);
    const vb = layout.viewBox;
    const canvas = el('div', { class: 'cs-wirecanvas' });
    canvas.style.setProperty('--cs-wire-ar', (vb.w / vb.h).toFixed(4));   // keep the SVG/button space square-ish

    // faint per-band axis labels (0→3) along the x-axis — the stages still read left→right, a tactic grouping
    const axis = el('div', { class: 'cs-waxis', 'aria-hidden': 'true' });
    for (let bi = 0; bi < 4; bi++) {
      const bm = (M.bandMeta ? M.bandMeta(bi) : null) || { label: 'Stage ' + bi };
      axis.append(el('span', { class: 'cs-waxis-col', style: 'left:' + ((bi + 0.5) / 4 * 100) + '%' },
        el('span', { class: 'cs-waxis-i' }, String(bi)),
        el('span', { class: 'cs-waxis-l' }, bm.label)));
    }
    canvas.append(axis);

    canvas.append(wireLayer(sub, layout));

    // the node buttons, EMITTED IN BAND ORDER (DOM order = tab order = kill-chain order), positioned absolutely
    const nodeLayer = el('div', { class: 'cs-wnodes' });
    for (const band of sub.bands) {
      for (const node of band.nodes) {
        const pos = layout.positions.get(node.id);
        if (!pos) continue;
        const btn = nodeButton(node);
        btn.classList.add('cs-wnode');
        // ARTEX-style network node: the device ICON is the node — a circular tile (icon + coverage ring + the
        // glyph as a small corner badge, the forced-colors carrier) with the label UNDERNEATH, not a rectangle.
        // The tile is centred on the graph point, so the data-flow wires meet the icon. Same button, same
        // aria-label / tab order / glyph — only the visual arrangement changes.
        const tile = el('span', { class: 'cs-wtile' });
        ['.cs-glow', '.cs-ico', '.cs-glyph', '.cs-direct'].forEach(sel => { const part = btn.querySelector(sel); if (part) tile.append(part); });
        btn.prepend(tile);
        // fixed precision so the % string is stable (deterministic across re-renders; avoids float-noise strings)
        btn.style.left = (pos.gx / vb.w * 100).toFixed(4) + '%';
        btn.style.top = (pos.gy / vb.h * 100).toFixed(4) + '%';
        nodeLayer.append(btn);
      }
    }
    canvas.append(nodeLayer);
    routeDecorate(canvas, sub, layout);   // step 12: the modelled route over the wires (route mode only)
    board.append(canvas);

    // the fixed honesty caption — the wires are DATA flows, never attacker-reachable paths
    const rk = state.resultByDomain && state.resultByDomain[sub.domain];
    const kevSt = rk && rk.mappingStatus ? rk.mappingStatus.kev : null;
    const kevNote = kevSt === 'ok'
      ? ' As you step, red KEV tags show CISA Known Exploited Vulnerabilities in products of each element’s kind (from the CTID KEV mapping) — catalogue examples, not checked against your asset and not a finding that it is vulnerable.'
      : (kevSt === 'not-pulled' ? ' Pull the CISA KEV mapping on the Threat Library page to see KEV CVEs around the nodes as you step.' : '');
    const runHere = activeRun();
    const routeHere = !!(runHere && runHere.hops.some(h => h.via && layout.positions.has(h.id) && layout.positions.has(h.via)));
    board.append(el('p', { class: 'cs-flowcap' }, routeHere && runHere.source === 'tmseq'
      ? 'Lines are your data flows. The highlighted path replays attack sequence ' + runHere.seq.id + ' of your Threat Modeling run, step for step — an assumed path from the threat model, not a verified attack path or a prediction; badges show each step’s modelled block rate (○ 0% a gap, △ under 50%, ▲ 50–89%, ● 90% or more), ★ its last step; a dash-dot segment joins two steps with no drawn data flow between them. The rates are the model you set (a step’s chance of being stopped grows with the share of its relevant mitigations in place; Virtual Patching, hypothetical: ' + vpPct() + ' on perimeter steps) — an assumption, not a measured likelihood. No exploit is run.' + kevNote
      : routeHere
      ? 'Lines are your data flows. The highlighted route is an ASSUMED route along them (the model treats a flow as network reach) — the route most likely to get through under the rates you set, not a verified attack path or a prediction; ⇢ starting point (external party), badges show each step’s modelled block rate (○ 0% a gap, △ under 50%, ▲ 50–89%, ● 90% or more), ★ objective. The rates are the model you set (a step’s chance of being stopped grows with the share of its relevant mitigations in place; Virtual Patching, hypothetical: ' + vpPct() + ' on perimeter steps) — an assumption, not a measured likelihood. No exploit is run.' + kevNote
      : 'Lines are ' + FLOW_NOTE + '. The nodes highlight in kill-chain stage order as you step the walk — a stage progression, '
      + 'not a path through your data flows. No exploit is run, and the colours are coverage, not a likelihood of success.' + kevNote));
  }

  // The aria-hidden SVG wire layer: one prominent static line per data-flow wire, between the two nodes' graph
  // positions (so the wires CONNECT the drawn nodes). The fixed honesty string rides each line's <title> + the
  // visible caption; forced-colors falls back to CanvasText. The nodes stay the real focusable buttons.
  function wireLayer(sub, layout) {
    const NS = 'http://www.w3.org/2000/svg';
    const vb = layout.viewBox;
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('class', 'cs-wirelayer');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('viewBox', '0 0 ' + vb.w + ' ' + vb.h);
    svg.setAttribute('preserveAspectRatio', 'none');
    for (const w of (sub.wires || [])) {
      const a = layout.positions.get(w.sourceId), b = layout.positions.get(w.targetId);
      if (!a || !b) continue;   // validate() already guarantees both ends are drawn band nodes of this sub-estate
      const ln = document.createElementNS(NS, 'line');
      ln.setAttribute('x1', a.gx); ln.setAttribute('y1', a.gy);
      ln.setAttribute('x2', b.gx); ln.setAttribute('y2', b.gy);
      ln.setAttribute('class', 'cs-wire' + (w.bidirectional ? ' cs-wire-bi' : ''));
      ln.setAttribute('data-source', w.sourceId); ln.setAttribute('data-target', w.targetId);
      const t = document.createElementNS(NS, 'title'); t.textContent = FLOW_NOTE; ln.appendChild(t);
      svg.appendChild(ln);
    }
    return svg;
  }

  function decorationUnderlay(sub, vb) {
    // non-relational decoration: a faint baseline rule per populated band + band separators (generated + drawio).
    // DRAWIO only additionally draws the diagram's DATA flows as wires between the two nodes' seeded positions —
    // aria-hidden decoration, titled with the fixed honesty string; the nodes stay the real focusable buttons.
    // Generated mode emits NO wires (sub.wires is empty), so this draws none there.
    const NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg');   // must be NS-created to render as SVG
    svg.setAttribute('class', 'cs-underlay');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('viewBox', '0 0 ' + vb.w + ' ' + vb.h);
    svg.setAttribute('preserveAspectRatio', 'none');
    const line = (x1, y1, x2, y2, cls, title) => {
      const p = document.createElementNS(NS, 'line');
      p.setAttribute('x1', x1); p.setAttribute('y1', y1); p.setAttribute('x2', x2); p.setAttribute('y2', y2);
      p.setAttribute('class', cls);
      if (title) { const t = document.createElementNS(NS, 'title'); t.textContent = title; p.appendChild(t); }
      return p;
    };
    const bandW = vb.w / 4;
    for (const band of sub.bands) {
      const cx = band.index * bandW + bandW / 2;
      svg.appendChild(line(cx, 56, cx, vb.h - 24, 'cs-baseline'));   // faint baseline rule for the band
    }
    for (let i = 1; i < 4; i++) svg.appendChild(line(i * bandW, 40, i * bandW, vb.h - 16, 'cs-sep'));   // band separators

    // drawio data-flow wires (none in generated mode)
    const wires = sub.wires || [];
    if (wires.length) {
      const pos = new Map();
      for (const band of sub.bands) for (const n of band.nodes) pos.set(n.id, n);
      for (const w of wires) {
        const a = pos.get(w.sourceId), b = pos.get(w.targetId);
        if (!a || !b) continue;   // belt-and-braces: validate() already guarantees both ends are drawn band nodes
        svg.appendChild(line(a.x, a.y, b.x, b.y, 'cs-wire' + (w.bidirectional ? ' cs-wire-bi' : ''), FLOW_NOTE));
      }
    }
    return svg;
  }

  function renderBand(sub, band) {
    const headId = 'cs-' + sub.domain + '-' + band.key;
    const allNodes = band.nodes.concat(band.overflow);
    const c = coverageCounts(allNodes);
    const section = el('section', { class: 'cs-band', 'aria-labelledby': headId });
    section.append(el('h3', { id: headId, class: 'cs-band-h' },
      band.label + ' — ' + allNodes.length + ' technique' + (allNodes.length === 1 ? '' : 's')
      + ': ' + countWords(c)));
    section.append(el('p', { class: 'cs-kindnote' }, band.kindNote || 'kill-chain stage — illustrative, not a network tier'));

    const nodesWrap = el('div', { class: 'cs-nodes' });
    for (const node of band.nodes) nodesWrap.append(nodeButton(node));
    section.append(nodesWrap);

    if (band.overflow.length) {
      const oc = coverageCounts(band.overflow);
      const det = el('details', { class: 'cs-overflow' });
      det.append(el('summary', {}, '+' + band.overflow.length + ' more techniques in this stage'));
      det.append(el('p', { class: 'cs-overflow-note' },
        'These ' + band.overflow.length + ' are collapsed to keep the board readable — ' + countWords(oc) + '.'));
      const more = el('div', { class: 'cs-nodes cs-nodes-overflow' });
      for (const node of band.overflow) more.append(nodeButton(node));
      det.append(more);
      section.append(det);
    }
    return section;
  }

  /** The assigned technique's label for a node (drawio element rows): 'T1190 · Exploit…', or the inert note. */
  function techLabelFor(node) {
    const t = techFor(node);
    if (!t || !t.tech) return 'inert — no in-scope technique on this element';
    const tech = t.tech;
    return (tech.attackId ? tech.attackId + ' · ' : '') + (tech.name || tech.attackId || tech.id);
  }

  // ---------- the summary table (canonical SR surface + narrow-view fallback) ----------
  function renderTable() {
    const drawio = state.estate.source === 'drawio';
    const wrap = el('div', { class: 'cs-table-wrap' });
    wrap.append(el('h2', { id: 'cs-table-h' }, 'Coverage table'));
    const presetLabel = (M.PRESETS.find(p => p.id === state.preset) || {}).label || state.preset;
    wrap.append(el('p', { class: 'cs-table-note' }, drawio
      ? ('Each of your diagrammed elements, with the in-scope technique assigned to it (or inert), the element’s real '
        + 'trust zone from your diagram, and the coverage under the “' + presetLabel + '” lens. The band is a tactic '
        + 'grouping, not your topology; coverage is whether a control you marked in the Hunt Planning mitigates or detects '
        + 'the technique — not an attack outcome. CVE mapping is a CTID fact, not a vulnerability claim.')
      : ('Every placed technique, by board and kill-chain stage, coloured under the “' + presetLabel + '” lens. '
        + 'Coverage is whether a control you marked in the Hunt Planning mitigates or detects the technique — not an '
        + 'attack outcome. CVE mapping is a CTID fact, not a vulnerability claim.')));
    const table = el('table', { class: 'cs-table', 'aria-labelledby': 'cs-table-h' });
    table.append(el('thead', {}, drawio
      ? el('tr', {},
        el('th', { scope: 'col' }, 'Element'),
        el('th', { scope: 'col' }, 'Technique'),
        el('th', { scope: 'col' }, 'Zone'),
        el('th', { scope: 'col' }, 'Coverage'),
        el('th', { scope: 'col' }, 'CVE mapping'))
      : el('tr', {},
        el('th', { scope: 'col' }, 'Board'),
        el('th', { scope: 'col' }, 'Stage'),
        el('th', { scope: 'col' }, 'Technique'),
        el('th', { scope: 'col' }, 'Tactics'),
        el('th', { scope: 'col' }, 'Coverage'),
        el('th', { scope: 'col' }, 'CVE mapping'))));
    const tbody = el('tbody');
    for (const sub of state.estate.domains) {
      const rows = [];
      for (const chip of sub.preStrip) rows.push({ node: chip, stage: 'Pre-attack' });
      for (const band of sub.bands) for (const node of band.nodes.concat(band.overflow)) rows.push({ node, stage: band.label });
      for (const { node, stage } of rows) {
        const cov = covFor(node);
        const covText = cov.glyph + ' ' + cov.inWords + (cov.selfAttest ? ' — ' + cov.selfAttest : '')
          + (cov.direct ? ' ◆ directly used by a selected adversary' : '');
        const cveText = cov.kev ? cov.kev.text : (cov.kevAbsent || '—');
        tbody.append(drawio
          ? el('tr', { data: { node: node.id, cov: cov.state } },
            el('td', {}, node.label || node.elementRef || node.id),
            el('td', {}, techLabelFor(node)),
            el('td', {}, node.zone || '—'),
            el('td', {}, covText),
            el('td', {}, cveText))
          : el('tr', { data: { node: node.id, cov: cov.state } },
            el('td', {}, sub.title),
            el('td', {}, stage),
            el('td', {}, node.label || node.techId),
            el('td', {}, tacticsFor(node).join(', ') || '—'),
            el('td', {}, covText),
            el('td', {}, cveText)));
      }
    }
    table.append(tbody);
    wrap.append(table);
    return wrap;
  }

  // ---------- scenario strip (None · Baseline · Virtual Patching; step 15 removed Defense in Depth) ----------
  function renderScenarioStrip() {
    const strip = el('div', { class: 'cs-posture', role: 'group', 'aria-label': 'Scenario ladder: None → Baseline → Virtual Patching — None sets aside your marked controls, Baseline is what you marked in the Hunt Planning, and the hypothetical Virtual Patching scenario forcibly adds named ATT&CK mitigations on perimeter elements' });
    const btns = [];
    M.PRESETS.forEach((p, i) => {
      // each forced scenario's tooltip lists the exact M-ids it adds, so the mapping is auditable (refreshed on every
      // render by refreshScenarioTitles, so the perimeter count / definition follow the loaded estate)
      const title = presetTitle(p);
      const b = el('button', {
        class: 'cs-preset', type: 'button', 'aria-pressed': String(state.preset === p.id),
        tabindex: state.preset === p.id ? '0' : '-1', data: { preset: p.id }, title,
        on: { click: () => setPreset(p.id, b) },
      }, p.label);
      btns.push(b);
      strip.append(b);
    });
    // roving focus with arrow keys
    strip.addEventListener('keydown', e => {
      const idx = btns.indexOf(document.activeElement);
      if (idx < 0) return;
      let next = idx;
      if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = (idx + 1) % btns.length;
      else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = (idx - 1 + btns.length) % btns.length;
      else return;
      e.preventDefault();
      setPreset(M.PRESETS[next].id, btns[next]);
      btns[next].focus();
    });
    return strip;
  }
  // ---------- step 7: the Bands | Wire-diagram view toggle (DRAWIO ONLY) ----------
  // A 2-button segmented control. Switching RE-RENDERS the boards (no estate rebuild — same composition, seed,
  // scenario and bands; only the layout differs), so the walk + live re-colour keep working in both views.
  const VIEWS = [{ id: 'bands', label: 'Bands' }, { id: 'wires', label: 'Wire diagram' }];
  function renderViewToggle() {
    const group = el('div', { class: 'cs-viewtoggle', role: 'group',
      'aria-label': 'Board view: Bands (kill-chain columns) or Wire diagram (your elements as a network graph over your data flows)' });
    const btns = [];
    VIEWS.forEach(v => {
      const b = el('button', {
        class: 'cs-viewbtn', type: 'button', 'aria-pressed': String(state.view === v.id),
        tabindex: state.view === v.id ? '0' : '-1', data: { view: v.id },
        title: v.id === 'wires'
          ? 'Your elements as a network graph over your data flows (the default for an uploaded architecture) — a tactic grouping, not your topology; the lines are data flows, not attacker paths'
          : 'The kill-chain band columns (one stage per column)',
        on: { click: () => setView(v.id, b) },
      }, v.label);
      btns.push(b);
      group.append(b);
    });
    group.addEventListener('keydown', e => {
      const idx = btns.indexOf(document.activeElement);
      if (idx < 0) return;
      let next = idx;
      if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = (idx + 1) % btns.length;
      else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = (idx - 1 + btns.length) % btns.length;
      else return;
      e.preventDefault();
      setView(VIEWS[next].id, btns[next]);
      btns[next].focus();
    });
    return group;
  }
  function setView(id, btn) {
    if (id !== 'bands' && id !== 'wires') return;
    if (state.source !== 'drawio') id = 'bands';   // the wire view is drawio-only
    state.view = id;
    document.querySelectorAll('.cs-viewbtn').forEach(b => {
      const on = b.dataset.view === id;
      b.setAttribute('aria-pressed', String(on));
      b.tabIndex = on ? 0 : -1;
    });
    if (state.estate) renderBoards();   // re-render from the same estate (no rebuild); the walk/scenario still apply
    announce(id === 'wires'
      ? 'Wire diagram view: your elements as a network graph over your data flows (a tactic grouping, not your topology; the lines are data flows, not attacker paths). The coverage table below stays the full screen-reader surface.'
      : 'Bands view: the kill-chain stage columns.');
  }
  function setPreset(id, btn) {
    if (id === state.preset && state.estate) { announce(presetAnnounce(id)); return; }   // already active: nothing to re-plan
    state.preset = id;
    document.querySelectorAll('.cs-preset').forEach(b => {
      const on = b.dataset.preset === id;
      b.setAttribute('aria-pressed', String(on));
      b.tabIndex = on ? 0 : -1;
    });
    // re-colour every node + HUD + table in place under the new scenario, WITHOUT rebuilding the estate (same seed,
    // composition and bands); refresh the visible hypothetical note, then announce into the live region. For a
    // forced scenario, the announcement leads with the HYPOTHETICAL note (the forced M-ids) so screen readers hear
    // that the colours include scenario-added controls, not only the user's real posture.
    if (state.estate) renderBoards({ replan: true });
    updateScenarioNote();
    const note = M.scenarioNote ? M.scenarioNote(id, estateSource()) : '';
    announce((note ? note + ' ' : '') + presetAnnounce(id));
  }
  /** 'drawio' | 'generated' for the loaded estate; null before one is built (no perimeter definition is claimed then). */
  function estateSource() { return state.estate ? (state.estate.source === 'drawio' ? 'drawio' : 'generated') : null; }
  /** A scenario button's tooltip: the exact M-ids a forced scenario adds and WHERE (live perimeter count + definition). */
  function presetTitle(p) {
    const mids = (M.scenarioMids ? M.scenarioMids(p.id) : []);
    return mids.length
      ? p.label + ' — hypothetical: ' + scenarioScopeWords(p.id)
      : (p.id === 'baseline' ? 'Baseline — the controls you marked in the Hunt Planning' : 'None — no controls in place');
  }
  /** Step 13 review: the strip is built once (before the estate loads), so re-title its buttons whenever the estate or
   *  scenario changes — never a stale "0 here". */
  function refreshScenarioTitles() {
    document.querySelectorAll('.cs-preset').forEach(b => {
      const p = M.PRESETS.find(x => x.id === b.dataset.preset);
      if (p) b.title = presetTitle(p);
    });
  }
  /** Render / hide the visible one-line HYPOTHETICAL banner for a forced scenario (none/baseline: hidden). */
  function updateScenarioNote() {
    const node = $('#csScenarioNote');
    if (!node) return;
    refreshScenarioTitles();
    // the definition of "perimeter" is in the note itself (CyberMap.perimeterDefinition for this estate's source)
    let note = M.scenarioNote ? M.scenarioNote(state.preset, estateSource()) : '';
    if (note && state.estate) note += ' Perimeter elements in this estate: ' + perimeterCount() + '.';
    if (note) { node.hidden = false; node.textContent = note; }
    else { node.hidden = true; node.textContent = ''; }
  }
  /** Step 13: what a forced scenario adds, and WHERE (Virtual Patching is perimeter-only), with the perimeter count. */
  function perimeterCount() {
    let n = 0;
    if (state.estate) for (const sub of state.estate.domains) for (const x of bandNodesOf(sub)) if (x.perimeter) n++;
    return n;
  }
  function scenarioScopeWords(id) {
    const vp = M.scenarioMids('virtual-patching').join(', ');
    // one definition everywhere (banner, tooltip, HUD): CyberMap.perimeterDefinition; no estate yet → no count claimed
    const src = estateSource();
    const where = 'on perimeter elements only' + (src ? ' (' + perimeterCount() + ' here — ' + M.perimeterDefinition(src) + ')' : '');
    if (id === 'virtual-patching') {
      const ptr = effPointerHere('vpPerimeter');
      return 'forcibly adds ' + vp + ' ' + where + ' (route and sequence steps there: a modelled ' + (effNow() ? vpPct() + ' ' : '') + 'block chance' + (ptr ? ' — ' + ptr : '') + ')';
    }
    return '';
  }
  /** The per-scenario HUD text for the live region: the active scenario (+ its forced M-ids) + the coverage mix. */
  function presetAnnounce(id) {
    let label = (M.presetLabel ? M.presetLabel(id) : ((M.PRESETS.find(p => p.id === id) || {}).label || id));
    if (M.FORCED_PRESETS && M.FORCED_PRESETS.has(id))
      label += ' (hypothetical — ' + scenarioScopeWords(id) + ')';
    const agg = { covered: 0, mitigated: 0, detected: 0, gap: 0, unmapped: 0, inert: 0, total: 0 };
    if (state.estate) for (const sub of state.estate.domains) {
      const c = coverageCounts(bandNodesOf(sub));
      for (const k of Object.keys(agg)) agg[k] += c[k] || 0;
    }
    const drawio = state.estate && state.estate.source === 'drawio';
    const noun = drawio ? ' diagrammed element' : ' estate technique';   // drawio counts elements, not techniques
    return 'Scenario: ' + label + '. ' + agg.total + noun + (agg.total === 1 ? '' : 's') + ': ' + countWords(agg) + '.';
  }
  function announce(msg) {
    const live = $('#csLive');
    if (live) live.textContent = msg;
  }

  // ---------- the walk: a USER-STEPPED highlight of the in-scope techniques, in kill-chain STAGE order ----------
  // NOT an executed attack path. One node at a time; the highlight (a static ring) never touches or follows a
  // data-flow wire, so it illustrates stage ORDERING, not traversal. Works in both views and under reduced motion
  // (manual stepping is not animation; a one-time enter-pulse applies only under no-preference). Each move emits
  // 'cs:walkstep' (and CyberSim.walkStepInfo) so a later section (attacker / SOC screens) can react move-by-move.
  function clearWalkHighlight() {
    document.querySelectorAll('.cs-node.cs-step-on').forEach(n => n.classList.remove('cs-step-on'));
  }
  function stopWalk(silent) {
    state.walk.active = false;
    state.walk.order = [];
    state.walk.index = 0;
    state.walk.visited = new Map();
    clearWalkHighlight();
    paintKevTags();   // removes every KEV tag (nothing visited)
    const bar = $('#csWalkBar'), now = $('#csWalkNow'), toggle = $('#csWalk');
    if (bar) bar.hidden = true;
    if (now) now.textContent = '';   // the live region stays in the a11y tree (never hidden) so the first move announces
    if (toggle) { toggle.setAttribute('aria-pressed', 'false'); toggle.textContent = 'Step through walk'; }
    state.walk.tm = null;   // step 14: the next walk replays the run saved now
    revealRoute(null);
    markRouteList();   // no step is current once the walk stops
    if (!silent) document.dispatchEvent(new CustomEvent('cs:walkstep', { detail: { active: false } }));
  }
  function startWalk(snap) {
    // step 14: a sequence walk replays the run saved NOW (or, when the picker restarts it, the run it was replaying) —
    // a later run in another tab never changes it mid-walk. The snapshot is set BEFORE the mode settles, so a restart
    // by the picker keeps replaying it even when the saved run has changed or gone since (never a silent mode switch)
    const snapOk = snap && typeof snap === 'object' && snap.run && Array.isArray(snap.seqs);
    if (snapOk && state.walk.mode === 'tmseq') state.walk.tm = snap;
    settleMode(true);
    state.walk.tm = state.walk.mode === 'tmseq' ? (snapOk ? snap : { status: state.tm.status, run: state.tm.run, seqs: state.tm.seqs, error: state.tm.error }) : null;
    const order = state.walk.mode === 'route' ? routeOrder() : state.walk.mode === 'tmseq' ? tmseqOrder() : boardsAllVisibleNodes();
    if (!order.length) { state.walk.tm = null; return; }
    state.walk.active = true;
    state.walk.order = order;
    state.walk.index = 0;
    state.walk.visited = new Map();
    const bar = $('#csWalkBar'), toggle = $('#csWalk');
    if (bar) bar.hidden = false;   // #csWalkNow stays in the a11y tree; renderWalkStep sets its text (a change, so it announces)
    if (toggle) { toggle.setAttribute('aria-pressed', 'true'); toggle.textContent = 'Stop walk'; }
    const r0 = state.walk.mode === 'route' ? planFor(state.preset) : null;
    state.walk.lastOutcome = r0 && r0.outcome ? [state.preset, r0.outcome.objectiveId, r0.outcome.kind, r0.outcome.atId, r0.hops.map(h => h.id).join('>'), r0.pStop].join('|') : '';
    renderWalkStep(true);
    renderRoutePanel();   // aria-current follows the walk
  }
  function toggleWalk() { if (state.walk.active) stopWalk(); else startWalk(); }
  function walkStep(delta) {
    if (!state.walk.active || !state.walk.order.length) return;
    const n = state.walk.order.length;
    state.walk.index = Math.max(0, Math.min(n - 1, state.walk.index + delta));
    renderWalkStep(true);
    markRouteList();
  }
  function walkReset() { if (state.walk.active && state.walk.order.length) { state.walk.index = 0; state.walk.visited = new Map(); renderWalkStep(true); markRouteList(); } }

  // the estate node behind a walk id (a preStrip chip or a band node), for the move's technique details
  function estateNodeById(id) {
    if (!state.estate) return null;
    for (const sub of state.estate.domains) {
      for (const chip of sub.preStrip) if (chip.id === id) return chip;
      for (const band of sub.bands) for (const node of band.nodes) if (node.id === id) return node;
    }
    return null;
  }
  // step 11: the TELEMETRY a move's technique is detected from, mapped from the threat profile — the technique's ATT&CK
  // detection strategies → their analytics' log sources (e.g. "WinEventLog:Sysmon" · "EventCode=1") + platforms, and
  // the data components. Each source says whether a detection that uses it is MARKED in place under the active
  // scenario (detections are never forced by a scenario; 'None' clears them). Pure read; nothing invented.
  function telemetryFor(node, entry, r) {
    const out = { strategies: 0, marked: 0, sources: [], dataComponents: [] };
    if (!entry || !r || !r.detections || !Array.isArray(entry.detections)) return out;
    const eff = M.presetInPlace ? M.presetInPlace(state.inPlace, state.preset, activeDomains(), scopeOf(node)) : state.inPlace;
    const detIn = (eff && eff.detections) || new Set();
    const bySrc = new Map(), dcs = new Map();
    for (const detId of entry.detections) {
      const det = r.detections.get(detId);
      if (!det) continue;
      out.strategies++;
      const marked = detIn.has(node.domain + '|' + detId);
      if (marked) out.marked++;
      for (const an of (det.analytics || [])) {
        for (const ls of (an.logSources || [])) {
          if (!ls || !ls.name) continue;
          // ATT&CK writes a literal "None" for a log source with no channel — show it as no channel, not as a value
          const ch = (ls.channel && !/^\s*none\s*$/i.test(String(ls.channel))) ? String(ls.channel) : '';
          const k = ls.name + '|' + ch;
          const cur = bySrc.get(k) || { name: ls.name, channel: ch, platforms: new Set(), marked: false };
          (an.platforms || []).forEach(pl => cur.platforms.add(pl));
          if (marked) cur.marked = true;
          bySrc.set(k, cur);
        }
      }
      const dcIds = det.dataComponents && typeof det.dataComponents.forEach === 'function' ? det.dataComponents : [];
      dcIds.forEach(dcId => {
        const dc = r.dataComponents && r.dataComponents.get(dcId);
        if (dc && dc.obj && dc.obj.name) dcs.set(dc.obj.name, dc.obj.attackId || '');
      });
    }
    out.sources = [...bySrc.values()]
      .map(s => ({ name: s.name, channel: s.channel, platforms: [...s.platforms].sort(), marked: s.marked }))
      .sort((a, b) => (b.marked - a.marked) || a.name.localeCompare(b.name) || a.channel.localeCompare(b.channel));
    out.dataComponents = [...dcs.keys()].sort();
    return out;
  }
  // step 11: the CISA KEV CVEs the CTID mapping links to this technique (a MAPPING fact, never a claim the asset is
  // vulnerable). Ordered as the node panel orders them: 'exploitation_technique' role first, then by id.
  // step 12 (option 2): ASSET-SPECIFIC KEVs. Each element's CISA KEV CVEs are ranked by CyberKev from the pulled CTID
  // KEV mapping (never an invented CVE): fits this KIND of asset (icon + label → asset class, matched on the CISA
  // vendor/product name) and/or CTID-mapped to this element's technique — with a DISTINCT lead CVE per stage where
  // possible (ARTEX's layer diversity). A CATALOGUE fact, never a finding on the user's asset. Cached per estate.
  let kevPlanCache = { estate: null, plan: null };
  function kevPlan() {
    if (kevPlanCache.estate === state.estate && kevPlanCache.plan) return kevPlanCache.plan;
    const plan = new Map();
    const K = global.CyberKev;
    if (K && state.estate) {
      for (const sub of state.estate.domains) {
        const r = state.resultByDomain && state.resultByDomain[sub.domain];
        // a generated estate's tiles are TECHNIQUES with decorative icons, not assets → technique-mapped KEVs only;
        // the pre-attack chips are their own stage
        const opts = { techniqueOnly: state.estate.source !== 'drawio' };
        for (const group of [sub.preStrip || []].concat(sub.bands.map(b => b.nodes))) {
          const withTech = group.filter(n => n.techId && r && r.techniques && r.techniques.get(n.techId));
          K.diversify(withTech, n => K.rankFor(n, r, opts)).forEach((v, id) => plan.set(id, v));
        }
      }
    }
    kevPlanCache = { estate: state.estate, plan };
    return plan;
  }
  /** A technique's ATT&CK id ('T1190') from its engine id (in-scope first, then the full model), '' if unknown. */
  function attackIdOf(r, techId) {
    const e = r && r.techniques && r.techniques.get ? r.techniques.get(techId) : null;
    if (e && e.tech && e.tech.attackId) return e.tech.attackId;
    const m = r && r.model && (r.model.byId || r.model.techniques);   // the engine model indexes objects by id
    const o = m && typeof m.get === 'function' ? m.get(techId) : null;
    return (o && (o.attackId || (o.obj && o.obj.attackId))) || '';
  }
  function kevFor(node, entry, r) {
    // no technique on this element (inert) → no KEV verdict at all (a "maps no KEV CVE to this technique" line would
    // describe a technique that does not exist)
    if (!entry || !entry.tech) return { status: 'no-technique', cves: [], classLabel: '' };
    const status = r && r.mappingStatus ? (r.mappingStatus.kev || 'unsupported') : 'unsupported';
    const out = { status, cves: [], classLabel: '' };
    if (status !== 'ok' || !r || !r.kev || !r.kev.cves || !node) return out;
    const ranked = kevPlan().get(node.id);
    if (!ranked) return out;
    const K = global.CyberKev;
    out.classLabel = ranked.classLabel || '';
    out.noClassMatch = !!ranked.noClassMatch;
    out.vendor = ranked.vendor || null;
    out.vendorMissing = !!ranked.vendorMissing;
    out.vendorNoFit = !!ranked.vendorNoFit;
    out.vendorName = ranked.vendorName || '';
    out.techniqueOnly = !!ranked.techniqueOnly;
    out.varied = !!ranked.varied;
    out.notChecked = K ? K.NOT_CHECKED : '';
    out.cves = ranked.cves.map(c => Object.assign({}, c, { why: K ? K.whyText(c, ranked, node, t => attackIdOf(r, t)) : '' }));
    return out;
  }

  /** Tour mode, mitigated / covered element: { result, blockers:[{ id, name, source }] } from pathVerdict's step-12
   *  tourResult under the active scenario (source 'you' | 'scenario', so a scenario-added control is never credited to
   *  the user). The tour is unchanged in step 15 — the block rates belong to the route and the sequences. */
  function tourVerdictFor(routeMode, node, cov) {
    if (routeMode || !node || !cov || (cov.state !== 'mitigated' && cov.state !== 'covered')) return null;
    const v = pathVerdict(node, state.preset);
    if (!v || !v.tourResult) return null;
    return { result: v.tourResult, blockers: (v.blockers || []).map(m => ({ id: m.id, name: m.name, source: m.source })) };
  }
  function tourMitShare(routeMode, node) {
    if (routeMode || !node || !node.techId) return null;
    const v = pathVerdict(node, state.preset);
    return v && v.result === 'attempt' ? { mIn: v.mIn, mRel: v.mRel, x: v.x } : null;
  }
  // the current move's details (pure read of the estate node + the active-scenario verdict; writes nothing)
  function walkStepInfo() {
    const w = state.walk;
    if (!w.active || !w.order.length) return { active: false };
    const id = w.order[w.index];
    const routeMode = w.mode === 'route';
    if (w.mode === 'tmseq') return id === OUTCOME_STEP ? tmseqOutcomeInfo() : tmseqStepInfo(w.index);
    if (routeMode && id === OUTCOME_STEP) return outcomeStepInfo();
    // seqcons: a route step is judged with ITS technique (the threat model's step technique for its role), and shows the
    // step's own KEV examples — the same reading as a threat-model sequence step
    const rrun = routeMode ? planFor(state.preset) : null;
    const rh = rrun && rrun.hops ? rrun.hops.find(h => h.id === id) || null : null;
    if (rh && rh.step && rh.step.technique) return techStepInfo(estateNodeById(id), rh.step.technique, { index: w.index, id, label: labelOfId(id), kev: rh.kev, route: routeStepInfo(id) });
    const node = estateNodeById(id);
    const btn = document.querySelector('.cs-node[data-node="' + CSS.escape(id) + '"]');
    const cov = node ? covFor(node) : null;
    const r = node && state.resultByDomain ? state.resultByDomain[node.domain] : null;
    const entry = node && r && r.techniques && node.techId ? r.techniques.get(node.techId) : null;
    const tech = entry && entry.tech ? entry.tech : null;
    const band = node ? node.band : null;
    const bm = (M.bandMeta && typeof band === 'number') ? M.bandMeta(band) : null;
    return {
      active: true, index: w.index, total: w.order.length, id,
      techId: node ? (node.techId || null) : null,
      attackId: tech ? (tech.attackId || null) : null,
      name: tech ? (tech.name || null) : null,
      label: node ? node.label : (btn ? (btn.textContent || '').trim() : ''),
      domain: node ? node.domain : null,
      tactics: tech && Array.isArray(tech.tactics) ? tech.tactics.slice() : [],   // step 10: for the playbook's per-tactic mapping
      band, bandLabel: bm ? bm.label : (band == null ? 'pre-attack' : ''),
      coverage: cov ? cov.state : null,
      coverageWords: cov ? cov.inWords : '',
      // step 10: the active scenario, so the attacker/SOC view never credits a scenario-FORCED control to the user
      preset: state.preset,
      // step 13 review: `forced` = the scenario adds at least one of THIS technique's mapped mitigations on this element
      // (the verdict's per-technique scenarioAdded — the same test the coverage words and the detail panel use), so the
      // playbook never says "includes controls the scenario adds" where it adds none; `scenarioForced` = the scenario
      // itself is hypothetical (the dock always labels it so)
      forced: !!(node && cov && M.FORCED_PRESETS && M.FORCED_PRESETS.has(state.preset) && Array.isArray(cov.scenarioAdded) && cov.scenarioAdded.length),
      scenarioAdded: cov && Array.isArray(cov.scenarioAdded) ? cov.scenarioAdded.slice() : [],
      scenarioForced: !!(M.FORCED_PRESETS && M.FORCED_PRESETS.has(state.preset)),
      perimeter: !!(node && node.perimeter),
      elemType: node ? (node.elemType || '') : '',
      // step 13: the pulled SigmaHQ rules (status + compiled index) for the console's synthetic-telemetry check
      sigma: state.sigma,
      presetLabel: M.presetLabel ? M.presetLabel(state.preset) : state.preset,
      // step 11: the move's telemetry (from the threat profile's ATT&CK detection analytics) and its KEV CVEs
      telemetry: node ? telemetryFor(node, entry, r) : { strategies: 0, marked: 0, sources: [], dataComponents: [] },
      kev: rh && rh.kev ? rh.kev : kevFor(node, entry, r),
      // does ATT&CK map ANY detection to this technique? (false for every ATLAS technique) — so the analyst says
      // "no detection mapped", never "not marked", when mitigations are mapped but detections are not
      detectionsMapped: !!(entry && Array.isArray(entry.detections) && entry.detections.length),
      route: routeMode ? routeStepInfo(id) : null,
      // step 13: the kill-chain tour has no route hop, so a move a mitigation in place blocks would otherwise be composed
      // as a success. Its pathVerdict (the same verdict the route uses) decides the refused form; detection is unchanged.
      tourVerdict: tourVerdictFor(routeMode, node, cov),
      // step 15: the tour's Target panel shows the share of the element technique's relevant mitigations in place
      mitShare: tourMitShare(routeMode, node),
    };
  }
  // step 11 (B): KEV CVEs around the wire-diagram nodes as the user steps. The CURRENT node shows its CTID-mapped KEV
  // CVE ids (up to 3, then "+N"); nodes already visited keep a compact "KEV ×N" tag, so the diagram fills in as the
  // walk proceeds. A MAPPING fact (CTID links the CVE to the technique), never a claim the asset is vulnerable — the
  // caption says so. Decoration (aria-hidden): the same CVEs are in text on the Threat Actor panel + the node panel.
  function paintKevTags(currentId) {
    document.querySelectorAll('.cs-wkev').forEach(n => n.remove());
    if (!state.walk.active || !state.walk.visited || !state.walk.visited.size) return;
    const placed = [];
    // place the CURRENT move's tag first, so it gets the best free spot
    const order = [...state.walk.visited].sort((a, b) => (b[0] === currentId) - (a[0] === currentId));
    for (const [id, cves] of order) {
      if (!cves || !cves.length) continue;
      const btn = document.querySelector('.cs-wnode[data-node="' + CSS.escape(id) + '"]');
      if (!btn || !btn.parentNode) continue;   // wire view only (band view has no free space around nodes)
      const cur = id === currentId;
      const right = parseFloat(btn.style.left) > 68;   // keep the tag inside the canvas on the right-hand side
      const tag = el('div', { class: 'cs-wkev' + (cur ? ' cs-wkev-cur' : ''), 'aria-hidden': 'true',
        title: (btn.getAttribute('data-label') || (btn.querySelector('.cs-nlabel') || {}).textContent || id) + ': ' + cves.length + ' CISA KEV catalogue example' + (cves.length === 1 ? '' : 's')
          + (cves[0].tier === 4 ? ' CTID maps to this step’s technique (not product-specific)' : cves[0].tier === 1 ? ' for this kind of product, CTID-mapped to this step’s technique' : ' for this kind of product (CTID KEV mapping)')
          + ', lead ' + cves[0].id + ' — not checked against your asset, not a finding that it is vulnerable' });
      tag.style.left = btn.style.left;
      tag.style.top = btn.style.top;
      if (cur) {
        tag.append(el('span', { class: 'cs-wkev-h' }, 'KEV'));
        cves.slice(0, 3).forEach(c => tag.append(el('span', { class: 'cs-wkev-id' }, c.id)));
        if (cves.length > 3) tag.append(el('span', { class: 'cs-wkev-more' }, '+' + (cves.length - 3) + ' more'));
      } else {
        // a visited element keeps its LEAD CVE (distinct per stage where possible — ARTEX's layer diversity)
        tag.append(el('span', { class: 'cs-wkev-h' }, 'KEV'), el('span', { class: 'cs-wkev-id' }, cves[0].id));
      }
      btn.parentNode.append(tag);
      if (!placeKevTag(tag, btn, right, placed) && cur && cves.length > 1) {
        // a crowded spot: fall back to the compact form (lead CVE + "+N") and try every spot again
        tag.replaceChildren(el('span', { class: 'cs-wkev-h' }, 'KEV'), el('span', { class: 'cs-wkev-id' }, cves[0].id),
          el('span', { class: 'cs-wkev-more' }, '+' + (cves.length - 1)));
        tag.classList.add('cs-wkev-compact');
        placeKevTag(tag, btn, right, placed);
      }
      placed.push(tag.getBoundingClientRect());
    }
  }

  // Choose the first of four spots beside the node's own tile (preferred side first; above-right, above-left, below-
  // right, below-left) that stays inside the canvas and overlaps no OTHER node's tile or label and no tag already
  // placed. If none is free, keep the preferred spot (the current move's tag is drawn above the nodes, visited ones
  // beneath them).
  function placeKevTag(tag, btn, preferLeft, placed) {
    const canvas = btn.closest('.cs-wirecanvas');
    const cb = canvas ? canvas.getBoundingClientRect() : null;
    const others = [];
    btn.parentNode.querySelectorAll('.cs-wnode').forEach(n => {
      if (n === btn) return;
      const t = n.querySelector('.cs-wtile'), l = n.querySelector('.cs-nlabel');
      if (t) others.push(t.getBoundingClientRect());
      if (l) others.push(l.getBoundingClientRect());
    });
    const hit = (a, b) => a.left < b.right - 1 && a.right > b.left + 1 && a.top < b.bottom - 1 && a.bottom > b.top + 1;
    const spots = (preferLeft ? [['l'], [], ['l', 'd'], ['d']] : [[], ['l'], ['d'], ['l', 'd']]).concat([['u'], ['b']]);
    for (const sp of spots) {
      tag.classList.toggle('cs-wkev-l', sp.includes('l'));
      tag.classList.toggle('cs-wkev-d', sp.includes('d'));
      tag.classList.toggle('cs-wkev-u', sp.includes('u'));
      tag.classList.toggle('cs-wkev-b', sp.includes('b'));
      const r = tag.getBoundingClientRect();
      const inside = !cb || (r.left >= cb.left && r.right <= cb.right && r.top >= cb.top && r.bottom <= cb.bottom);
      if (inside && !others.some(o => hit(r, o)) && !placed.some(o => hit(r, o))) return true;
    }
    tag.classList.toggle('cs-wkev-l', preferLeft);
    tag.classList.remove('cs-wkev-d', 'cs-wkev-u', 'cs-wkev-b');
    return false;
  }

  // highlight the current node, update the counter + the live move line, and emit the step event. scroll=true only
  // on a real step (not on a scenario/view re-render, which re-applies the highlight + refreshes coverage in place).
  function renderWalkStep(scroll) {
    clearWalkHighlight();
    const info = walkStepInfo();
    if (!info.active) return;
    const btn = document.querySelector('.cs-node[data-node="' + CSS.escape(info.id) + '"]');
    if (btn) btn.classList.add('cs-step-on');
    // KEV tags: in route / sequence mode on every evaluated step (step 15: each is an attempt, with a modelled chance of
    // being stopped) — never on an unmodelled element or an external party (a CVE there would read as "your asset has it")
    const compromised = !info.route || (info.route.hop && info.route.hop.result === 'attempt');
    if (!info.outcomeStep) state.walk.visited.set(info.id, compromised && info.kev ? info.kev.cves : []);
    paintKevTags(info.outcomeStep ? null : info.id);
    revealRoute(info.index);
    const pos = $('#csWalkPos'), now = $('#csWalkNow');
    const seqMode = !!(info.route && info.route.source === 'tmseq');
    if (pos) pos.textContent = seqMode ? seqStepLabel(info) : info.route ? routeStepLabel(info) : 'Move ' + (info.index + 1) + ' / ' + info.total;
    if (now && info.route) {
      now.textContent = seqMode ? seqNowText(info) : routeNowText(info);
    } else if (now) {
      const stage = info.bandLabel ? ' · ' + info.bandLabel : '';
      const words = info.coverageWords ? ' · ' + info.coverageWords : '';
      now.textContent = 'Move ' + (info.index + 1) + ' of ' + info.total + ' — ' + (info.label || info.id) + stage + words
        + '. A kill-chain stage ordering of your in-scope techniques, not an executed attack path. No exploit is run, and coverage is not a likelihood of success.';
    }
    // emit FIRST, then scroll: the step event docks the console (and publishes its height as the page's scroll
    // padding), so the very first move of a walk is centred in the space BELOW the dock, not under it
    document.dispatchEvent(new CustomEvent('cs:walkstep', { detail: info }));
    if (btn && scroll) {
      try { btn.scrollIntoView({ block: 'center', inline: 'center', behavior: prefersReducedMotion() ? 'auto' : 'smooth' }); }
      catch (_) { try { btn.scrollIntoView(); } catch (_) { /* jsdom / older */ } }
    }
  }

  // ---------- step 12 (option 1): the MODELLED ROUTE — ARTEX's breach → pivot → crown jewel, rule-based ----------
  // CyberPath plans the route the adversary is most likely to get through over the user's data flows; each element's
  // modelled block rate p comes from its assigned technique under a scenario (pathVerdict → CyberPath.stepRate: the
  // user's model c × x, Virtual Patching v on perimeter steps — CTRLEFF: c / v are the user's Control Effectiveness). The
  // walk can step that route ('route' mode), a
  // Threat Modeling sequence ('tmseq') or the old kill-chain tour.
  // Honesty: an ASSUMED route along data flows — never a verified attacker path or a prediction; every rate is the
  // user's modelled assumption, labelled so (step 16: the UI shows rates in words, never the formulae); a mitigation in
  // place names whether YOU marked it or the scenario ADDED it (hypothetical).
  const OUTCOME_STEP = '__outcome__';
  // awareness-type mitigations: shown, but never counted as a relevant (blocking) mitigation of a step — step 15: they are
  // excluded from x = mIn / mRel (ATT&CK "can reduce", not "prevents")
  // (+ recovery / placeholder ones: Data Backup, Remote Data Storage, Out-of-Band Comms, Pre-compromise, Do Not Mitigate)
  // ATLAS's of the same kind (step 14: AI sequences are walked and judged): Limit Public Release of Information / of Model
  // Artifacts (pre-compromise), Vulnerability Scanning, User Training, Generative AI Guidelines (instructions to the
  // model, bypassable), AI BOM and Dataset Provenance (records), AI Telemetry Logging and Monitoring, AI Agent Scope
  // Drift Detection and AI Honeypots (detection), AI Red Team (assessment), Threat Intelligence Program
  const NON_PREVENTIVE = new Set(['M1047', 'M1017', 'M1016', 'M1013', 'M1019', 'M1053', 'M1029', 'M1060', 'M1056', 'M1055',
    'AML.M0000', 'AML.M0001', 'AML.M0016', 'AML.M0018', 'AML.M0021', 'AML.M0023', 'AML.M0024', 'AML.M0025', 'AML.M0035',
    'AML.M0038', 'AML.M0039', 'AML.M0042']);
  const P = () => global.CyberPath;
  const pct = v => (P() && P().fmtPct ? P().fmtPct(v) : (Math.round((v || 0) * 10000) / 100) + '%');
  // CTRLEFF: the Control Effectiveness coefficients in use (CyberPath is their one source) — as percentages for the texts
  // (null when CyberPath did not load: the tab still renders, as before the control — the texts then name no number,
  // like CyberMap's / CyberPlaybook's wording, and the route features say the route model did not load)
  const effNow = () => (P() && P().getEffectiveness ? P().getEffectiveness() : null);
  const vpPct = () => { const e = effNow(); return e ? pct(e.vpPerimeter) : 'its own rate'; };
  const basePct = () => { const e = effNow(); return e ? pct(e.baseline) : 'its full rate'; };
  const effKey = () => { const e = effNow(); return e ? e.baseline + '/' + e.vpPerimeter : ''; };
  /** CTRLEFF review: where the Control Effectiveness control is hidden (a generated estate), a rate the texts name comes
   *  with where it is set — '' at the defaults (texts unchanged) or on an uploaded architecture (the control is there). */
  const effPointerHere = k => (P() && P().effPointer && estateSource() === 'generated' ? P().effPointer(k) : '');
  /** Step 15: "4 of 5 relevant mitigations in place (80%)" — or why there is no share. */
  function mitShareWords(h) {
    if (!h || h.pSource === 'not-modelled') return 'not modelled';
    if (!h.mRel) return 'no blocking mitigation mapped to this technique';
    return h.mIn + ' of ' + h.mRel + ' relevant mitigation' + (h.mRel === 1 ? '' : 's') + ' in place (' + pct(h.x) + ')';
  }
  /** Step 16: where a step's rate comes from, in WORDS only (never a formula): None sets the marks aside; Virtual
   *  Patching's perimeter rate is the scenario's (hypothetical); no relevant mitigation mapped. '' for a Baseline-type step
   *  with a mitigation share (the share itself says it) and for a step the model cannot evaluate. */
  function rateNote(h) {
    if (!h) return '';
    if (h.pSource === 'none') return 'None scenario — your marked controls set aside';
    if (h.pSource === 'vp-perimeter') return 'hypothetical — applied by the scenario at the perimeter';
    if (h.pSource === 'not-modelled') return '';
    if (!h.mRel) return 'no blocking mitigation mapped';
    return '';
  }
  /** Step 15: a step's modelled rate in words (walk line, aria, consoles). An assumption the user set, never measured. */
  function rateLine(h, reason) {
    if (!h) return '';
    if (h.result === 'origin') return 'starting point (external party — outside your control, not compromised; no rate)';
    if (h.pSource === 'not-modelled' || h.result === 'not-modelled') {
      return 'not modelled — ' + (reason || (h.verdict && h.verdict.why === 'insider' ? 'a person inside your boundary' : 'no in-scope technique on this element'))
        + '; modelled block chance 0% — a gap in the model, not protection';
    }
    // With no relevant mitigation the share already says "no blocking mitigation mapped", so only that note is dropped;
    // the scenario's own notes (Virtual Patching's hypothetical perimeter rate, None) are always kept.
    const note = (h.mRel || h.pSource === 'vp-perimeter' || h.pSource === 'none') ? rateNote(h) : '';
    return 'modelled block chance ' + pct(h.p) + ' — ' + mitShareWords(h) + (note ? '; ' + note : '');
  }
  /** A hop in words (kept for callers of the step-12 name): the step-15 rate line. */
  function resultWords(result, preset, hop) { return hop ? rateLine(hop) : String(result || ''); }
  const outcomeOf = (run, preset) => P().outcomeText(run, labelOfId, preset || state.preset);

  /** The board the route is DRAWN on: the Enterprise board with data flows (else any board with flows), or null. */
  function routeBoard() {
    if (!state.estate || state.estate.source !== 'drawio' || !P()) return null;
    const subs = state.estate.domains.filter(s => (s.wires || []).length);
    return subs.find(s => s.domain === 'enterprise-attack') || subs[0] || null;
  }
  /** The graph the route is PLANNED on: every board of the uploaded diagram merged, plus the cross-board flows (an
   *  AI / ATLAS element is evaluated with its own ATLAS technique) — so no route is silently dropped. */
  let routeGraphCache = { estate: null, graph: null };
  function routeGraph() {
    if (!state.estate || state.estate.source !== 'drawio' || !P()) return null;
    if (routeGraphCache.estate === state.estate) return routeGraphCache.graph;
    const subs = state.estate.domains;
    const wires = subs.flatMap(s => s.wires || []).concat((state.estate.meta && state.estate.meta.crossWires) || []);
    const graph = wires.length ? { domain: 'merged', bands: subs.flatMap(s => s.bands), wires } : null;
    routeGraphCache = { estate: state.estate, graph };
    return graph;
  }
  function routeAvailable() { return !!routeGraph(); }
  // ---- seqcons: the SHARED attack surface the route is planned over ----
  // The saved Threat Modeling run's surface (exposure points, crown jewels, valid moves, the technique each step cites, its
  // KEV examples) when the run was made on this diagram; else the same surface computed here from the diagram alone
  // (AttackSurface.build, flow-only: the same exposure points and crown jewels; any data flow is a move; each step is
  // judged with the element's assigned technique). STRIDE-LM never reaches this tab: only the step techniques do.
  const AS = () => global.AttackSurface;
  const NO_TM_SURFACE = 'no saved threat model for this diagram — run Threat Modeling for the threat model’s step techniques';
  let surfCache = { estate: null, parsed: null, run: null, res: null };
  function routeSurface() {
    if (!AS() || !P() || !state.estate || state.estate.source !== 'drawio' || !state.parsed) return null;
    const run = state.tm.status === 'ok' ? state.tm.run : null;
    if (surfCache.estate === state.estate && surfCache.parsed === state.parsed && surfCache.run === run) return surfCache.res;
    let res = null;
    try {
      const saved = run && TMS() && TMS().surfaceOf ? TMS().surfaceOf(run, state.parsed) : { surface: null, reason: '' };
      if (saved.surface) res = { surface: saved.surface, mode: 'threat-model', reason: '', run };
      else res = { surface: AS().build(state.parsed, [], { flowOnly: true }), mode: 'flow-only', run: null,
        reason: saved.reason || (state.tm.status === 'loading' ? 'reading your saved Threat Modeling run' : 'no saved Threat Modeling run in this browser') };
    } catch (e) {
      if (typeof console !== 'undefined') console.error(e);
      res = null;
    }
    surfCache = { estate: state.estate, parsed: state.parsed, run, res };
    return res;
  }
  /** Did the saved run carry its KEV examples (it ran with the CTID KEV mapping)? Otherwise this tab works them out. */
  function savedKevOk(surface) {
    const st = surface && surface.kev ? surface.kev.status : '';
    return st === 'ok' || st === 'empty' || st === 'carried';
  }
  /** The run's own threat-model sequences (ATT&CK), read from the surface's run. */
  function surfaceSeqs(sf) {
    if (!sf || sf.mode !== 'threat-model' || !TMS()) return [];
    if (sf.run === state.tm.run) return (state.tm.seqs || []).filter(s => !s.ai);
    return TMS().sequencesOf(sf.run).filter(s => !s.ai);
  }
  // flow-only (no saved threat model): the shared selection rule on this tab's own surface (AttackSurface.sequences —
  // its best crown jewel, or, when the cap of 12 binds, the one that keeps room for every crown jewel), worked out once
  const flowSel = new WeakMap();
  function flowObjectiveFor(originId, sf) {
    if (!sf || !sf.surface || !AS()) return null;
    if (!flowSel.has(sf.surface)) { let l = { list: [], uncovered: { exposurePoints: [] } }; try { l = AS().sequences(sf.surface); } catch (_) { /* none */ } flowSel.set(sf.surface, l); }
    const sel = flowSel.get(sf.surface);
    const own = sel.list.find(q => q.origin === originId && !q.coverage);
    if (own) return own.crownJewel;
    // covered by another exposure point's path: the crown jewel of the sequence it shares
    const u = (sel.uncovered.exposurePoints || []).find(x => x.id === originId && x.whyCode === 'same-path');
    return u && u.sameAs && u.sameAs.length ? u.sameAs[0].crownJewel : null;
  }
  /** The threat model's coverage of an exposure point with no sequence of its own: the sequence(s) whose path it shares. */
  function sharedOf(originId, sf) {
    const cov = sf && sf.surface && sf.surface.coverage && Array.isArray(sf.surface.coverage.exposurePoints) ? sf.surface.coverage.exposurePoints : [];
    const c = cov.find(x => x && x.id === originId);
    return c && c.whyCode === 'same-path' && Array.isArray(c.sameAs) ? c.sameAs : [];
  }
  /** "threat-model sequences 1, 2, 3 (same paths from Edge Security onward)" — grouped by the element the paths join at. */
  function sharedWords(shared) {
    const byFrom = new Map();
    for (const x of shared) {
      const k = String(x.from);
      if (!byFrom.has(k)) byFrom.set(k, []);
      if (!byFrom.get(k).includes(String(x.sequence))) byFrom.get(k).push(String(x.sequence));
    }
    return [...byFrom].map(([from, ns]) => 'threat-model sequence' + (ns.length > 1 ? 's ' : ' ') + ns.join(', ')
      + ' (same path' + (ns.length > 1 ? 's' : '') + ' from ' + labelOfId(from) + ' onward)').join('; ');
  }
  /** The crown jewel the threat model's (first) sequence for this exposure point ends at — its own, else the one whose path it shares. */
  function tmObjectiveFor(originId, sf) {
    if (sf && sf.mode !== 'threat-model') return flowObjectiveFor(originId, sf);
    const list = surfaceSeqs(sf).filter(s => s.origin && s.origin.id === originId);
    const own = list.find(s => !s.coverage) || list[0];
    if (own) return own.crownJewel || own.steps[own.steps.length - 1].element;
    const ref = sharedOf(originId, sf)[0];
    return ref ? ref.crownJewel || null : null;
  }
  /**
   * An exposure point covered by another's sequence (same path from an element onward): that sequence, the element where
   * the route joins it, and whether the route equals the sequence from there on — the same elements, and after the join
   * the same techniques (at the join itself a point entering there cites its own way in).
   */
  function joinOf(run, sf) {
    if (!run || !run.origin || !run.objective || !sf || sf.mode !== 'threat-model') return null;
    const ref = sharedOf(run.origin.id, sf).find(x => String(x.crownJewel) === String(run.objective.id));
    let seq = ref ? surfaceSeqs(sf).find(q => String(q.id) === String(ref.sequence)) : null;
    let from = ref ? String(ref.from) : null;
    if (!seq) {
      // no recorded share for this objective (an objective other than the point's own crown jewel): a sequence that ends
      // there and whose path, from a carrier network or from the route's entry onward, is the route's own
      const ids = run.hops.map(h => String(h.id));
      const transit = new Set(((sf.surface && sf.surface.transit) || []).map(String));
      const entry = run.hops.findIndex(h => h.role !== 'origin' && !h.transit);
      const joins = ids.map((id, k) => k).filter(k => k === entry || transit.has(ids[k]));
      for (const k of joins) {
        const tail = ids.slice(k).join('>');
        const q = surfaceSeqs(sf).find(x => x.origin && x.origin.id !== run.origin.id && x.steps.length
          && String(x.steps[x.steps.length - 1].element) === String(run.objective.id)
          && x.steps.map(y => String(y.element)).slice(x.steps.findIndex(y => String(y.element) === ids[k])).join('>') === tail
          && x.steps.some(y => String(y.element) === ids[k]));
        if (q) { seq = q; from = ids[k]; break; }
      }
    }
    if (!seq) return null;
    const i = run.hops.findIndex(h => String(h.id) === from), j = seq.steps.findIndex(x => String(x.element) === from);
    const a = i >= 0 ? run.hops.slice(i) : [], b = j >= 0 ? seq.steps.slice(j) : [];
    const same = i >= 0 && j >= 0 && a.length === b.length && a.every((h, k) => String(h.id) === String(b[k].element)
      && (k === 0 || String((h.step && h.step.technique) || '') === String(b[k].technique || '')));
    const ownWayIn = same && String((a[0].step && a[0].step.technique) || '') !== String(b[0].technique || '');
    return { seq, from, same, ownWayIn };
  }
  /** The threat-model sequence from this exposure point to this objective (its own sequence first), or null. */
  function tmSeqFor(originId, objectiveId, sf) {
    const list = surfaceSeqs(sf).filter(s => s.origin && s.origin.id === originId && s.steps.length && String(s.steps[s.steps.length - 1].element) === String(objectiveId));
    return list.find(s => !s.coverage) || list[0] || null;
  }
  /** Does a planned route equal a threat-model sequence step for step (element and technique)? */
  function sameAsSeq(run, seq) {
    if (!run || !seq || !run.hops || run.hops.length !== seq.steps.length) return false;
    return run.hops.every((h, k) => String(h.id) === String(seq.steps[k].element)
      && String((h.step && h.step.technique) || '') === String(seq.steps[k].technique || ''));
  }
  // ---- seqcons: KEV examples per STEP (the step's technique — product-class match for the element first, else "not
  // product-specific"; never a CVE mapped to another technique; ≤ 3, newest first) ----
  let kevIdxCache = { rbd: null, idx: null };
  function csKevIndex() {
    if (kevIdxCache.rbd === state.resultByDomain) return kevIdxCache.idx;
    const r = state.resultByDomain && state.resultByDomain['enterprise-attack'];
    let idx = null;
    if (AS() && r && r.kev && r.kev.index && r.model && r.mappingStatus && r.mappingStatus.kev === 'ok') idx = AS().kevIndexFromCtid(r.kev.index, r.model);
    kevIdxCache = { rbd: state.resultByDomain, idx };
    return idx;
  }
  /**
   * The KEV object a walk step shows (console, Target panel, wire tags, step table): `saved` = the step's own KEV
   * examples from the threat model (null → work them out here with the same function, AttackSurface.hopCves).
   */
  function hopKev(node, attackId, saved) {
    const K = global.CyberKev;
    const a = String(attackId || '');
    if (!a) return { status: 'no-technique', cves: [], classLabel: '', hop: true };
    const r = state.resultByDomain && state.resultByDomain['enterprise-attack'];
    let list = Array.isArray(saved) ? saved : null;
    let status = 'ok';
    if (/^AML\./.test(a) || /^T0\d{3}/.test(a)) { list = []; status = 'not-this-domain'; }
    else if (!list) {
      const idx = csKevIndex();
      status = idx ? 'ok' : (r && r.mappingStatus ? (r.mappingStatus.kev || 'unsupported') : 'unsupported');
      list = idx && node && AS() ? AS().hopCves({ id: node.elementRef, type: node.elemType, label: node.label }, a, idx) : [];
    }
    const label = cls => (K && K.CLASSES && K.CLASSES[cls] ? K.CLASSES[cls].label : '');
    const cves = (node && node.elemType === 'entity' ? [] : list).slice(0, 3).map(c => Object.assign({}, c, {
      why: c.tier === 1
        ? 'CTID maps it to ' + a + ' (the technique of this step); CISA names a product among ' + (label(c.cls) || 'this kind of element')
        : 'CTID maps it to ' + a + ' (the technique of this step) — not product-specific: no KEV mapped to it names a product of this element’s kind' }));
    const tier = cves.length ? cves[0].tier : null;
    const classes = tier === 1 ? [...new Set(cves.map(c => label(c.cls)).filter(Boolean))] : [];
    return { status, cves, hop: true, tier, classLabel: classes.join('; '), noClassMatch: tier === 4,
      notChecked: K ? K.NOT_CHECKED : '', techniqueOnly: false, varied: false };
  }
  function routeUnavailableReason() {
    if (!P()) return 'The route model did not load.';
    if (!state.estate || state.estate.source !== 'drawio') return 'Generated estate — it has no data flows to move along, so only the kill-chain tour is available. Upload your architecture or use the example to model a route.';
    return 'Your diagram has no data flows between drawn elements, so there is nothing to move along — only the kill-chain tour is available.';
  }

  /** One element's route verdict under one scenario: which controls are in place on its assigned technique. */
  function pathVerdict(node, preset) {
    const r = state.resultByDomain && state.resultByDomain[node.domain];
    const t = r && r.techniques && node.techId ? r.techniques.get(node.techId) : null;
    if (!t) return { result: 'not-modelled', why: 'no-technique', p: 0, x: 0, mIn: 0, mRel: 0, pSource: 'not-modelled', detectionInPlace: false,
      relevant: [], blockers: [], awareness: [], detections: [], mTotal: 0, xTotal: 0 };
    return verdictOf(node, r, t, node.domain, preset);
  }
  /** Step 14: the same verdict for an EXPLICIT technique on an element (the one Threat Modeling cites at a step) —
   *  { attackId, domain? }. The technique's in-scope entry, else one built from the domain's ATT&CK data and marked
   *  outOfScope; a technique this profile's data cannot judge is 'not-modelled' with the reason (a gap, not protection). */
  function techniqueVerdict(node, tm, preset) {
    const res = tmTechnique(tm && tm.attackId, tm && tm.domain);
    if (!res.entry) {
      return { result: 'not-modelled', why: 'tm', reason: res.reason, attackId: res.attackId || '', techName: '', domain: res.domain || null,
        blockers: [], awareness: [], detections: [], relevant: [], mTotal: 0, xTotal: 0, unmapped: false, outOfScope: false,
        p: 0, x: 0, mIn: 0, mRel: 0, pSource: 'not-modelled', detectionInPlace: false };
    }
    const v = verdictOf(node, res.r, res.entry, res.domain, preset);
    v.outOfScope = !!res.outOfScope;
    v.domain = res.domain;
    return v;
  }
  /** The verdict of technique entry `t` (of domain result `r`, keys '<domain>|<id>') on `node` under `preset`: which of
   *  its mapped controls are in place there (Virtual Patching's perimeter scope via scopeOf(node)). */
  function verdictOf(node, r, t, domain, preset) {
    const eff = M.presetInPlace(state.inPlace, preset, activeDomains(), scopeOf(node));
    const real = preset === 'none' ? new Set() : (state.inPlace.mitigations || new Set());
    const mits = (t.mitigations || []).map(id => {
      const e = r.mitigations && r.mitigations.get ? r.mitigations.get(id) : null;
      const aid = (e && e.obj && e.obj.attackId) || id;
      const inPlace = eff.mitigations.has(domain + '|' + id) || eff.mitigations.has(domain + '|' + aid);
      return { id: aid, name: (e && e.obj && e.obj.name) || '', inPlace, source: real.has(domain + '|' + id) ? 'you' : 'scenario',
        preventive: !NON_PREVENTIVE.has(aid) };
    });
    const dets = (t.detections || []).map(id => {
      const d = r.detections && r.detections.get ? r.detections.get(id) : null;
      return { id: (d && d.obj && d.obj.attackId) || id, name: (d && d.obj && d.obj.name) || '', inPlace: eff.detections.has(domain + '|' + id) };
    });
    const blockers = mits.filter(m => m.inPlace && m.preventive);
    const awareness = mits.filter(m => m.inPlace && !m.preventive);
    const detIn = dets.filter(d => d.inPlace);
    // step 15: the RELEVANT mitigations (ATT&CK-mapped, preventive — one per M-id) and the modelled block rate of the
    // step (CyberPath.stepRate: None 0 · Baseline c × x · Virtual Patching v on a perimeter step — c / v the user's Control
    // Effectiveness, read at call time). Detections are
    // information only (detectionInPlace); they never change p.
    const seen = new Set();
    const relevant = mits.filter(m => m.preventive && !seen.has(m.id) && seen.add(m.id));
    const mIn = relevant.filter(m => m.inPlace).length, mRel = relevant.length;
    const rate = P().stepRate({ preset, perimeter: !!(node && node.perimeter), mIn, mRel, modelled: true });
    // the deterministic step-12 verdict, kept ONLY for the kill-chain tour's composer (the tour is unchanged in step 15)
    const tourResult = blockers.length ? (detIn.length ? 'blocked-alerted' : 'blocked') : (detIn.length ? 'detected' : 'foothold');
    return { result: 'attempt', tourResult, blockers, awareness, detections: detIn, relevant, mTotal: mits.length, xTotal: dets.length,
      p: rate.p, x: rate.x, mIn, mRel, pSource: rate.pSource, detectionInPlace: detIn.length > 0,
      unmapped: mits.length === 0 && dets.length === 0, attackId: t.tech ? t.tech.attackId : '', techName: t.tech ? t.tech.name : '' };
  }

  // memoised per (estate, posture, scenario, objective) — a scenario switch or a step never recomputes needlessly
  let routeCache = { key: null, map: new Map() };
  function planFor(preset) {
    const sub = routeGraph();
    if (!sub) return null;
    const sf = routeSurface();
    // CTRLEFF: the coefficients are part of the key — a new Control Effectiveness re-plans (the max-chance route may change)
    const key = [state.estate && state.estate.seed, state.profileKey, state.inPlace, state.routeObjective, state.routeOrigin, effKey()].join('|');
    if (routeCache.key !== key || routeCache.estate !== state.estate || routeCache.inPlace !== state.inPlace || routeCache.sf !== sf || routeCache.rbd !== state.resultByDomain) {
      routeCache = { key, estate: state.estate, inPlace: state.inPlace, sf, rbd: state.resultByDomain, map: new Map() };
    }
    if (!routeCache.map.has(preset)) {
      // seqcons: over the shared surface — one exposure point, its crown jewel, each step judged with ITS technique
      const opts = sf ? { surface: sf.surface, originId: state.routeOrigin, objectiveId: state.routeObjective,
        defaultObjective: id => tmObjectiveFor(id, sf), techVerdict: (n, a) => techniqueVerdict(n, { attackId: a }, preset) }
        : { objectiveId: state.routeObjective };
      const run = P().planRun(sub, n => pathVerdict(n, preset), opts);
      if (sf && run) {
        run.surfaceMode = sf.mode;
        run.surfaceReason = sf.reason;
        // each step's KEV examples: the threat model's own (saved with the run) — else worked out here, same function
        const keep = sf.mode === 'threat-model' && savedKevOk(sf.surface);
        for (const h of run.hops || []) {
          const node = estateNodeById(h.id);
          const tech = (h.step && h.step.technique) || (h.verdict && h.verdict.attackId) || '';
          h.kev = h.role === 'origin' || (node && node.elemType === 'entity') ? { status: 'no-technique', cves: [], classLabel: '', hop: true }
            : hopKev(node, tech, keep && h.step && h.step.technique ? h.step.cves : null);
        }
        const seq = run.origin && run.objective ? tmSeqFor(run.origin.id, run.objective.id, sf) : null;
        run.tmSeq = seq;
        run.differs = !!(seq && run.outcome && run.outcome.kind === 'modelled' && !sameAsSeq(run, seq));
        // an exposure point with no sequence of its own, covered by another's path: where its route joins that sequence
        run.joins = !seq && run.outcome && run.outcome.kind === 'modelled' ? joinOf(run, sf) : null;
      }
      routeCache.map.set(preset, run);
    }
    return routeCache.map.get(preset);
  }
  const labelOfId = id => { const n = estateNodeById(id); return n ? n.label : id; };
  function routeOrder() {
    const run = planFor(state.preset);
    return (run && run.supported ? run.hops.map(h => h.id) : []).concat([OUTCOME_STEP]);
  }
  function scenarioWords(preset) {
    const lab = M.presetLabel ? M.presetLabel(preset) : preset;
    return (M.FORCED_PRESETS && M.FORCED_PRESETS.has(preset)) ? lab + ' (hypothetical)' : lab;
  }
  function routeStepInfo(id) {
    const run = planFor(state.preset);
    if (!run) return null;
    const i = run.hops.findIndex(h => h.id === id);
    const hop = i >= 0 ? run.hops[i] : null;
    const nRated = run.hops.filter(x => x.role !== 'origin').length;
    const kRated = i >= 0 ? run.hops.slice(0, i + 1).filter(x => x.role !== 'origin').length : 0;
    return {
      // n/of count the route's steps (incl. the starting point); hopNo/hops count the REAL hops (the starting point is
      // not one) — the walk labels use the hop numbers so "4 steps" never reads as 4 evaluated elements. A carrier network
      // crossed on the way is an external party too (not rated): its hopNo is the rated hop it follows (afterHop).
      hop: hop ? Object.assign({}, hop, { n: i + 1, of: run.hops.length, hopNo: hop.role === 'origin' ? 0 : kRated, afterHop: kRated,
        hops: nRated, viaLabel: hop.via ? labelOfId(hop.via) : '' }) : null,
      hopsTotal: run.hops.filter(x => x.role !== 'origin').length,
      outcomeText: outcomeOf(run), outcome: run.outcome, scenario: scenarioWords(state.preset),
      objectiveLabel: run.objective ? labelOfId(run.objective.id) : '', replanned: !!state.walk.replanned,
      // step 15: the route's cumulative modelled rates (the user's model) and this step's rate in words
      pStop: run.pStop, pReach: run.pReach, rateLine: hop ? rateLine(hop) : '',
      // step 16: the Security Analyst's running line (the actor's chance of still succeeding) and the concluding line
      sigmaLine: hop ? P().runningLine(Object.assign(runningOf(run, i, hop.transit ? 'external party (after hop ' + kRated + ' of ' + nRated + '; not rated)'
        : hop.role === 'origin' ? 'start (before hop 1/' + nRated + ')' : null, kRated, nRated), { midway: !!hop.transit })) : '',
      successLine: !hop && run.supported && run.outcome && run.outcome.kind === 'modelled'
        ? P().successLine({ endLabel: run.objective ? labelOfId(run.objective.id) : 'the objective', ps: evalRates(run.hops), scenario: scenarioWords(state.preset) }) : '',
    };
  }
  /** Step 15 addendum: the rates of the evaluated steps (an origin has none; a not-modelled step has rate 0). */
  function evalRates(hops) { return hops.filter(x => x.role !== 'origin').map(x => x.p || 0); }
  /** Step 15 addendum: the runningLine input for hop i of a run (k / n = the step's number / the step count shown). */
  function runningOf(run, i, label, k, n) {
    const h = run.hops[i];
    return { k, n, label, result: h.role === 'origin' ? 'origin' : h.result, ps: evalRates(run.hops.slice(0, i + 1)) };
  }
  function outcomeStepInfo() {
    const w = state.walk;
    const route = routeStepInfo(OUTCOME_STEP);
    return {
      active: true, index: w.index, total: w.order.length, id: OUTCOME_STEP, outcomeStep: true,
      label: 'Outcome — ' + (route ? route.scenario : ''), techId: null, attackId: null, name: null, domain: null, tactics: [],
      band: null, bandLabel: '', coverage: null, coverageWords: '', preset: state.preset,
      forced: !!(M.FORCED_PRESETS && M.FORCED_PRESETS.has(state.preset)),
      scenarioForced: !!(M.FORCED_PRESETS && M.FORCED_PRESETS.has(state.preset)),
      presetLabel: M.presetLabel ? M.presetLabel(state.preset) : state.preset,
      telemetry: { strategies: 0, marked: 0, sources: [], dataComponents: [] }, kev: { status: 'no-technique', cves: [] },
      detectionsMapped: false, route,
    };
  }
  /** "Start (then 2 hops)" · "Hop 1 of 2 (+ start, outcome)" · "Outcome (after 2 hops)" — the starting point and the
   *  outcome are walk steps, not evaluated hops. */
  function routeStepLabel(info) {
    const r = info.route || {}, n = r.hopsTotal != null ? r.hopsTotal : 0, h = r.hop;
    if (info.outcomeStep) return 'Outcome (after ' + n + ' hop' + (n === 1 ? '' : 's') + ')';
    if (h && h.transit) return 'Carrier network (after hop ' + h.afterHop + ' of ' + n + '; not rated)';
    if (h && h.role === 'origin') return 'Start (then ' + n + ' hop' + (n === 1 ? '' : 's') + ')';
    if (h) return 'Hop ' + h.hopNo + ' of ' + n + ' (+ start, outcome)';
    return 'Step ' + (info.index + 1) + ' / ' + info.total;
  }
  // a carrier / transit network a route or sequence crosses between sites (MPLS, WAN …): an external party, an assumption
  const TRANSIT_WORDS = 'an external carrier network between your sites, outside your control — the route crosses it (an assumption); not compromised by the model, no rate, no KEV examples';
  // step 15: every walk line says what the rates are (the user's model) and what the route is — step 16: in words only
  // (CTRLEFF: the perimeter rate is the current Control Effectiveness — a function, so every line is current)
  const routeTail = () => ' An ASSUMED route along your data flows (a flow is treated as network reach); the rates are the model you set (a step’s chance of being stopped grows with the share of its relevant mitigations in place; Virtual Patching, hypothetical: ' + vpPct() + ' on perimeter steps) — an assumption, not a measured likelihood. Nothing is executed.';
  function routeNowText(info) {
    if (info.outcomeStep) return 'Outcome under ' + info.route.scenario + ': ' + info.route.outcomeText + routeTail();
    const h = info.route && info.route.hop;
    if (!h) return (info.label || info.id) + '.' + routeTail();
    if (h.transit) return 'Crossing a carrier network under ' + info.route.scenario + ' — ' + (info.label || info.id) + ', after hop ' + h.afterHop + ' of ' + h.hops
      + ': ' + TRANSIT_WORDS + '.' + routeTail();
    return (h.role === 'origin' ? 'Start of the route' : 'Hop ' + h.hopNo + ' of ' + h.hops) + ' under ' + info.route.scenario + ' — ' + (info.label || info.id) + ': '
      + rateLine(h) + (h.detectionInPlace ? '; a detection you marked is in place — an alert would plausibly be raised' : '')
      + (h.againstFlow ? ' (moved against the data-flow direction — an assumption)' : h.assumedDir ? ' (along a data flow whose direction wasn’t drawn — an assumption)' : '') + '.' + routeTail();
  }
  /** Scenario / objective changed mid-walk: re-plan, keep the shared prefix of the old and new routes. */
  function replanWalk() {
    const w = state.walk;
    const oldOrder = w.order.slice(), oldId = w.order[w.index];
    const oldOutcome = w.lastOutcome || '';
    const order = routeOrder();
    const same = oldOrder.length === order.length && oldOrder.every((x, i) => x === order[i]);
    if (oldId === OUTCOME_STEP) w.index = order.length - 1;            // stay on the Outcome step (compare outcomes there)
    else if (!same) {
      let k = 0;
      while (k <= w.index && k < order.length && oldOrder[k] === order[k] && order[k] !== OUTCOME_STEP) k++;
      w.index = Math.max(0, Math.min(order.length - 1, k > 0 ? k - 1 : 0));
    }
    w.order = order;
    // rebuild the KEV tags earned on the hops already walked (step 15: every evaluated step is an attempt and carries its
    // KEV examples; never the starting point or a step the model cannot evaluate)
    w.visited = new Map();
    const run = planFor(state.preset);
    for (let i = 0; i < w.index; i++) {
      const h = run && run.hops[i];
      if (!h) continue;
      // seqcons: the step's own KEV examples (its technique), as the walk showed them
      w.visited.set(h.id, h.result === 'attempt' && h.kev ? h.kev.cves : []);
    }
    const outKey = run && run.outcome ? [state.preset, run.outcome.objectiveId, run.outcome.kind, run.outcome.atId, run.hops.map(h => h.id).join('>'), run.pStop].join('|') : '';
    w.replanned = !same || outKey !== oldOutcome;   // print "route re-planned" only when the route or its outcome changed
    w.lastOutcome = outKey;
    renderWalkStep(false);
    w.replanned = false;
    markRouteList();
  }

  // ---- the wire-view route overlay (decoration; the step table in the panel is the text equivalent) ----
  // step 15: each step's badge is its modelled block rate (e.g. "◑ 64%"), coloured by band (0 = gap, (0, 0.5),
  // [0.5, 0.9), ≥ 0.9) with the band glyph + the percentage as the forced-colors text carrier; the segment INTO a step
  // takes that step's band. aria-labels say the rate and the mitigation share in words.
  function routeDecorate(canvas, sub, layout) {
    const run = activeRun();   // decorate every board: draw the hops whose ends sit on it (step 14: the route OR a TM sequence)
    if (!run || !run.supported) return;
    const seq = run.source === 'tmseq';
    const NS = 'http://www.w3.org/2000/svg';
    const vb = layout.viewBox;
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('class', 'cs-routelayer');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('viewBox', '0 0 ' + vb.w + ' ' + vb.h);
    svg.setAttribute('preserveAspectRatio', 'none');
    run.hops.forEach((h, i) => {
      if (!h.via) return;
      const a = layout.positions.get(h.via), b = layout.positions.get(h.id);
      if (!a || !b) return;
      const ln = document.createElementNS(NS, 'line');
      ln.setAttribute('x1', a.gx); ln.setAttribute('y1', a.gy); ln.setAttribute('x2', b.gx); ln.setAttribute('y2', b.gy);
      ln.setAttribute('class', 'cs-rseg cs-rseg-' + (h.transit ? 'transit' : P().rateBand(h.p)) + (h.noFlow ? ' cs-rseg-noflow' : ''));
      ln.setAttribute('data-step', String(i));
      ln.setAttribute('vector-effect', 'non-scaling-stroke');
      svg.appendChild(ln);
    });
    canvas.insertBefore(svg, canvas.querySelector('.cs-wnodes'));
    canvas.classList.add('cs-route-active');   // elements off the route fade, so the route never seems to pass through them
    const goal = run.objective ? run.objective.id : null;
    const evaluated = run.hops.filter(x => x.role !== 'origin');
    canvas.querySelectorAll('.cs-wnode').forEach(btn => {
      const id = btn.dataset.node;
      const i = run.hops.findIndex(h => h.id === id);
      if (id === goal) btn.classList.add('cs-r-goal');
      if (i < 0) { if (id === goal && !seq) btn.setAttribute('aria-label', btn.getAttribute('aria-label') + ' Modelled-route objective (★).'); return; }
      const h = run.hops[i];
      btn.classList.add('cs-r-on');
      btn.dataset.rres = h.result;
      btn.dataset.rstep = String(i);
      const tile = btn.querySelector('.cs-wtile');
      if (h.role === 'origin' && h.transit) {
        if (tile) tile.append(el('span', { class: 'cs-rbadge', 'aria-hidden': 'true', data: { band: 'origin' } }, '⇄'));
        btn.setAttribute('aria-label', btn.getAttribute('title') + (seq
          ? ' — Threat model sequence ' + run.seq.id + ', step ' + (i + 1) + ' of ' + run.hops.length + ' under ' + scenarioWords(state.preset) + ': '
          : ' — on the modelled route under ' + scenarioWords(state.preset) + ': ') + TRANSIT_WORDS + '.');
        return;
      }
      if (h.role === 'origin') {
        if (tile) tile.append(el('span', { class: 'cs-rbadge', 'aria-hidden': 'true', data: { band: 'origin' } }, '⇢'));
        // the starting point is never evaluated: no coverage verdict and no rate in its name (its board badge is hidden in CSS)
        btn.setAttribute('aria-label', btn.getAttribute('title') + (seq
          ? ' — Threat model sequence ' + run.seq.id + ', step ' + (i + 1) + ' of ' + run.hops.length + ' under ' + scenarioWords(state.preset)
            + ': an external party you drew — a starting point outside your control, not evaluated and given no rate'
            + (h.verdict.attackId ? ' (the threat model cites ' + h.verdict.attackId + ' here)' : '') + '.'
          : ' — starting point of the modelled route under ' + scenarioWords(state.preset)
            + ' (an external party outside your control; the model does not evaluate it and gives it no rate).'));
        return;
      }
      const band = P().rateBand(h.p);
      btn.dataset.rband = band;
      if (tile) tile.append(el('span', { class: 'cs-rbadge', 'aria-hidden': 'true', data: { band } },
        el('span', { class: 'cs-rbadge-g' }, P().BAND_GLYPH[band]), ' ' + pct(h.p)));
      const k = evaluated.indexOf(h) + 1;
      const reason = seq && h.result === 'not-modelled' ? (h.verdict.reason || 'no technique to judge') : '';
      // a sequence numbers its steps as the walk does (every step of the run, an external party included)
      const where = seq
        ? ' Threat model sequence ' + run.seq.id + ', step ' + (i + 1) + ' of ' + run.hops.length + ' under ' + scenarioWords(state.preset) + ': '
          + (h.verdict.attackId || 'no technique cited') + ' — '
        : ' Modelled route, hop ' + k + ' of ' + evaluated.length + ' under ' + scenarioWords(state.preset) + ': ';
      btn.setAttribute('aria-label', btn.getAttribute('aria-label') + where + rateLine(h, reason)
        + (h.detectionInPlace ? '; a detection you marked is in place' : '')
        + (h.noFlow ? ' (no drawn data flow from the previous step)' : '')
        + (h.kev && h.kev.cves && h.kev.cves.length ? '; KEV catalogue examples for this step’s technique (not checked against your asset): ' + h.kev.cves.map(c => c.id).join(', ') : '')
        + (id === goal ? (seq ? '; the sequence’s last step (★)' : '; the objective (★)') : '') + '.');
    });
    revealRoute(state.walk.active ? state.walk.index : null, canvas);   // the canvas is not in the document yet
  }
  /** Show the route up to the current step while walking (null = the whole planned route, e.g. not walking). */
  function revealRoute(index, root) {
    const scope = root || document;
    const upto = (state.walk.active && (state.walk.mode === 'route' || state.walk.mode === 'tmseq') && index != null) ? index : Infinity;
    scope.querySelectorAll('.cs-rseg').forEach(l => l.classList.toggle('is-shown', +l.dataset.step <= upto));
    scope.querySelectorAll('.cs-wnode.cs-r-on').forEach(b => b.classList.toggle('is-shown', +b.dataset.rstep <= upto));
  }

  // ---- step 15: the shared step table + cumulative row + scenario rows (route panel and sequence panel) ----
  const rateCaption = () => 'Rates are the model you set: a step’s chance of being stopped grows with the share of its relevant mitigations in place (Virtual Patching, hypothetical: ' + vpPct() + ' on perimeter steps), and the chances combine across the steps. An assumption, not a measured likelihood — nothing is executed.';
  /** The relevant mitigations of a step as text nodes: in place (marked by you / added by the scenario), then the rest. */
  function mitCell(h) {
    const v = h.verdict || {};
    if (h.result === 'not-modelled') return [el('span', { class: 'cs-pv-dim' }, '— not modelled')];
    if (!h.mRel) return [el('span', {}, '0 of 0 — no blocking mitigation mapped')];
    const rel = Array.isArray(v.relevant) ? v.relevant : [];
    const inP = rel.filter(m => m.inPlace), out = rel.filter(m => !m.inPlace);
    const kids = [el('strong', {}, h.mIn + ' of ' + h.mRel + ' (' + pct(h.x) + ')')];
    if (inP.length) kids.push(el('span', { class: 'cs-steps-mits' }, ' — ' + inP.map(m => m.id + (m.name ? ' ' + m.name : '')
      + (m.source === 'you' ? ' (marked by you)' : ' (added by the scenario, hypothetical)')).join('; ')));
    if (out.length) kids.push(el('span', { class: 'cs-steps-miss' }, ' · not in place: ' + out.map(m => m.id).join(', ')));
    if (v.awareness && v.awareness.length) kids.push(el('span', { class: 'cs-steps-miss' }, ' · in place but not counted (awareness / recovery type): ' + v.awareness.map(m => m.id).join(', ')));
    return kids;
  }
  /** seqcons: the step's KEV examples — CISA KEV CVEs CTID maps to the step's technique (a product of the element's kind
   *  first, else "not product-specific"); catalogue examples, never a finding about the asset. */
  function kevCell(h) {
    const k = h.kev || {};
    const list = Array.isArray(k.cves) ? k.cves : [];
    const node = estateNodeById(h.id);
    if (node && node.elemType === 'entity') return [el('span', { class: 'cs-pv-dim' }, '— an external party or a person (none shown)')];
    if (!list.length) {
      return [el('span', { class: 'cs-pv-dim' }, k.status === 'no-technique' ? '— no technique, so none'
        : k.status === 'ok' ? 'none — CTID maps no KEV CVE to this technique'
        : k.status === 'not-pulled' ? 'KEV mapping not pulled (Threat Library page)' : 'KEV not mapped for this technique’s domain')];
    }
    const kids = [];
    list.forEach((c, i) => kids.push(i ? ', ' : '', el('span', { class: 'cs-steps-cve', title: (c.name || c.id) + ' — ' + (c.why || 'CTID mapping') + '. ' + (k.notChecked || '') }, c.id)));
    kids.push(el('span', { class: 'cs-steps-note' }, k.tier === 1 ? ' (product-class match — ' + (k.classLabel || 'this kind of element') + ')' : ' (not product-specific)'));
    return kids;
  }
  function detCell(h, preset) {
    const v = h.verdict || {};
    if (h.result === 'not-modelled') return '—';
    if (h.detectionInPlace) return 'yes — ' + (v.detections || []).map(d => d.id + (d.name ? ' ' + d.name : '')).join('; ') + ' (marked by you)';
    if (!v.xTotal) return 'no — none mapped to this technique';
    return preset === 'none' ? 'no (the None scenario sets aside your marked detections)' : 'no';
  }
  /**
   * The step table: one row per evaluated step (# · element · technique · relevant mitigations in place · modelled
   * block rate p · detection marked), then the cumulative row (data-step = the outcome walk step). opts:
   *   { hops, stepIndex(h) → walk index, techCell(h) → [nodes], elNote(h) → string, endLabel, label }
   */
  function stepTable(opts) {
    // the rated steps, and a carrier network crossed on the way (an external party: a row with no rate, no KEV)
    const steps = opts.hops.filter(h => h.role !== 'origin' || h.transit);
    const rated = steps.filter(h => !h.transit);
    // explicit table roles: below 600px the table is laid out as stacked cards (CSS display: block), which would
    // otherwise drop its table semantics; each cell carries its column name for the card label
    const table = el('table', { class: 'cs-steps', role: 'table', 'aria-label': opts.label });
    // the KEV header says what the CVEs are, visibly (not only in the chips' hover titles or the closed rules)
    const COLS = ['#', 'Element', 'Technique', 'Relevant mitigations in place', 'Modelled block rate', 'Detection marked', 'KEV examples (CISA catalogue, not checked against your asset)'];
    table.append(el('thead', { role: 'rowgroup' }, el('tr', { role: 'row' }, ...COLS.map(c => el('th', { scope: 'col', role: 'columnheader' }, c)))));
    const td = (i, attrs, ...kids) => el('td', Object.assign({ role: 'cell', data: { label: COLS[i] } }, attrs || {}), ...kids);
    const tb = el('tbody', { role: 'rowgroup' });
    steps.forEach((h, k) => {
      const node = estateNodeById(h.id);
      if (h.transit) {
        tb.append(el('tr', { class: 'cs-route-li cs-steps-row cs-steps-transit', role: 'row', data: { step: String(opts.stepIndex(h)), res: 'origin', transit: 'true',
          el: h.step ? String(h.step.element) : h.id, tech: (h.step && h.step.technique) || (h.verdict && h.verdict.attackId) || '', cves: '', tiers: '' } },
          td(0, {}, String(opts.numberOf ? opts.numberOf(h) : '—')),
          td(1, {}, labelOfId(h.id), el('span', { class: 'cs-steps-tag' }, ' carrier network'),
            el('span', { class: 'cs-steps-note' }, ' (crossed between your sites — an assumption)')),
          td(2, {}, el('span', {}, (h.step && h.step.technique) || (h.verdict && h.verdict.attackId) || '—'),
            el('span', { class: 'cs-steps-note' }, ' — cited by the threat model; not evaluated')),
          td(3, {}, el('span', { class: 'cs-pv-dim' }, '—')),
          td(4, { class: 'cs-steps-p' }, el('span', { class: 'cs-pv-dim' }, '— external party, not rated')),
          td(5, {}, '—'),
          td(6, { class: 'cs-steps-kev' }, el('span', { class: 'cs-pv-dim' }, '— an external party (none shown)'))));
        return;
      }
      const band = P().rateBand(h.p);
      const kev = h.kev && Array.isArray(h.kev.cves) ? h.kev.cves : [];
      tb.append(el('tr', { class: 'cs-route-li cs-steps-row', role: 'row', data: { step: String(opts.stepIndex(h)), res: h.result, band, p: String(h.p), x: String(h.x), mIn: String(h.mIn), mRel: String(h.mRel), src: h.pSource, el: h.step ? String(h.step.element) : h.id, tech: (h.verdict && h.verdict.attackId) || '',
        cves: kev.map(c => c.id).join(','), tiers: kev.map(c => c.tier).join(',') } },
        td(0, {}, String(opts.numberOf ? opts.numberOf(h) : k + 1)),
        td(1, {}, labelOfId(h.id), node && node.perimeter ? el('span', { class: 'cs-steps-tag' }, ' perimeter') : null,
          opts.elNote && opts.elNote(h) ? el('span', { class: 'cs-steps-note' }, ' ' + opts.elNote(h)) : null),
        td(2, {}, ...opts.techCell(h)),
        td(3, {}, ...mitCell(h)),
        td(4, { class: 'cs-steps-p' }, el('span', { class: 'cs-pband', data: { band }, 'aria-hidden': 'true' }, P().BAND_GLYPH[band]), ' ',
          el('strong', {}, pct(h.p)), (() => {   // step 16: words only under the rate (never its formula)
            const w = h.result === 'not-modelled' ? 'not modelled — a gap, not protection' : rateNote(h);
            return w ? el('span', { class: 'cs-steps-f' }, ' (' + w + ')') : null;
          })()),
        td(5, {}, detCell(h, state.preset)),
        td(6, { class: 'cs-steps-kev' }, ...kevCell(h))));
    });
    table.append(tb);
    const c = P().cumulative(rated.map(h => h.p));
    table.append(el('tfoot', { role: 'rowgroup' }, el('tr', { class: 'cs-route-li cs-route-final cs-steps-cum', role: 'row', data: { step: String(opts.finalStep), pstop: String(c.pStop), preach: String(c.pReach) } },
      el('td', { colspan: '7', role: 'cell' },
        el('strong', {}, 'Modelled chance the defence stops it somewhere: ' + P().fmtStop(c.pReach)), ' · ',
        el('strong', {}, 'chance it reaches ' + opts.endLabel + ': ' + pct(c.pReach)),
        el('span', { class: 'cs-steps-over' }, ' — over ' + rated.length + ' step' + (rated.length === 1 ? '' : 's') + (rated.length !== steps.length ? ' (the carrier network is not rated)' : '') + '; the model you set, not a measured likelihood.')))));
    return el('div', { class: 'cs-steps-wrap', tabindex: '0', role: 'region', 'aria-label': opts.label + ' (scrolls sideways on a narrow screen)' }, table);
  }
  /** The scenario rows (None / Baseline / Virtual Patching), each with its stop / reach chances — a pressed-button group in
   *  sync with the ladder. runOf(presetId) → run; extra(run, presetId) → extra words. */
  function scenarioRows(label, runOf, endLabelOf, extra) {
    const grp = el('div', { class: 'cs-route-cmp', role: 'group', 'aria-label': label });
    const btns = [];
    M.PRESETS.forEach(p => {
      const rr = runOf(p.id);
      const on = state.preset === p.id;
      const ok = rr && rr.supported && rr.outcome && rr.outcome.kind === 'modelled';
      const b = el('button', { type: 'button', class: 'cs-route-row', 'aria-pressed': String(on), tabindex: on ? '0' : '-1',
        data: { preset: p.id, kind: rr && rr.outcome ? rr.outcome.kind : '', band: ok ? P().rateBand(rr.outcome.pStop) : '', pstop: ok ? String(rr.outcome.pStop) : '', preach: ok ? String(rr.outcome.pReach) : '' },
        on: { click: () => { setPreset(p.id); const f = document.querySelector('.cs-route-row[data-preset="' + p.id + '"]'); if (f) f.focus(); } } },
        el('span', { class: 'cs-route-sc' }, scenarioWords(p.id)),
        el('span', { class: 'cs-route-out' }, ok
          ? 'stops it somewhere ' + P().fmtStop(rr.outcome.pReach) + ' · reaches ' + endLabelOf(rr) + ' ' + pct(rr.outcome.pReach) + (extra ? extra(rr, p.id) : '')
          : (rr ? (rr.source === 'tmseq' ? '' : outcomeOf(rr, p.id)) : '')));
      btns.push(b); grp.append(b);
    });
    grp.addEventListener('keydown', e => {
      const idx = btns.indexOf(document.activeElement);
      if (idx < 0) return;
      let nx = idx;
      if (e.key === 'ArrowDown' || e.key === 'ArrowRight') nx = (idx + 1) % btns.length;
      else if (e.key === 'ArrowUp' || e.key === 'ArrowLeft') nx = (idx - 1 + btns.length) % btns.length;
      else return;
      e.preventDefault();
      const id = M.PRESETS[nx].id;
      setPreset(id);
      const f = document.querySelector('.cs-route-row[data-preset="' + id + '"]'); if (f) f.focus();
    });
    return grp;
  }

  // ---- the route panel: objective, the step table + cumulative, the scenarios side by side, the rules ----
  function renderRoutePanel() {
    const host = $('#csRoute');
    if (!host) return;
    if (state.walk.mode === 'tmseq') { renderSeqPanel(host); return; }
    host.setAttribute('aria-label', 'Modelled route');
    host.hidden = !state.estate;
    const kids = [el('h2', { class: 'cs-route-h' }, 'Modelled route — breach → pivot → objective')];
    kids.push(el('p', { class: 'cs-route-cap' }, 'An ASSUMED route along your data flows (the model treats a flow as network reach) — the route the adversary is most likely to get through under the block rates you set; not a verified attack path, a test result or a prediction. Nothing is executed.'));
    if (!routeAvailable()) {
      kids.push(el('p', { class: 'cs-route-na', id: 'csRouteNA' }, routeUnavailableReason()));
      host.replaceChildren(...kids);
      return;
    }
    const run = planFor(state.preset);
    const sf = routeSurface();
    const surf = !!(run && run.source === 'surface');
    // seqcons: the exposure point (origin) picker — every external group / network you drew, each its own route; one a
    // route cannot start at is listed with why
    if (surf) {
      const seqs = surfaceSeqs(sf);
      const osel = el('select', { id: 'csRouteOrigin', class: 'cs-route-sel', on: { change: e => setRouteOrigin(e.target.value) } });
      (run.points || []).forEach(pt => {
        const mine = seqs.filter(q => q.origin && q.origin.id === pt.id).map(q => q.id);
        const shared = sharedOf(pt.id, sf);
        const tail = pt.why ? ' — no route: ' + pt.why
          : sf && sf.mode === 'threat-model' ? (mine.length ? ' · threat-model sequence' + (mine.length === 1 ? ' ' : 's ') + mine.join(', ')
            : shared.length ? ' · covered by ' + sharedWords(shared)
            : ' · no threat-model sequence (' + uncoveredWhy(sf, pt.id) + ')') : '';
        osel.append(el('option', { value: pt.id, disabled: !!pt.why, data: { why: pt.why || '' } }, pt.id + ' · ' + pt.label + ' — ' + (pt.network ? 'the Internet (a public network)' : ORIGIN_KIND[pt.kind] || pt.kind)
          + (pt.tier ? ' (' + pt.tier + ')' : '') + tail));
      });
      if (run.origin) osel.value = run.origin.id;
      kids.push(el('div', { class: 'cs-route-objrow' }, el('label', { for: 'csRouteOrigin' }, 'Exposure point'), osel));
      const none = (run.points || []).filter(pt => pt.why);
      if (none.length) kids.push(el('p', { class: 'cs-route-note', id: 'csRouteUncovered' }, 'No route starts at ' + none.map(pt => pt.id + ' ' + pt.label + ' (' + pt.why + ')').join('; ') + '.'));
      if (sf && sf.mode !== 'threat-model') kids.push(el('p', { class: 'cs-route-note', id: 'csRouteNoTm', role: 'note' },
        'Exposure points and crown jewels follow Threat Modeling’s rules, but there is ' + NO_TM_SURFACE + (sf.reason ? ' (' + sf.reason + ')' : '')
        + '. Until then any data flow is a move and each step is judged with the technique this tool assigned to the element.'));
    }
    // objective picker (the crown jewels, then the other candidates; the default is the threat model's for this origin)
    const sel = el('select', { id: 'csRouteObj', class: 'cs-route-sel', on: { change: e => setRouteObjective(e.target.value) } });
    (run.objectives || []).forEach((o, i) => {
      const reach = !surf || !run.origin || run.origin.reach.has(o.id);
      const def = surf ? o.id === run.defaultObjectiveId : i === 0;
      sel.append(el('option', { value: o.id, disabled: !reach }, (o.kind === 'crown-jewel' ? '★ ' : '') + labelOfId(o.id)
        + (surf && o.kind === 'crown-jewel' ? ' — crown jewel' + (o.why && /^word:/.test(o.why) ? ' (“' + o.why.slice(5) + '” in its purpose or sensitivity)' : o.why === 'flag' ? ' (flagged)' : '') : '')
        + (def ? (surf ? (sf && sf.mode === 'threat-model' && tmObjectiveFor(run.origin.id, sf) === o.id ? ' (default — the threat model’s crown jewel for this exposure point)' : ' (default — the most sensitive crown jewel it reaches)') : ' (default — most sensitive)') : '')
        + (reach ? '' : ' — not reachable from this exposure point over valid moves')));
    });
    if (run.objective) sel.value = run.objective.id;
    kids.push(el('div', { class: 'cs-route-objrow' }, el('label', { for: 'csRouteObj' }, 'Objective'), sel));
    const objLabel = run.objective ? labelOfId(run.objective.id) : 'the objective';
    if (run.outcome && run.outcome.kind === 'modelled') {
      const origin = run.hops[0] && run.hops[0].role === 'origin' ? run.hops[0] : null;
      const insider = !origin && surf && run.hops[0] && run.origin && run.origin.element === run.hops[0].id;
      // the starting point: walk step 0, not an evaluated step (no rate)
      if (origin) kids.push(el('p', { class: 'cs-route-li cs-route-start', data: { step: '0', res: 'origin' } },
        (surf ? 'Starts from exposure point ' + run.origin.id + ', ' : 'Starts next to ') + labelOfId(origin.id) + ' — an external party outside your control: a starting point, not compromised, no rate.'));
      else if (surf && run.origin) kids.push(el('p', { class: 'cs-route-start' }, 'Starts from exposure point ' + run.origin.id + ', ' + run.origin.label
        + (insider ? ' — a person inside your boundary on a management path: the model does not evaluate this step (block rate 0% — a gap, not protection).'
          : run.origin.implied ? ' — an external network the diagram does not draw; its first step is the element it reaches.' : ' — outside your system; its first step is the element it sends to.')));
      kids.push(stepTable({
        hops: run.hops, label: 'Modelled route under ' + scenarioWords(state.preset) + ' — one row per evaluated step',
        stepIndex: h => run.hops.indexOf(h), finalStep: run.hops.length, endLabel: objLabel,
        numberOf: h => (h.transit ? '—' : String(run.hops.filter(x => x.role !== 'origin').indexOf(h) + 1)),
        techCell: h => {
          const v = h.verdict || {};
          if (h.result === 'not-modelled') {
            if (v.why === 'insider') return [el('span', { class: 'cs-pv-dim' }, 'a person inside your boundary — not evaluated')];
            if (v.why === 'tm') return [el('span', {}, (v.attackId || (h.step && h.step.technique) || 'no technique')), el('span', { class: 'cs-steps-note' }, ' — not modelled: ' + (v.reason || 'no technique to judge'))];
            return [el('span', { class: 'cs-pv-dim' }, 'no in-scope technique — not evaluated')];
          }
          return [el('span', {}, seqTechWords(v)), h.step && h.step.name && h.stepRole === 'entry' ? el('span', { class: 'cs-seq-title' }, ' · ' + h.step.name) : null];
        },
        elNote: h => (h.againstFlow ? '(against the data-flow direction — an assumption)' : h.assumedDir ? '(along a data flow whose direction wasn’t drawn — an assumption)' : ''),
      }));
    } else {
      kids.push(el('p', { class: 'cs-route-na cs-route-li cs-route-final', data: { step: String(run.hops.length) } }, el('strong', {}, 'Outcome: '), outcomeOf(run)));
    }
    // seqcons: the threat-model sequence for this exposure point and objective — the same steps under None; another
    // scenario may re-plan, and then the panel says which sequence it differs from
    if (surf && sf && sf.mode === 'threat-model' && run.origin && run.objective) {
      const q = run.tmSeq;
      const J = run.joins;
      const own = surfaceSeqs(sf).filter(x => x.origin && x.origin.id === run.origin.id).map(x => x.id);
      if (own.length > 1) kids.push(el('p', { class: 'cs-route-note', id: 'csRouteSeqs', role: 'note', data: { seqs: own.join(',') } },
        'Exposure point ' + run.origin.id + ' starts threat-model sequences ' + own.join(', ') + ' — one to each crown jewel it reaches; pick the objective to see each.'));
      kids.push(el('p', { class: 'cs-route-note', id: 'csRouteTm', role: 'note', data: { seq: q ? q.id : '', differs: String(!!run.differs), joinSeq: J ? J.seq.id : '', joins: J ? J.from : '', joinsSame: J ? String(J.same) : '' } }, !q
        ? (J ? 'Exposure point ' + run.origin.id + (own.length ? ' has no threat-model sequence to ' + objLabel : ' has no threat-model sequence of its own') + ': its path is the same as threat-model sequence ' + J.seq.id
          + ' from ' + labelOfId(J.from) + ' onward. Its route here joins that sequence at ' + labelOfId(J.from)
          + (J.same ? (J.ownWayIn ? ' (its own way in there) and after it takes the same steps and techniques.' : ' and from there takes the same steps and techniques.') : ' — under ' + scenarioWords(state.preset) + ' it differs from there on: the model finds another way more likely to get through.')
          : 'No threat-model sequence runs from exposure point ' + run.origin.id + ' to ' + objLabel + ' — this route is planned over the same surface (exposure points, crown jewels, valid moves, step techniques).')
        : run.differs
          ? 'Under ' + scenarioWords(state.preset) + ' the most likely route differs from threat-model sequence ' + q.id + ' (' + q.steps.map(x => x.label + (x.technique ? ' ' + x.technique : '')).join(' → ') + '): it takes another path or cites other techniques — the one the model finds most likely to get through under this scenario.'
          : 'The same steps and techniques as threat-model sequence ' + q.id + (q.likelihood ? ' — the threat model rates it ' + q.likelihood.rating : '') + '.'));
    }
    // the scenarios on the same estate (like-for-like) — each scenario's own most likely route
    const activePath = run.hops.map(h => h.id).join('>');
    kids.push(scenarioRows('The modelled route under each scenario — modelled block rates (the model you set), not test results', id => planFor(id),
      () => objLabel,
      rr => (rr.hops.map(h => h.id).join('>') !== activePath ? ' (its most likely route differs from the one shown: ' + rr.hops.filter(h => h.role !== 'origin').map(h => labelOfId(h.id)).join(' → ') + ')'
          + (rr.tmSeq && !rr.differs && rr.outcome && rr.outcome.kind === 'modelled' ? ' — the same steps as threat-model sequence ' + rr.tmSeq.id : '') : '')
        + (rr.differs && rr.tmSeq ? ' — differs from threat-model sequence ' + rr.tmSeq.id : '')));
    kids.push(el('p', { class: 'cs-route-cap cs-rate-cap' }, rateCaption()));
    const realMarked = (state.inPlace.mitigations && state.inPlace.mitigations.size) || (state.inPlace.detections && state.inPlace.detections.size);
    kids.push(el('p', { class: 'cs-route-note' }, 'Scenarios add mitigations only; detections are the ones you marked and do not change a rate. '
      + (realMarked ? '' : 'You have marked no controls, so Baseline equals None. ')
      + 'Each mitigation names whether you marked it or the scenario added it.'));
    const atlasHops = run.hops.map(h => estateNodeById(h.id)).filter(n => n && n.domain === 'atlas');
    if (atlasHops.length) {
      const ev = atlasHops.filter(n => n.techId && state.resultByDomain && state.resultByDomain.atlas);
      const nm = atlasHops.filter(n => ev.indexOf(n) === -1);
      kids.push(el('p', { class: 'cs-route-note' }, 'This route crosses onto your AI / ATLAS board'
        + (ev.length ? ': ' + ev.map(n => n.label).join(', ') + ' ' + (ev.length === 1 ? 'is' : 'are') + ' evaluated with an ATLAS technique' : '')
        + (nm.length ? (ev.length ? '; ' : ': ') + nm.map(n => n.label).join(', ') + ' — no ATLAS technique in your profile, so not modelled (block rate 0%: a gap, not protection)' : '')
        + '. The overlay draws each hop on the board where both of its ends sit.'));
    }
    const wasOpen = !!(host.querySelector('.cs-route-rules') || {}).open;   // a re-render must not collapse what the user opened
    const rules = el('details', { class: 'cs-route-rules' }, el('summary', {}, 'How the route is modelled'));
    if (wasOpen) rules.open = true;
    const ul = el('ul');
    (surf ? P().RULES : (P().RULES_FALLBACK || P().RULES)).forEach(t => ul.append(el('li', {}, t)));
    rules.append(ul);
    kids.push(rules);
    host.replaceChildren(...kids);
    markRouteList();
  }
  function markRouteList() {
    const items = document.querySelectorAll('.cs-route-li');
    const on = state.walk.active && (state.walk.mode === 'route' || state.walk.mode === 'tmseq') ? state.walk.index : -1;
    items.forEach(li => {
      const cur = +li.dataset.step === on;
      if (cur) li.setAttribute('aria-current', 'step'); else li.removeAttribute('aria-current');
    });
  }
  const ORIGIN_KIND = { internet: 'internet users', partner: 'partner', supplier: 'supplier', vendor: 'vendor', 'cloud/ai-service': 'cloud / AI service',
    'other-system': 'other system', transit: 'carrier network', ot: 'OT source', management: 'management path', internal: 'internal user group', other: 'external party' };
  /** Why the threat model drew no sequence from this exposure point (this tab's words for its reason code — never a
   *  STRIDE-LM category name), e.g. over the cap of 12. */
  function uncoveredWhy(sf, id) {
    const u = sf && sf.surface && sf.surface.uncovered && Array.isArray(sf.surface.uncovered.exposurePoints) ? sf.surface.uncovered.exposurePoints : [];
    const x = u.find(y => y && y.id === id);
    return (x && x.why ? P().whyWords(x.whyCode, x.why) : null) || 'its sequence was not kept';
  }
  /** seqcons: start the route at another exposure point; the objective goes back to that exposure point's default. */
  function setRouteOrigin(id) {
    const cur = planFor(state.preset);
    if (cur && cur.origin && cur.origin.id === id && state.routeOrigin === id) return;
    state.routeOrigin = id || null;
    state.routeObjective = null;
    renderBoards({ replan: true });
    const sel = $('#csRouteOrigin'); if (sel) sel.focus();
    const run = planFor(state.preset);
    announce('Exposure point set to ' + (run && run.origin ? run.origin.id + ' ' + run.origin.label : id) + '; objective '
      + (run && run.objective ? labelOfId(run.objective.id) : '—') + '. ' + outcomeOf(run)
      + (run && run.tmSeq ? (run.differs ? ' It differs from threat-model sequence ' + run.tmSeq.id + '.' : ' The same steps as threat-model sequence ' + run.tmSeq.id + '.') : ''));
  }
  function setRouteObjective(id) {
    const cur = planFor(state.preset);
    if (cur && cur.objective && (id || null) !== null && id === cur.objective.id && state.routeObjective === id) return;   // no change
    state.routeObjective = id || null;
    renderBoards({ replan: true });
    const sel = $('#csRouteObj'); if (sel) sel.focus();   // the panel re-renders — keep keyboard focus on the picker
    const run = planFor(state.preset);
    announce('Objective set to ' + labelOfId(run && run.objective ? run.objective.id : id) + '. ' + outcomeOf(run)
      + (run && run.tmSeq ? (run.differs ? ' It differs from threat-model sequence ' + run.tmSeq.id + '.' : ' The same steps as threat-model sequence ' + run.tmSeq.id + '.') : ''));
  }
  // ---------- step 14: THREAT MODEL SEQUENCES — replay the Threat Modeling run's attack sequences, step for step ----------
  // The walk visits exactly the elements of one attack sequence of the user's last Threat Modeling run, in its order,
  // each judged with the technique Threat Modeling CITES at that step (not the technique this tab assigned to the
  // element), under the active scenario — step 15: the same modelled block rate p as the route (c × x; Virtual
  // Patching v on a perimeter step; not modelled → 0 — c / v the user's Control Effectiveness) and the cumulative P_stop = 1 − Π(1 − p). Honesty: an assumed
  // path from the threat model, never verified or predicted; nothing is executed; every rate is the user's model, labelled
  // so (step 16: in words — never a formula on screen); a step this data cannot judge is a gap, never protection; every element, technique and title
  // comes from the saved run or the loaded ATT&CK data.
  const TMS = () => global.CyberTMSeq;
  const seqTail = () => ' An assumed path from your threat model, replayed step for step — not a verified attack path or a prediction; the rates are the model you set (a step’s chance of being stopped grows with the share of its relevant mitigations in place; Virtual Patching, hypothetical: ' + vpPct() + ' on perimeter steps) — an assumption, not a measured likelihood. Nothing is executed.';
  // CTRLEFF: built for the current Control Effectiveness (byte-identical to the fixed text at the defaults)
  const seqRules = () => [
    'Source: the attack sequences of your last Threat Modeling run in this browser — each starts at an exposure point (an external user group, partner, supplier, vendor, service, other system, OT source or management path you drew) and ends at a crown jewel, moving only where a data flow joins two elements and the threat model found a threat that enables the move. The steps, their order, the technique each step cites and its title are the run’s own; this tab adds none and changes none. The Modelled route uses the same surface: under None it is the same as the sequence for its exposure point.',
    'Each step is judged with the technique Threat Modeling cites there — not the technique this tab assigned to the element (the board colours still show that one). A cited technique ATT&CK does not attribute to your selected adversaries is still judged, and labelled “not attributed to your profile in ATT&CK”.',
    'Relevant mitigations of a step: the mitigations ATT&CK (or ATLAS) maps to the cited technique, excluding awareness-, recovery- and assessment-type ones, which are shown but never counted. What matters is the share of them in place on that element under the scenario (no share when none is mapped).',
    'Modelled block rate of a step — the chance the defence stops the adversary there; a mitigation in place does not guarantee a block: None → 0% (your marked controls are set aside); Baseline → the rate grows with the share of the step’s relevant mitigations in place, reaching ' + basePct() + ' when all of them are; Virtual Patching (hypothetical) → ' + vpPct() + ' on a perimeter step, applied by the scenario whatever is in place, and the Baseline rate elsewhere.',
    'Not modelled: a step that cites no technique (an AI sequence of a run saved before this view existed), or one whose technique is in a knowledge base outside this profile’s scope or not in the loaded data → block rate 0% — a gap in the model, NOT protection.',
    'Detections do not change a rate: a detection you marked is shown as information (an alert would plausibly be raised). Response is not modelled.',
    'Cumulative, over the sequence’s steps: the step chances combine into the modelled chance the defence stops it at some step, and the chance it reaches the end of the sequence (together they make 100%). No step is a guaranteed stop, so every step is shown with its rate.',
    'Scenarios: None sets aside the controls you marked; Virtual Patching (hypothetical) adds its mitigations on perimeter elements only and sets a ' + vpPct() + ' block rate on perimeter steps. Scenarios never add detections. Each mitigation says whether you marked it or the scenario added it.',
    'KEV examples per step: the run’s own — CISA Known Exploited Vulnerabilities the CTID mapping links to the step’s technique, a product of the element’s kind first, else technique-only examples marked “not product-specific”; at most 3, newest first (for a run saved before they were kept, worked out here the same way). CISA catalogue examples — not checked against your asset.',
    'Nothing is executed. The rates are the model you set — an assumption, not a measured likelihood, a test result or a prediction — and the sequence is an assumed path from your threat model.',
  ];
  /** The run a sequence view reads: the walk's own snapshot while a sequence walk runs, else the run saved now. */
  // the snapshot a sequence walk replays — set only while a walk runs, or as startWalk sets one up (stopWalk clears it)
  function tmData() { return (state.walk.mode === 'tmseq' && state.walk.tm) ? state.walk.tm : state.tm; }
  let tmMatchCache = { run: null, estate: null, res: null };
  function tmMatch(d) {
    d = d || state.tm;
    if (!TMS() || d.status !== 'ok' || !d.run) return null;
    if (tmMatchCache.run === d.run && tmMatchCache.estate === state.estate) return tmMatchCache.res;
    const res = TMS().matchDiagram(d.run, state.estate);
    tmMatchCache = { run: d.run, estate: state.estate, res };
    return res;
  }
  function tmseqAvailable() {
    if (!TMS() || !state.estate || state.estate.source !== 'drawio' || state.tm.status !== 'ok') return false;
    const m = tmMatch();
    return !!(m && m.ok && state.tm.seqs.length);
  }
  /** Usable for drawing / the panel: available now, or the snapshot an active sequence walk is replaying. */
  function tmseqUsable() {
    if (state.walk.mode === 'tmseq' && state.walk.tm) return true;
    return tmseqAvailable();
  }
  function tmseqUnavailableReason() {
    if (!TMS()) return 'The threat-model sequence reader did not load.';
    if (!state.estate || state.estate.source !== 'drawio') return 'Generated estate — a threat model’s attack sequences run over your diagrammed elements. Upload your architecture or use the example (the diagram you ran Threat Modeling on).';
    const st = state.tm.status;
    if (st === 'loading') return 'Reading your saved Threat Modeling run…';
    if (st === 'unavailable') return 'This browser’s storage (IndexedDB) is not available here, so your saved Threat Modeling run cannot be read.';
    if (st === 'error') return 'Your saved Threat Modeling run could not be read' + (state.tm.error ? ' (' + state.tm.error + ')' : '') + '.';
    if (st !== 'ok') return 'No saved Threat Modeling run in this browser — run Threat Modeling first (on this diagram), then come back.';
    const m = tmMatch();
    if (m && !m.ok) return m.reason;
    if (!state.tm.seqs.length) return 'Your saved Threat Modeling run has no attack sequences to replay.';
    return '';
  }
  /** Re-read the saved run (on load, and whenever the user returns to this tab — Threat Modeling may have run in another). */
  let tmReading = null;
  function refreshTm() {
    const T = TMS();
    if (!T) { state.tm = { status: 'unavailable', run: null, seqs: [], error: '' }; onTmChanged(true); return Promise.resolve(state.tm); }
    if (tmReading) return tmReading;
    let user = '';
    try { user = (global.Auth && typeof global.Auth.user === 'function' && global.Auth.user()) || ''; } catch (_) { user = ''; }
    const p = tmReading = T.readRun(user).then(res => {
      const prev = state.tm;
      const same = prev.status === res.status && ((!prev.run && !res.run)
        || (prev.run && res.run && prev.run.at === res.run.at && prev.run.gen === res.run.gen && prev.run.user === res.run.user));
      if (!same) state.tm = { status: res.status, run: res.run || null, seqs: res.run ? T.sequencesOf(res.run) : [], error: res.error || '' };
      onTmChanged(!same);
      return state.tm;
    }).catch(e => {
      state.tm = { status: 'error', run: null, seqs: [], error: (e && e.message) || String(e) };
      onTmChanged(true);
      return state.tm;
    }).finally(() => { if (tmReading === p) tmReading = null; });
    return p;
  }
  function onTmChanged(changed) {
    if (!state.estate || !document.querySelector('#csBoards')) { syncModeButtons(); return; }
    const was = state.walk.mode;
    settleMode();
    syncModeButtons();
    if (was !== state.walk.mode) {
      renderBoards();
      announce('Threat model sequences are not available: ' + tmseqUnavailableReason() + ' The walk is now the '
        + (state.walk.mode === 'route' ? 'modelled route' : 'kill-chain tour') + '.');
    } else if (changed && state.walk.mode === 'tmseq') {
      renderBoards();   // a new run: redraw the overlay + the panel (an active walk keeps replaying the run it started on)
    } else if (changed && state.walk.mode === 'route') {
      renderBoards({ replan: true });   // seqcons: the route is planned over the run's surface — a new run re-plans it
    }
  }
  function currentSeq() {
    const seqs = tmData().seqs || [];
    return seqs.find(s => s.id === state.walk.seqId) || seqs[0] || null;
  }
  let elNodeCache = { estate: null, map: null, flows: null };
  function seqEstateIndex() {
    if (elNodeCache.estate === state.estate && elNodeCache.map) return elNodeCache;
    const map = new Map(), flows = new Map();
    if (state.estate) {
      for (const sub of state.estate.domains) {
        for (const band of sub.bands) for (const n of band.nodes.concat(band.overflow || [])) if (n.elementRef != null) map.set(String(n.elementRef), n);
      }
      const wires = state.estate.domains.flatMap(s => s.wires || []).concat((state.estate.meta && state.estate.meta.crossWires) || []);
      for (const w of wires) {
        const a = String(w.sourceId), b = String(w.targetId);
        flows.set(a + '>' + b, true);
        if (w.bidirectional) flows.set(b + '>' + a, true);
        if (!flows.has(b + '>' + a)) flows.set(b + '>' + a, false);   // a flow exists, but runs the other way
      }
    }
    elNodeCache = { estate: state.estate, map, flows };
    return elNodeCache;
  }
  const nodeByElement = id => seqEstateIndex().map.get(String(id)) || null;
  /** { any, along }: is there a drawn data flow between two elements, and does one run a → b? */
  function flowBetween(a, b) {
    const f = seqEstateIndex().flows;
    const k1 = String(a) + '>' + String(b), k2 = String(b) + '>' + String(a);
    return { any: f.has(k1) || f.has(k2), along: f.get(k1) === true };
  }
  // the technique a step is judged with, per attack id (cached per loaded results)
  let tmTechCache = { rbd: null, map: new Map() };
  function tmTechnique(attackId, domainHint) {
    if (tmTechCache.rbd !== state.resultByDomain) tmTechCache = { rbd: state.resultByDomain, map: new Map() };
    const T = TMS();
    const a = T ? T.normTech(attackId) : '';
    const key = a + '|' + (domainHint || '');
    if (tmTechCache.map.has(key)) return tmTechCache.map.get(key);
    let res;
    if (!a) res = { entry: null, attackId: '', domain: null, reason: 'the threat model cites no technique at this step' };
    else {
      const domain = domainHint || T.domainOf(a, state.loaded && state.loaded.models);
      const r = state.resultByDomain && state.resultByDomain[domain];
      const title = L && L.domainTitle ? L.domainTitle(domain) : domain;
      if (!r) res = { entry: null, attackId: a, domain, reason: title + ' is not in this profile’s scope (no selected adversary in it, or it is switched off), so ' + a + ' cannot be judged here' };
      else {
        const te = T.techniqueEntry(r, a);
        res = te.entry ? { entry: te.entry, attackId: a, outOfScope: te.outOfScope, domain, r: T.shadowResult(r, te.entry) }
          : { entry: null, attackId: a, domain, reason: a + ' is not in the loaded ' + title + ' data' };
      }
    }
    tmTechCache.map.set(key, res);
    return res;
  }
  /** The chosen sequence judged under one scenario: { source:'tmseq', seq, hops, objective, outcome } (memoised). */
  let seqCache = { seq: null, map: new Map() };
  function seqRun(preset) {
    const seq = currentSeq();
    if (!seq || !state.estate || !TMS()) return null;
    // CTRLEFF: keyed on the coefficients too (a new Control Effectiveness re-judges every step's rate)
    if (seqCache.seq !== seq || seqCache.estate !== state.estate || seqCache.inPlace !== state.inPlace || seqCache.rbd !== state.resultByDomain || seqCache.eff !== effKey()) {
      seqCache = { seq, estate: state.estate, inPlace: state.inPlace, rbd: state.resultByDomain, eff: effKey(), map: new Map() };
    }
    const pre = preset || state.preset;
    if (!seqCache.map.has(pre)) seqCache.map.set(pre, buildSeqRun(seq, pre));
    return seqCache.map.get(pre);
  }
  function buildSeqRun(seq, preset) {
    const N = seq.steps.length;
    // seqcons: each step's KEV examples are the run's own (walk[k].cves, CTID-mapped to the step's technique) when the run
    // was made with the KEV mapping; for a run saved before they were kept, worked out here with the same function
    const d = tmData();
    const keep = savedKevOk(d && d.run && d.run.result ? d.run.result.surface : null);
    const hops = seq.steps.map((s, k) => {
      const node = nodeByElement(s.element);
      const v = node ? techniqueVerdict(node, { attackId: s.technique }, preset)
        : { result: 'not-modelled', why: 'tm', reason: 'this element is not on the diagram shown', attackId: s.technique || '', techName: '', blockers: [], awareness: [], detections: [], relevant: [], mTotal: 0, xTotal: 0,
          p: 0, x: 0, mIn: 0, mRel: 0, pSource: 'not-modelled', detectionInPlace: false };
      if (v.result === 'not-modelled') Object.assign(v, { p: 0, pSource: 'not-modelled' });   // a gap, never protection
      // step 15: a drawn person / party is not a modelled step — an external party is a starting point (no rate, not
      // counted, as on the route); a person inside your boundary is not modelled (rate 0, a gap). The cited technique is kept.
      // a carrier / transit network the sequence crosses (the threat model's 'transit' step) is an external party too
      const transit = s.kind === 'transit';
      // the origin drawn as an element outside the system (the Internet): an external party too, a starting point
      const drawnOrigin = !!s.originStep && !(node && node.elemType === 'entity');
      const ent = !!(node && node.elemType === 'entity') || transit || drawnOrigin;
      // the origin step's party: external or insider by the shared surface's point kind (as the route decides it); a
      // run saved before points carried a kind falls back to the word reading
      const okind = k === 0 && seq.origin && seq.origin.kind ? seq.origin.kind : '';
      const origin = ent && (transit || drawnOrigin || (okind ? !(P() && P().insiderKind(okind)) : !!(P() && P().isOrigin(node))));
      if (ent) {
        const cited = v.attackId || (s.technique || '');
        Object.keys(v).forEach(key => { delete v[key]; });
        Object.assign(v, transit
          ? { result: 'origin', why: 'transit', transit: true, reason: 'an external carrier network between your sites, crossed on the way — an assumption; not evaluated', attackId: cited, techName: '', p: null, pSource: null }
          : origin
          ? { result: 'origin', why: 'origin', reason: 'an external party you drew — a starting point outside your control, not evaluated', attackId: cited, techName: '', p: null, pSource: null }
          : { result: 'not-modelled', why: 'insider', reason: 'a person inside your boundary — not evaluated', attackId: cited, techName: '', p: 0, pSource: 'not-modelled' },
          { x: 0, mIn: 0, mRel: 0, detectionInPlace: false, blockers: [], awareness: [], detections: [], relevant: [], mTotal: 0, xTotal: 0 });
      }
      const prev = k ? seq.steps[k - 1].element : null;
      const f = prev != null ? flowBetween(prev, s.element) : null;
      const prevNode = prev != null ? nodeByElement(prev) : null;
      const kev = ent || !node ? { status: 'no-technique', cves: [], classLabel: '', hop: true }
        : hopKev(node, s.technique, keep && Array.isArray(s.cves) ? s.cves : null);
      return { id: node ? node.id : s.element, via: prev != null ? (prevNode ? prevNode.id : prev) : null, kev,
        role: origin ? 'origin' : k === 0 ? 'entry' : k === N - 1 ? 'objective' : 'pivot', transit, result: v.result, verdict: v, step: s, k: k + 1,
        noFlow: !!(f && !f.any), againstFlow: !!(f && f.any && !f.along),
        p: origin ? null : (v.p || 0), x: v.x || 0, mIn: v.mIn || 0, mRel: v.mRel || 0, pSource: v.pSource, detectionInPlace: !!v.detectionInPlace };
    });
    // step 15: no step is a guaranteed stop — every step carries its modelled rate; the sequence its cumulative rates
    const c = P().cumulative(hops.filter(h => h.role !== 'origin').map(h => h.p));
    const outcome = { kind: 'modelled', at: N - 1, atId: hops[N - 1] ? hops[N - 1].id : null, objectiveId: seq.id + '|' + (hops[N - 1] ? hops[N - 1].id : ''),
      steps: c.n, pStop: c.pStop, pReach: c.pReach };
    return { supported: true, source: 'tmseq', seq, hops, objective: hops.length ? { id: hops[N - 1].id } : null, outcome, preset, pStop: c.pStop, pReach: c.pReach };
  }
  const ctlWords = list => list.map(m => m.id + (m.name ? ' ' + m.name : '') + (m.source === 'you' ? ' (marked by you)' : ' (added by the scenario, hypothetical)')).join('; ');
  function seqOutcomeText(run) {
    if (!run || !run.hops.length) return '';
    const o = run.outcome, lab = labelOfId(run.hops[run.hops.length - 1].id);
    const goal = TMS().goalOf(run.seq.title);
    return 'modelled chance the defence stops it somewhere ' + P().fmtStop(o.pReach) + ' · chance it reaches the end of the sequence (' + lab
      + (goal ? ' — the threat model’s goal: ' + goal : '') + ') ' + pct(o.pReach) + ' over ' + o.steps + (o.steps !== run.hops.length ? ' rated step' + (o.steps === 1 ? '' : 's') + ' of ' + run.hops.length : ' step' + (o.steps === 1 ? '' : 's'))
      + ' (the model you set, not a measured likelihood)';
  }
  /** Step 15 addendum: the end of a sequence in words — its last element, and the threat model's goal when it names one. */
  function seqEndLabel(run) {
    const lab = labelOfId(run.hops[run.hops.length - 1].id), goal = TMS().goalOf(run.seq.title);
    return 'the end of the sequence: ' + lab + (goal ? ' — the threat model’s goal: ' + goal : '');
  }
  /** A step's rate in words, with the threat model's reason for a step it cannot judge. */
  function seqResultWords(h) {
    return rateLine(h, h.result === 'not-modelled' ? (h.verdict.reason || 'no technique to judge') : '')
      + (h.detectionInPlace ? '; a detection you marked is in place — an alert would plausibly be raised' : '');
  }
  function seqTechWords(v) {
    if (!v.attackId) return 'no technique cited';
    return v.attackId + (v.techName ? ' ' + v.techName : '') + (v.outOfScope ? ' (not attributed to your profile in ATT&CK — judged anyway)' : '');
  }
  function tmseqOrder() {
    const run = seqRun(state.preset);
    return run && run.hops.length ? run.hops.map(h => h.id).concat([OUTCOME_STEP]) : [];
  }
  // the current threat profile's picks as [{ attackId, name }], for the profile caveat (cached per load)
  let profileNoteCache = { run: null, loaded: null, text: '' };
  function tmProfileNote() {
    const d = tmData();
    if (!d.run || !TMS()) return '';
    if (profileNoteCache.run === d.run && profileNoteCache.loaded === state.loaded) return profileNoteCache.text;
    const cur = [];
    const lo = state.loaded || {};
    const models = lo.models ? Object.values(lo.models).filter(Boolean) : [];
    for (const k of ['groups', 'software', 'campaigns', 'caseStudies', 'entities', 'atlasSoftware']) {
      for (const id of (lo.selection && lo.selection[k]) || []) {
        let o = null;
        for (const m of models) { o = m.byId && m.byId.get(id); if (o) break; }
        if (o && o.attackId && o.active !== false && !cur.some(x => x.attackId === o.attackId)) cur.push({ attackId: o.attackId, name: o.name || '' });
      }
    }
    const text = TMS().profileNote(d.run, cur);
    profileNoteCache = { run: d.run, loaded: state.loaded, text };
    return text;
  }
  function runDate(run) {
    const t = run && run.at ? new Date(run.at) : null;
    if (!t || isNaN(t)) return 'date not recorded';
    try { return t.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }); } catch (_) { return t.toISOString().slice(0, 16).replace('T', ' '); }
  }
  /** Step 15: the [Σ] input for sequence step idx. The label keeps the threat model's own step number (the table's #
   *  column); when the sequence starts at an external party (not rated), it also says which RATED step this is, so the
   *  running value and the outcome's "n steps" count the same steps. */
  function seqRunningOf(run, idx) {
    const N = run.hops.length, nEval = run.hops.filter(x => x.role !== 'origin').length;
    const kEval = run.hops.slice(0, idx + 1).filter(x => x.role !== 'origin').length;
    const h = run.hops[idx];
    let label = null;
    // a carrier network the sequence crosses is an external party wherever it is — never the start, even before any rated step
    if (nEval !== N) label = 'step ' + (idx + 1) + '/' + N + (h.role !== 'origin' ? ' (rated step ' + kEval + ' of ' + nEval + ')'
      : !nEval ? ' — external party (no rated step in this sequence)'
      : h.transit ? ' — carrier network crossed (external party, after rated step ' + kEval + ' of ' + nEval + '; not rated)'
      : kEval === 0 ? ' — start (before rated step 1 of ' + nEval + ')'
      : ' — external party (after rated step ' + kEval + ' of ' + nEval + '; not rated)');
    return Object.assign(runningOf(run, idx, label, kEval, nEval), { midway: h.role === 'origin' && (kEval > 0 || !!h.transit) });
  }
  function seqRouteInfo(run, idx) {
    const d = tmData(), seq = run.seq, N = run.hops.length;
    const hop = idx != null ? run.hops[idx] : null;
    return {
      source: 'tmseq',
      // (afterRated / ratedTotal: a carrier network crossed — the rated steps before it, of all; as the route words it)
      hop: hop ? Object.assign({}, hop, { n: idx + 1, of: N, hopNo: idx + 1, hops: N, viaLabel: hop.via ? labelOfId(hop.via) : '',
        afterRated: run.hops.slice(0, idx + 1).filter(x => x.role !== 'origin').length, ratedTotal: run.hops.filter(x => x.role !== 'origin').length }) : null,
      hopsTotal: N, outcomeText: seqOutcomeText(run), outcome: run.outcome, scenario: scenarioWords(state.preset),
      objectiveLabel: run.objective ? labelOfId(run.objective.id) : '', replanned: false,
      pStop: run.pStop, pReach: run.pReach, rateLine: hop ? rateLine(hop, hop.result === 'not-modelled' ? (hop.verdict.reason || 'no technique to judge') : '') : '',
      // step 16: the Security Analyst's running line — the actor's chance of still succeeding (numbered as the table's #
      // column) — and the concluding line at the Outcome step
      sigmaLine: hop ? P().runningLine(seqRunningOf(run, idx)) : '',
      successLine: !hop && N ? P().successLine({ endLabel: seqEndLabel(run), ps: evalRates(run.hops), scenario: scenarioWords(state.preset), ofTotal: N }) : '',
      tm: { seqId: seq.id, seqTitle: seq.title, ai: seq.ai, stepTitle: hop ? hop.step.title : '', kind: hop ? hop.step.kind : '',
        outOfScope: !!(hop && hop.verdict.outOfScope), reason: hop && hop.result === 'not-modelled' ? (hop.verdict.reason || '') : '',
        noFlow: !!(hop && hop.noFlow),
        runAt: d.run ? d.run.at : null, profileNote: tmProfileNote(), fromNarrative: !!seq.fromNarrative },
    };
  }
  /** seqcons: a walk step judged with an explicit technique (a route step's or a threat-model sequence step's) — the
   *  technique's coverage, telemetry and tactics under the active scenario, the step's KEV examples, its route info. */
  function techStepInfo(node, attackId, o) {
    const w = state.walk;
    const res = tmTechnique(attackId);
    const entry = res.entry, r = res.r || null, tech = entry ? entry.tech : null;
    const tnode = node && entry ? Object.assign({}, node, { techId: tech.id, domain: res.domain }) : null;
    const cov = tnode ? M.nodeCoverage(tnode, r, state.preset, state.inPlace, activeDomains(), scopeOf(node)) : null;
    const band = node ? node.band : null;
    const bm = (M.bandMeta && typeof band === 'number') ? M.bandMeta(band) : null;
    return {
      active: true, index: o.index, total: w.order.length, id: o.id,
      techId: tech ? tech.id : null,
      attackId: tech ? (tech.attackId || null) : (res.attackId || null),
      name: tech ? (tech.name || null) : null,
      label: node ? node.label : o.label,
      domain: res.domain || (node ? node.domain : null),
      tactics: tech && Array.isArray(tech.tactics) ? tech.tactics.slice() : [],
      band, bandLabel: bm ? bm.label : '',
      coverage: cov ? cov.state : null,
      coverageWords: cov ? cov.inWords : '',
      preset: state.preset,
      forced: !!(cov && M.FORCED_PRESETS && M.FORCED_PRESETS.has(state.preset) && Array.isArray(cov.scenarioAdded) && cov.scenarioAdded.length),
      scenarioAdded: cov && Array.isArray(cov.scenarioAdded) ? cov.scenarioAdded.slice() : [],
      scenarioForced: !!(M.FORCED_PRESETS && M.FORCED_PRESETS.has(state.preset)),
      perimeter: !!(node && node.perimeter),
      elemType: node ? (node.elemType || '') : '',
      sigma: state.sigma,
      presetLabel: M.presetLabel ? M.presetLabel(state.preset) : state.preset,
      telemetry: tnode ? telemetryFor(tnode, entry, r) : { strategies: 0, marked: 0, sources: [], dataComponents: [] },
      kev: o.kev || { status: 'no-technique', cves: [], classLabel: '' },
      detectionsMapped: !!(entry && Array.isArray(entry.detections) && entry.detections.length),
      route: o.route,
      tourVerdict: null,
    };
  }
  function tmseqStepInfo(idx) {
    const run = seqRun(state.preset);
    const hop = run && run.hops[idx];
    if (!hop) return { active: false };
    const node = estateNodeById(hop.id) || nodeByElement(hop.step.element);
    return techStepInfo(node, hop.step.technique, { index: idx, id: hop.id, label: hop.step.label, kev: hop.kev, route: seqRouteInfo(run, idx) });
  }
  function tmseqOutcomeInfo() {
    const w = state.walk, run = seqRun(state.preset);
    const route = run ? seqRouteInfo(run, null) : null;
    return {
      active: true, index: w.index, total: w.order.length, id: OUTCOME_STEP, outcomeStep: true,
      label: 'Outcome — ' + (route ? route.scenario : ''), techId: null, attackId: null, name: null, domain: null, tactics: [],
      band: null, bandLabel: '', coverage: null, coverageWords: '', preset: state.preset,
      forced: !!(M.FORCED_PRESETS && M.FORCED_PRESETS.has(state.preset)),
      scenarioForced: !!(M.FORCED_PRESETS && M.FORCED_PRESETS.has(state.preset)),
      presetLabel: M.presetLabel ? M.presetLabel(state.preset) : state.preset,
      telemetry: { strategies: 0, marked: 0, sources: [], dataComponents: [] }, kev: { status: 'no-technique', cves: [] },
      detectionsMapped: false, route,
    };
  }
  /** "Step 2 of 5 (+ outcome)" · "Outcome (after 5 steps)". */
  function seqStepLabel(info) {
    const n = info.route ? info.route.hopsTotal : 0;
    if (info.outcomeStep) return 'Outcome (after ' + n + ' step' + (n === 1 ? '' : 's') + ')';
    // a carrier network the sequence crosses: an external party, not rated (as the ops label and the route word it)
    const h = info.route ? info.route.hop : null;
    if (h && h.transit) return 'Step ' + (info.index + 1) + ' of ' + n + ' — carrier network (after rated step ' + (h.afterRated || 0) + ' of ' + (h.ratedTotal || 0) + '; not rated)';
    return 'Step ' + (info.index + 1) + ' of ' + n + ' (+ outcome)';
  }
  function seqNowText(info) {
    const r = info.route, tm = r.tm;
    if (info.outcomeStep) return 'Outcome of threat model sequence ' + tm.seqId + ' under ' + r.scenario + ': ' + r.outcomeText + '.' + seqTail();
    const h = r.hop;
    return 'Sequence ' + tm.seqId + ', step ' + h.hopNo + ' of ' + h.hops + ' under ' + r.scenario + ' — ' + (info.label || info.id) + ' · '
      + seqTechWords(h.verdict) + (tm.stepTitle ? ' (“' + tm.stepTitle + '”)' : '') + ': ' + seqResultWords(h)
      + (h.noFlow ? ' (no drawn data flow from the previous step)' : h.againstFlow ? ' (against the data-flow direction)' : '') + '.' + seqTail();
  }
  /** A scenario change re-judges the same steps: rebuild the KEV tags earned on the steps already walked. */
  function seqRevisit() {
    const w = state.walk, run = seqRun(state.preset);
    w.visited = new Map();
    for (let i = 0; i < w.index && run && i < run.hops.length; i++) {
      const h = run.hops[i];
      // step 15: every evaluated step is an attempt; seqcons: its KEV examples are the step's own
      w.visited.set(h.id, h.result === 'attempt' && h.kev ? h.kev.cves : []);
    }
  }
  /** The run the overlay draws: the modelled route in route mode, the chosen TM sequence in sequence mode. */
  function activeRun() {
    if (state.walk.mode === 'route') return routeGraph() ? planFor(state.preset) : null;
    if (state.walk.mode === 'tmseq') return tmseqUsable() ? seqRun(state.preset) : null;
    return null;
  }
  function setSeq(id) {
    const seqs = tmData().seqs || [];
    if (!seqs.some(s => s.id === id)) return;
    const cur = currentSeq();
    state.walk.seqId = id;
    if (cur && cur.id === id) return;
    const wasActive = state.walk.active && state.walk.mode === 'tmseq';
    const snap = wasActive ? state.walk.tm : null;   // the picker lists the run this walk replays: keep replaying it
    if (wasActive) { stopWalk(); startWalk(snap); }   // the picker change restarts the walk at step 1
    if (state.estate) renderBoards();
    const sel = $('#csSeqPick'); if (sel) sel.focus();   // the panel re-renders — keep keyboard focus on the picker
    const run = seqRun(state.preset);
    if (run) announce('Threat model sequence ' + run.seq.id + ' — ' + run.seq.title + ': ' + run.hops.length + ' steps. Under ' + scenarioWords(state.preset) + ': ' + seqOutcomeText(run) + '.');
  }
  function renderSeqPanel(host) {
    host.hidden = !state.estate;
    host.setAttribute('aria-label', 'Threat model sequences');
    const kids = [el('h2', { class: 'cs-route-h' }, 'Threat model sequences — replay your Threat Modeling run')];
    if (!tmseqUsable()) {
      kids.push(el('p', { class: 'cs-route-cap' }, 'Replays the attack sequences of your Threat Modeling run step for step, each with a modelled block rate under the active scenario (the model you set) — an assumed path from the threat model. Nothing is executed.'));
      kids.push(el('p', { class: 'cs-route-na', id: 'csRouteNA' }, tmseqUnavailableReason()));
      host.replaceChildren(...kids);
      return;
    }
    const d = tmData(), seq = currentSeq(), run = seqRun(state.preset);
    kids.push(el('p', { class: 'cs-route-cap' }, 'Replays attack sequence ' + seq.id + ' from your Threat Modeling run (' + runDate(d.run) + '): its steps and techniques exactly; each step gets a modelled block rate from your controls under the active scenario (the model you set, not a measured likelihood). An assumed path from the threat model — nothing is executed.'));
    if (state.walk.active && state.walk.mode === 'tmseq' && state.walk.tm && state.walk.tm.run !== state.tm.run) {
      kids.push(el('p', { class: 'cs-route-note cs-seq-stale', role: 'note' }, 'Your saved Threat Modeling run has changed since this walk started — this walk keeps replaying the run it started on. Stop and start the walk to replay the current one.'));
    }
    const sel = el('select', { id: 'csSeqPick', class: 'cs-route-sel', on: { change: e => setSeq(e.target.value) } });
    d.seqs.forEach(s => sel.append(el('option', { value: s.id }, s.id + ' · ' + s.title + (s.ai ? ' (AI sequence)' : ''))));
    sel.value = seq.id;
    kids.push(el('div', { class: 'cs-route-objrow' }, el('label', { for: 'csSeqPick' }, 'Attack sequence'), sel));
    if (seq.actor) kids.push(el('p', { class: 'cs-route-note' }, 'Threat actor (from the run): ' + seq.actor + '.'));
    // seqcons: where it starts (the exposure point), the crown jewel it ends at, and the threat model's possible / probable
    if (seq.origin || seq.crownJewel) kids.push(el('p', { class: 'cs-route-note', id: 'csSeqOrigin' },
      (seq.origin ? 'Starts at exposure point ' + seq.origin.id + ', ' + seq.origin.label + '. ' : '')
      + (seq.crownJewel ? 'Ends at the crown jewel ' + labelOfId(seq.crownJewel) + (seq.coverage ? ' (added so that every crown jewel ends a sequence)' : '') + '. ' : '')
      + (seq.likelihood ? 'The threat model rates it ' + seq.likelihood.rating + ': ' + seq.likelihood.why.replace(/^Possible:\s*/, '') : '')));
    const pn = tmProfileNote();
    if (pn) kids.push(el('p', { class: 'cs-route-note cs-seq-profile', role: 'note' }, pn));
    if (seq.fromNarrative) kids.push(el('p', { class: 'cs-route-note', role: 'note' }, seq.ai
      ? 'This run was saved before step-by-step techniques were kept, and an AI sequence’s narrative cites none — so its steps are not modelled. Run Threat Modeling again to replay them with their ATLAS techniques.'
      : 'This run was saved before step-by-step techniques were kept: each step’s technique is read from the sequence narrative’s cites, in order. Run Threat Modeling again to replay it from the run’s own steps.'));
    // step 15: the step table (every step with its modelled rate) + the cumulative row, then the three scenarios
    const lastLab = run.hops.length ? labelOfId(run.hops[run.hops.length - 1].id) : 'the end';
    run.hops.forEach((h, i) => { if (h.role === 'origin' && !h.transit) kids.push(el('p', { class: 'cs-route-li cs-route-start', data: { step: String(i), res: 'origin' } },
      'Step ' + (i + 1) + ' — ' + labelOfId(h.id) + ': an external party you drew — a starting point outside your control, not evaluated and given no rate'
      + (h.verdict.attackId ? ' (the threat model cites ' + h.verdict.attackId + ' here)' : '') + '.')); });
    kids.push(stepTable({
      hops: run.hops, label: 'Sequence ' + seq.id + ' under ' + scenarioWords(state.preset) + ' — one row per step',
      stepIndex: h => run.hops.indexOf(h), numberOf: h => run.hops.indexOf(h) + 1, finalStep: run.hops.length, endLabel: 'the end of the sequence (' + lastLab + ')',
      techCell: h => {
        const v = h.verdict || {};
        return [el('span', {}, seqTechWords(v)),
          h.step.title ? el('span', { class: 'cs-seq-title' }, ' · “' + h.step.title + '”') : null,
          h.result === 'not-modelled' ? el('span', { class: 'cs-steps-note' }, ' — not modelled: ' + (v.reason || 'no technique to judge')) : null];
      },
      elNote: h => (h.noFlow ? '(no drawn data flow from the previous step)' : h.againstFlow ? '(against the data-flow direction)' : ''),
    }));
    kids.push(scenarioRows('Sequence ' + seq.id + ' under each scenario — modelled block rates (the model you set), not test results', id => seqRun(id),
      () => 'the end'));
    kids.push(el('p', { class: 'cs-route-cap cs-rate-cap' }, rateCaption()));
    const realMarked = (state.inPlace.mitigations && state.inPlace.mitigations.size) || (state.inPlace.detections && state.inPlace.detections.size);
    kids.push(el('p', { class: 'cs-route-note' }, 'Scenarios add mitigations only; detections are the ones you marked and do not change a rate. '
      + (realMarked ? '' : 'You have marked no controls, so Baseline equals None. ')
      + 'Each mitigation names whether you marked it or the scenario added it. The board colours stay the coverage of each element’s own assigned technique; the percentage badges are this sequence’s steps.'));
    const wasOpen = !!(host.querySelector('.cs-route-rules') || {}).open;
    const rules = el('details', { class: 'cs-route-rules' }, el('summary', {}, 'How a threat model sequence is replayed'));
    if (wasOpen) rules.open = true;
    const ul = el('ul');
    seqRules().forEach(t => ul.append(el('li', {}, t)));
    rules.append(ul);
    kids.push(rules);
    host.replaceChildren(...kids);
    markRouteList();
  }
  /** Settle the walk mode on what is available (force: also while a walk is active, e.g. as one starts). */
  function settleMode(force) {
    const w = state.walk;
    if (w.active && !force) return;   // never switch an active walk's mode silently
    if (w.mode === 'tmseq' && !tmseqAvailable() && !w.tm) w.mode = routeAvailable() ? 'route' : 'tour';   // w.tm: a walk's snapshot
    if (w.mode === 'route' && !routeAvailable()) w.mode = 'tour';
    if (!w.modeChosen) w.mode = routeAvailable() ? 'route' : 'tour';
  }
  function setWalkMode(mode) {
    if (mode === 'route' && !routeAvailable()) return;
    if (mode === 'tmseq' && !tmseqAvailable()) return;
    if (mode !== 'route' && mode !== 'tour' && mode !== 'tmseq') return;
    if (state.walk.mode === mode) return;
    const wasActive = state.walk.active;
    if (wasActive) stopWalk();
    state.walk.mode = mode;
    state.walk.modeChosen = true;
    syncModeButtons();
    if (state.estate) renderBoards();
    if (wasActive) startWalk();
    announce(mode === 'route'
      ? 'Modelled route: steps the assumed breach → pivot → objective route over your data flows — the route most likely to get through under the block rates you set for the active scenario. Not a verified attack path; the rates are your model, not a measured likelihood.'
      : mode === 'tmseq'
      ? 'Threat model sequences: replays an attack sequence of your Threat Modeling run step for step, each step given a modelled block rate for the technique it cites under the active scenario. An assumed path from the threat model, not a verified attack path; the rates are your model, not a measured likelihood.'
      : 'Kill-chain tour: steps every element in kill-chain stage order — a stage ordering, not a path.');
  }
  function syncModeButtons() {
    const avail = routeAvailable(), savail = tmseqAvailable();
    document.querySelectorAll('.cs-modebtn').forEach(b => {
      const on = b.dataset.mode === state.walk.mode;
      b.setAttribute('aria-pressed', String(on));
      b.tabIndex = on ? 0 : -1;
      if (b.dataset.mode === 'route') {
        b.setAttribute('aria-disabled', String(!avail));
        if (!avail) b.setAttribute('aria-describedby', 'csModeWhy'); else b.removeAttribute('aria-describedby');
      }
      if (b.dataset.mode === 'tmseq') {   // step 14: its own visible reason, beside the route's
        b.setAttribute('aria-disabled', String(!savail));
        if (!savail) b.setAttribute('aria-describedby', 'csSeqWhy'); else b.removeAttribute('aria-describedby');
      }
    });
    const why = $('#csModeWhy');
    if (why) { why.hidden = avail; why.textContent = avail ? '' : routeUnavailableReason(); }
    const swhy = $('#csSeqWhy');
    if (swhy) { swhy.hidden = savail; swhy.textContent = savail ? '' : 'Threat model sequences: ' + tmseqUnavailableReason(); }
    const wb = $('#csWalk');
    if (wb) wb.title = state.walk.mode === 'route'
      ? 'Step the ASSUMED breach → pivot → objective route over your data flows (modelled block rates you set; not a verified attack path or a measured likelihood)'
      : state.walk.mode === 'tmseq'
      ? 'Step an attack sequence of your Threat Modeling run, step for step (an assumed path from the threat model; modelled block rates you set; not a verified attack path or a measured likelihood)'
      : (state.estate && state.estate.source === 'drawio'
        ? 'Step through each element in kill-chain stage order — illustrative, not a path through your data flows'
        : 'Step through each placed technique in kill-chain order (a stage ordering, not an attack path)');
    const grp = $('#csWalkGroup');
    if (grp) grp.setAttribute('aria-label', state.walk.mode === 'route'
      ? 'Step through the modelled route — an assumed breach → pivot → objective route over your data flows, with the modelled block rates you set; not a verified attack path or a measured likelihood; no exploit is run'
      : state.walk.mode === 'tmseq'
      ? 'Step through an attack sequence of your Threat Modeling run — an assumed path from the threat model, step for step, with the modelled block rates you set; not a verified attack path or a measured likelihood; no exploit is run'
      : 'Step through your in-scope techniques in kill-chain stage order — a stage ordering, not an executed attack path; no exploit is run, and coverage is not a likelihood of success');
  }

  // ---------- detail panel ----------
  // The panel is role="dialog" aria-modal="true", so modality must be enforced: while it is open the
  // rest of the page is inert + aria-hidden (no pointer, keyboard or SR reach), and Tab cycles within it.
  function csBackground() {
    return Array.prototype.filter.call(document.body.children, n => n.id !== 'csPanel' && n.id !== 'csScrim');
  }
  function setBackgroundInert(on) {
    csBackground().forEach(n => {
      if (on) { n.setAttribute('inert', ''); n.setAttribute('aria-hidden', 'true'); }
      else { n.removeAttribute('inert'); n.removeAttribute('aria-hidden'); }
    });
  }
  function trapTab(e) {
    if (e.key !== 'Tab') return;
    const panel = $('#csPanel');
    if (!panel || panel.hidden) return;
    const f = panel.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])');
    if (!f.length) { e.preventDefault(); return; }
    const first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }
  function openPanel(node, returnTo) {
    const panel = $('#csPanel');
    if (!panel) return;
    state.panelReturn = returnTo || null;
    const t = techFor(node);
    const tactics = tacticsFor(node);
    const cov = covFor(node);
    const presetLabel = (M.PRESETS.find(p => p.id === state.preset) || {}).label || state.preset;
    const band = typeof node.band === 'number' ? (M.bandMeta(node.band) || {}).label : null;

    const drawio = state.estate && state.estate.source === 'drawio';
    const kids = [
      el('div', { class: 'cs-panel-head' },
        el('h2', { id: 'csPanelTitle', text: node.label || node.techId }),
        el('button', { class: 'cs-panel-close', type: 'button', 'aria-label': 'Close', on: { click: closePanel } }, '×'),
      ),
      // the technique's FULL tactic set, so the single band placement is not read as its only role
      el('p', { class: 'cs-panel-meta' }, (L && L.domainTitle ? L.domainTitle(node.domain) : node.domain)
        + (tactics.length ? ' · tactics: ' + tactics.join(', ') : ' · no tactic recorded')
        + (band ? ' · placed in ' + band : '')),
    ];
    // DRAWIO: surface the element's REAL trust zone (reconciliation #2 — the board groups by kill-chain band, so the
    // zone data would otherwise be lost) and the in-scope technique assigned to it (or inert).
    if (drawio) {
      kids.push(el('p', { class: 'cs-panel-zone' },
        'Your trust zone: ' + (node.zone || 'outside every trust zone')
        + (node.zoneNote ? ' (' + node.zoneNote + ')' : '')
        + '. The band above is a tactic grouping, not your network topology.'));
      kids.push(el('p', { class: 'cs-panel-tech' }, t && t.tech
        ? 'Assigned in-scope technique: ' + techLabelFor(node) + '.'
        : 'No in-scope technique fits this element — it is inert and excluded from the coverage tallies.'));
    }
    // coverage in words + fraction + self-attestation, under the active scenario
    kids.push(el('p', { class: 'cs-panel-cov', data: { cov: cov.state } },
      el('span', { class: 'cs-glyph', 'aria-hidden': 'true', text: cov.glyph }), ' ',
      'Coverage under “' + presetLabel + '”: ' + cov.inWords + (cov.selfAttest ? ' — ' + cov.selfAttest : '') + '.'));
    // FORCED scenario (HYPOTHETICAL): auditably split this technique's mapped mitigations into the scenario-added
    // M-ids vs the ones you actually marked in the Hunt Planning — coverage vocabulary, never an attack outcome.
    if (M.FORCED_PRESETS && M.FORCED_PRESETS.has(state.preset) && t) {
      // step 13 review: the SAME per-technique set the coverage words and the walk's `forced` flag use (cov.scenarioAdded:
      // the technique's mapped mitigations the scenario puts in place here that you had not marked yourself)
      const scope = scopeOf(node);
      const forcedHere = M.scenarioMids(state.preset, scope);
      const added = Array.isArray(cov.scenarioAdded) ? cov.scenarioAdded : [];
      const r2 = state.resultByDomain && state.resultByDomain[node.domain];
      const marked = (Array.isArray(t.mitigations) ? t.mitigations : [])
        .filter(id => state.inPlace.mitigations.has(node.domain + '|' + id))
        .map(id => { const e = r2 && r2.mitigations && r2.mitigations.get ? r2.mitigations.get(id) : null; return (e && e.obj && e.obj.attackId) || id; });
      let msg = 'Coverage shown is under the ' + presetLabel + ' scenario (hypothetical). ';
      const offPer = forcedHere.length < M.scenarioMids(state.preset).length;
      const perDef = M.perimeterDefinition ? ' (perimeter: ' + M.perimeterDefinition(estateSource() || 'generated') + ')' : '';
      if (scope.preAttack) msg += 'This is pre-attack activity off your estate, not an element of it, so the scenario’s perimeter layer (' + M.VP_LAYER.join(', ') + ') does not apply. ';
      else msg += 'This element is ' + (node.perimeter ? 'on the perimeter' : 'not on the perimeter') + perDef + (offPer ? ', so the scenario’s perimeter layer (' + M.VP_LAYER.join(', ') + ') does not apply here. ' : '. ');
      msg += added.length
        ? 'It forcibly marks ' + added.join(', ') + ' in place on this technique'
        : 'The scenario adds none of this technique’s mapped mitigations' + (marked.some(a => forcedHere.indexOf(a) !== -1) ? ' beyond those you marked' : '') + (offPer && !scope.preAttack ? ' on this element' : ' here');
      msg += marked.length ? '; you marked ' + marked.join(', ') + ' in the Hunt Planning.' : '.';
      msg += ' No exploit is run' + (node.perimeter && !scope.preAttack && drawio ? '; on the modelled route and threat model sequences this perimeter element’s steps get the hypothetical ' + (effNow() ? vpPct() + ' ' : '') + 'block chance.' : '.');
      kids.push(el('p', { class: 'cs-panel-scenario' }, msg));
    }
    if (cov.direct) kids.push(el('p', { class: 'cs-panel-direct' }, '◆ Directly used by a selected adversary (not only reached via their software or tooling).'));

    // KEV row: a mapping fact, or the honest absence note — distinguishing "no KEV CVE for this technique" (a
    // KEV-supporting domain) from "KEV not mapped for this domain" (ICS/ATLAS) — never a blank implying lower risk
    if (cov.kev) {
      kids.push(el('p', { class: 'cs-panel-kev' }, cov.kev.text + '. ',
        el('a', { href: 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(cov.kev.id), target: '_blank', rel: 'noopener' }, 'NVD ' + cov.kev.id)));
    } else if (cov.kevAbsent) {
      kids.push(el('p', { class: 'cs-panel-kev' }, cov.kevAbsent + '.'));
    }

    // a prioritize-based hint, worded as coverage (never "would block the attacker")
    const hint = priorityHint(node, cov);
    if (hint) kids.push(el('p', { class: 'cs-panel-hint' }, hint));

    kids.push(el('p', { class: 'cs-panel-note' }, drawio
      ? ('This node is one of your diagrammed elements, carrying one in-scope technique your selected adversaries use '
        + '(or inert). The colour is whether a control you marked in the Hunt Planning mitigates or detects that '
        + 'technique — not whether an attack succeeds. No exploit is run; the modelled block rates belong to the route and the threat model sequences.')
      : ('This node is one ATT&CK/ATLAS technique your selected adversaries use. The colour is whether a control you '
        + 'marked in the Hunt Planning mitigates or detects it — not whether an attack succeeds. No exploit is run, and '
        + 'the colour is not a likelihood of success.')));
    panel.replaceChildren(...kids);
    panel.hidden = false;
    $('#csScrim').hidden = false;
    setBackgroundInert(true);
    const closeBtn = panel.querySelector('.cs-panel-close');
    if (closeBtn) closeBtn.focus();
  }
  function closePanel() {
    const panel = $('#csPanel');
    if (panel && panel.hidden) return;              // already closed — don't disturb focus/inert
    if (panel) panel.hidden = true;
    const scrim = $('#csScrim');
    if (scrim) scrim.hidden = true;
    setBackgroundInert(false);
    if (state.panelReturn && document.contains(state.panelReturn)) state.panelReturn.focus();
    else {
      // the control that opened the panel is gone (a live re-colour rebuilt the boards) — don't drop focus to <body>
      const fb = document.querySelector('.cs-preset[tabindex="0"]') || $('#csApp');
      if (fb && typeof fb.focus === 'function') { if (fb.id === 'csApp' && !fb.hasAttribute('tabindex')) fb.setAttribute('tabindex', '-1'); fb.focus(); }
    }
    state.panelReturn = null;
  }

  // ---------- empty states ----------
  function showEmpty(es) {
    // an empty/error transition bypasses render() (which stops the walk), so tear the walk down here too: clear the
    // highlight, hide the bar and emit cs:walkstep{active:false} — otherwise a listener (attacker/SOC screen) keeps
    // reacting to a move on an estate that no longer exists.
    if (state.walk && state.walk.active) stopWalk();
    if (document.querySelector('#csPanel') && !$('#csPanel').hidden) closePanel();   // don't orphan an open modal
    $('#csApp').hidden = true;
    const host = $('#csEmpty');
    host.hidden = false;
    host.replaceChildren(
      el('h2', {}, es.kind === 'no-selection' ? 'Build a threat profile'
        : es.kind === 'no-match' ? 'No techniques to simulate' : 'No data to simulate yet'),
      el('p', {}, es.message),
      es.cta ? el('p', {}, el('a', { href: es.cta.href }, es.cta.text + ' →')) : null,
    );
  }

  // ---------- full render ----------
  // Re-render the boards + table from state.estate under the active preset (no rebuild). Reused on preset flip.
  function renderBoards(opts) {
    // step 12: settle the walk mode BEFORE drawing (the route overlay is drawn with the boards)
    settleMode();
    const boards = $('#csBoards');
    boards.replaceChildren();
    state.estate.domains.forEach((sub, i) => boards.append(renderBoard(sub, i)));
    $('#csTable').replaceChildren(renderTable());
    updateScenarioNote();   // keep the visible hypothetical banner in sync with the active scenario on every render
    // the walk survives a scenario/view re-render (same estate + node ids): re-apply the current-move highlight and
    // refresh the move's coverage in place (no scroll — the user didn't step). render() stops the walk for rebuilds.
    // step 12: in route mode a scenario change RE-PLANS the route (a different scenario is a different run).
    // (only a scenario / objective change can change the plan — a view toggle keeps the walk exactly where it is)
    if (state.walk && state.walk.active && state.walk.mode === 'route' && opts && opts.replan) replanWalk();
    else if (state.walk && state.walk.active && state.walk.mode === 'tmseq' && opts && opts.replan) { seqRevisit(); renderWalkStep(false); }   // step 14: same order, verdicts re-judged
    else if (state.walk && state.walk.active) renderWalkStep(false);
    renderRoutePanel();
  }
  function render() {
    const modeWas = state.walk.mode;
    stopWalk();
    const panelWasOpen = !!(document.querySelector('#csPanel') && !$('#csPanel').hidden);
    const app = $('#csApp');
    app.hidden = false;
    $('#csEmpty').hidden = true;
    renderBoards();
    // a live re-colour rebuilds the boards under any open detail panel — close it (its node may be gone) so it
    // never shows stale content and focus-return never fails; closePanel's fallback keeps focus on a real control
    if (panelWasOpen) closePanel();
    updateModeUI();
    // step 14: a re-render that settles a sequence walk onto another mode says so (never a silent switch)
    const modeNote = modeWas === 'tmseq' && state.walk.mode !== 'tmseq'
      ? ' Threat model sequences are not available: ' + tmseqUnavailableReason() + ' The walk is now the '
        + (state.walk.mode === 'route' ? 'modelled route' : 'kill-chain tour') + '.' : '';
    announce('Showing ' + state.estate.domains.length + ' board'
      + (state.estate.domains.length === 1 ? '' : 's') + '. ' + presetAnnounce(state.preset) + modeNote);
  }

  // ---------- load + live refresh ----------
  let loading = false;
  async function reload({ rebuild = true } = {}) {
    if (loading) return;
    loading = true;
    try {
      const loaded = await L.load();
      state.loaded = loaded;
      // the loader returns the user's real posture; keep it on state so nodeCoverage can subset it per preset
      state.inPlace = (loaded && loaded.inPlace) || { mitigations: new Set(), detections: new Set() };
      if (loaded.emptyState) { showEmpty(loaded.emptyState); return; }
      if (rebuild) rebuildEstate();
      if (!state.estate) { showEmpty({ kind: 'no-selection', message: 'No threat profile to simulate.', cta: { href: 'simulator.html', text: 'Build a profile on the Hunt Planning tab' } }); return; }
      render();
    } catch (e) {
      // a load failure is a data problem, not a crash: show a neutral empty state
      showEmpty({ kind: 'error', message: 'The simulation could not read the stored data. Pull the MITRE datasets on the Threat Library page and try again.', cta: { href: 'index.html', text: 'Go to the Threat Library page' } });
      if (typeof console !== 'undefined') console.error(e);
    } finally {
      loading = false;
    }
  }

  function refreshArchitecture() {
    if (!state.estate || state.source === 'drawio') return;   // the walk/refresh re-roll is generated-only
    state.shuffleNonce++;
    rebuildEstate();
    render();
    announce('Refreshed the illustrative estate — same threats and coverage, a different depiction.');
  }

  // ---------- mode switch: generated <-> uploaded .drawio (phase B) ----------
  function setUpStatus(msg, kind) {
    const node = $('#csUpStatus');
    if (!node) return;
    if (!msg) { node.hidden = true; node.textContent = ''; return; }
    node.hidden = false;
    node.textContent = msg;
    node.dataset.kind = kind || 'info';
  }
  /** The DFD completeness check (js/tm-dfdcheck.js) as an ADVISORY banner — sparse diagram / no flows / unclassified —
   *  never a block. Reads counts + the headline findings; it never gates the estate. */
  function showDfdAdvisory(model) {
    const node = $('#csDfd');
    if (!node) return;
    let r = null;
    try { if (DC && typeof DC.check === 'function') r = DC.check(model, { fix: false }); } catch (_) { r = null; }
    const c = (r && r.counts) || { elements: (model.elements || []).length, flows: (model.flows || []).length, zones: (model.zones || []).length, warnings: 0 };
    const bits = [c.elements + ' element' + (c.elements === 1 ? '' : 's'), c.flows + ' flow' + (c.flows === 1 ? '' : 's'), c.zones + ' zone' + (c.zones === 1 ? '' : 's')];
    let msg = 'Read your diagram: ' + bits.join(', ') + '.';
    const findings = (r && Array.isArray(r.findings) ? r.findings : []).filter(f => f && f.text);
    if (findings.length) {
      msg += ' Advisory (not a block): ' + findings.slice(0, 3).map(f => f.text).join(' ')
        + (findings.length > 3 ? ' …and ' + (findings.length - 3) + ' more.' : '');
    }
    node.hidden = false;
    node.textContent = msg;
  }
  /** Switch into drawio mode for a parsed TMParse model and (re)build + render. Needs a loaded profile (results). */
  function enterDrawio(model) {
    if (!model || !Array.isArray(model.elements) || !model.elements.length) {
      setUpStatus('Upload a diagram with geometry (.drawio / .pptx / JSON) — this file has no diagram elements to draw.', 'err');
      return;
    }
    state.source = 'drawio';
    state.parsed = model;
    state.view = 'wires';   // an uploaded architecture defaults to the wire-diagram graph (drawio-only); bands stays a toggle
    state.shuffleNonce = 0;
    showDfdAdvisory(model);
    if (!state.loaded || !state.loaded.results) {
      // no adversary selected (or no data) — the empty state still applies (drawio needs results too). state.source
      // is already 'drawio' and state.parsed is set, so a full reload rebuilds the drawio estate once a profile
      // exists, or shows the right empty state.
      reload();
      return;
    }
    rebuildEstate();
    if (!state.estate) { showEmpty({ kind: 'no-selection', message: 'No threat profile to simulate.', cta: { href: 'simulator.html', text: 'Build a profile on the Hunt Planning tab' } }); return; }
    render();
    setUpStatus('Showing your uploaded architecture: ' + (model.name || 'your system') + '. ' + state.estate.meta.elementCount + ' element' + (state.estate.meta.elementCount === 1 ? '' : 's') + ' drawn.', 'ok');
  }
  function backToGenerated() {
    state.source = 'generated';
    state.parsed = null;
    state.view = 'bands';   // generated mode is always bands (no real edges); the wire view is drawio-only
    state.shuffleNonce = 0;
    setUpStatus('', null);
    const dfd = $('#csDfd'); if (dfd) { dfd.hidden = true; dfd.textContent = ''; }
    if (!state.loaded || !state.loaded.results) { reload(); return; }
    rebuildEstate();
    render();
    announce('Back to the generated infrastructure.');
  }
  async function onUploadFile(file) {
    if (!file || !TM) return;
    setUpStatus('Reading ' + file.name + '…', 'info');
    try {
      const r = await TM.parseFile(file);
      if (r.image || !r.model) {
        setUpStatus('Upload a diagram with geometry (.drawio / .pptx / JSON). A picture on its own has no elements or flows to draw.', 'err');
        return;
      }
      enterDrawio(r.model);
    } catch (e) {
      setUpStatus((e && e.message) ? e.message : 'That file could not be read.', 'err');
    }
  }
  async function loadExample() {
    if (!TM) return;
    setUpStatus('Loading the example architecture…', 'info');
    try {
      const res = await fetch(EXAMPLE, { credentials: 'same-origin' });
      if (!res.ok) throw new Error('The example architecture could not be fetched.');
      const model = await TM.parseDrawio(await res.text(), 'sovereign-ai-architecture.drawio');
      enterDrawio(model);
    } catch (e) {
      setUpStatus((e && e.message) ? e.message : 'The example could not be loaded.', 'err');
    }
  }
  /** Reflect the active mode in the controls: the walk + Refresh re-roll are generated-only (OFF in drawio); the
   *  "Back to generated" control appears only in drawio mode. */
  function updateModeUI() {
    const drawio = state.source === 'drawio';
    // the Bands | Wire-diagram toggle is DRAWIO ONLY (a generated estate has no data-flow edges — never fabricate a
    // graph there); in generated mode it is hidden and the view is forced back to bands.
    if (!drawio && state.view !== 'bands') state.view = 'bands';
    const vt = $('#csViewToggle');
    if (vt) {
      vt.hidden = !drawio;
      vt.querySelectorAll('.cs-viewbtn').forEach(b => {
        const on = b.dataset.view === state.view;
        b.setAttribute('aria-pressed', String(on));
        b.tabIndex = on ? 0 : -1;
      });
    }
    const refresh = $('#csRefresh'); if (refresh) { refresh.hidden = drawio; refresh.disabled = drawio; }
    const walk = $('#csWalk');
    if (walk) {
      // the stepper is user-driven (not timed), so it is AVAILABLE under reduced motion too (static highlight, no
      // auto-advance); only the one-time enter-pulse is suppressed by the media query.
      walk.hidden = false;
      walk.disabled = false;
      walk.title = drawio
        ? 'Step through each element in kill-chain stage order — illustrative, not a path through your data flows'
        : 'Step through each placed technique in kill-chain order (a stage ordering, not an attack path)';   // syncModeButtons refines it per mode
    }
    // step 12: the walk mode — the modelled route by default when the board has data flows (unless the user chose)
    settleMode();
    syncModeButtons();
    const back = $('#csBackGen'); if (back) back.hidden = !drawio;
    effVisibility();   // CTRLEFF: the Control Effectiveness group (an uploaded architecture only)
    const bannerGen = $('#csBannerGen'); if (bannerGen) bannerGen.hidden = drawio;   // generated-worded; drawio has its own
    const bannerNote = $('#csBannerDrawio'); if (bannerNote) bannerNote.hidden = !drawio;
    const sub = $('#csModeSub');
    if (sub) sub.textContent = drawio
      ? 'Your uploaded architecture: each element carries one in-scope technique your adversaries use (or is inert). The bands are a tactic grouping, not your topology; the lines are your data flows, not attacker paths. The modelled route ASSUMES a flow means network reach — an assumption, not a verified path.'
      : 'Refresh Architecture re-rolls the depiction only — same threats and coverage, a different illustrative estate. Or upload your own architecture (.drawio / .pptx / JSON) to draw your real elements.';
  }

  // ---------- CTRLEFF: "Control Effectiveness" — the user's two block-rate coefficients ----------
  // Baseline c (0.60–0.90, default 0.80: a step's rate when all its relevant mitigations are in place, p = c × x) and
  // Virtual Patching v (0.91–0.98, default 0.95: a perimeter step's rate under that scenario). CyberPath holds them (the one
  // source); this controller persists them per viewer (localStorage, every access guarded — the page works with storage
  // blocked, and an unreadable or out-of-range value falls back to / is clamped to the defaults), shows the group on an
  // uploaded architecture only (a generated estate has no route, so no rates — the group stays hidden there), and
  // recomputes everything that shows a rate once per animation frame. A walk in progress keeps its place when its steps
  // are unchanged (the current step re-renders with the new rates); when the route itself changes, it restarts at its
  // first step and the live region says so. Under None nothing changes (every rate is 0).
  const EFF_STORE = global.HuntVisionStorage.key('threatsim.cs.effectiveness.v1');
  function effRead() {
    try {
      const raw = global.localStorage ? global.localStorage.getItem(EFF_STORE) : null;
      if (!raw) return null;
      const o = JSON.parse(raw);
      return o && typeof o === 'object' && !Array.isArray(o) ? o : null;
    } catch (_) { return null; }
  }
  function effWrite(e) {
    try { if (global.localStorage) global.localStorage.setItem(EFF_STORE, JSON.stringify({ baseline: e.baseline, vpPerimeter: e.vpPerimeter })); } catch (_) { /* storage blocked: the setting lasts for this page only */ }
  }
  /** Apply the stored coefficients (clamped / defaulted by CyberPath); nothing stored → the defaults. */
  function effLoad() {
    if (!P() || !P().setEffectiveness) return;
    const o = effRead();
    P().setEffectiveness({ baseline: o && 'baseline' in o ? o.baseline : P().RATE.baseline, vpPerimeter: o && 'vpPerimeter' in o ? o.vpPerimeter : P().RATE.vpPerimeter });
  }
  const EFF_INPUTS = [['#csEffBase', '#csEffBaseOut', '#csEffBaseHelp', 'baseline'], ['#csEffVp', '#csEffVpOut', '#csEffVpHelp', 'vpPerimeter']];
  /** The control, the readouts and every static text that names a coefficient, to the values in use. */
  function effSyncUI() {
    if (!P() || !P().getEffectiveness) return;
    const e = effNow(), R = P().RATE_RANGE;
    for (const [i, o, , k] of EFF_INPUTS) {
      const inp = $(i), out = $(o);
      if (inp) {
        if (Number(inp.value) !== e[k]) inp.value = String(e[k]);
        inp.setAttribute('aria-valuetext', pct(e[k]));
      }
      if (out) out.textContent = pct(e[k]);
    }
    // the operations banner shows on a generated estate too, where the control is hidden: there it says where the rate is set
    const ptr = effPointerHere('vpPerimeter');
    document.querySelectorAll('.cs-eff-vptxt').forEach(n => {
      const t = vpPct() + (ptr && n.closest('.cs-ops-banner') ? ' (' + ptr + ')' : '');
      if (n.textContent !== t) n.textContent = t;
    });
    const reset = $('#csEffReset');
    if (reset) reset.title = 'Back to the defaults: ' + P().effectivenessWords(P().RATE) + ' (range ' + pct(R.baseline[0]) + '–' + pct(R.baseline[1]) + ' and ' + pct(R.vpPerimeter[0]) + '–' + pct(R.vpPerimeter[1]) + ')';
  }
  /** Shown on an uploaded architecture (where the route / threat model sequence rates exist); hidden on a generated estate. */
  function effVisibility() {
    const g = $('#csEff');
    // (and only while the route model is loaded: without CyberPath no rate is used, and the readouts could not follow)
    if (g) g.hidden = !(P() && P().getEffectiveness && state.estate && state.estate.source === 'drawio');
    effSyncUI();   // the texts that name a rate follow the estate (a generated estate says where the rate is set)
  }
  // effRestartPending: the walk restart of the CURRENT slider gesture (input frames up to its change event), consumed by
  // effAnnounce; effGesture: the recompute was asked for by the slider / Reset (not by another tab or the API)
  let effFrame = 0, effFrameKind = '', effRestartPending = '', effGesture = false;
  function effCancel() {
    if (!effFrame) return;
    if (effFrameKind === 'raf' && typeof cancelAnimationFrame === 'function') cancelAnimationFrame(effFrame); else clearTimeout(effFrame);
    effFrame = 0;
  }
  function effSchedule() {
    if (effFrame) return;   // one recompute per animation frame, however many input events arrive
    if (typeof requestAnimationFrame === 'function') { effFrameKind = 'raf'; effFrame = requestAnimationFrame(() => { effFrame = 0; effRecompute(); }); }
    else { effFrameKind = 'timeout'; effFrame = setTimeout(() => { effFrame = 0; effRecompute(); }, 16); }
  }
  /** Set the coefficients (normalised by CyberPath), persist them and schedule the recompute. true when they changed. */
  function setEffectiveness(o) {
    if (!P() || !P().setEffectiveness) return false;
    const before = effKey();
    P().setEffectiveness(o);
    effSyncUI();
    if (effKey() === before) return false;
    effWrite(effNow());
    effSchedule();
    return true;
  }
  /** Run a pending recompute now (the slider's change event, Reset, tests). */
  function flushEffectiveness() { if (effFrame) { effCancel(); effRecompute(); } }
  /** Everything that shows or depends on a rate: the plan (cache keyed on the coefficients), the overlay badges and
   *  captions, the route / sequence panel, the scenario note and tooltips, the walk's current step (line, console, Target). */
  function effRecompute() {
    effCancel();
    let restart = '';   // this recompute's own restart — never a message left over from an earlier one
    effSyncUI();
    updateScenarioNote();
    if (!state.estate || !P()) return;
    const w = state.walk;
    if (w.active && w.mode === 'route') {
      const order = routeOrder();
      const same = order.length === w.order.length && order.every((x, i) => x === w.order[i]);
      if (!same) {
        // the most likely route changed: restart the walk at its first step (its earlier steps belonged to another route)
        w.order = order; w.index = 0; w.visited = new Map(); w.replanned = true;
        const run = planFor(state.preset);
        w.lastOutcome = run && run.outcome ? [state.preset, run.outcome.objectiveId, run.outcome.kind, run.outcome.atId, run.hops.map(h => h.id).join('>'), run.pStop].join('|') : '';
        const path = run && run.supported ? run.hops.filter(h => h.role !== 'origin').map(h => labelOfId(h.id)).join(' → ') : '';
        restart = 'With this Control Effectiveness the most likely route under ' + scenarioWords(state.preset) + ' changed' + (path ? ' (now ' + path + ')' : '')
          + ', so the walk restarted at its first step.';
      }
    }
    renderBoards();   // a walk keeps its place (renderWalkStep re-renders the current step with the new rates)
    w.replanned = false;
    if (restart) {
      announce(restart);
      // a slider gesture reports it again in its committed summary (a drag's restart may happen on an earlier frame);
      // another tab's change or the API announce it here only, so it is never carried into a later announcement
      if (effGesture) effRestartPending = restart;
    }
  }
  /** The live-region summary after a committed change (the slider's change event, Reset). */
  function effAnnounce(lead) {
    if (!P()) return;
    let msg = (lead || 'Control Effectiveness') + ': ' + P().effectivenessWords() + ' — an assumption you set, not a measured likelihood.';
    const run = state.estate ? activeRun() : null;
    if (run && run.supported && run.outcome && run.outcome.kind === 'modelled') {
      msg += run.source === 'tmseq' ? ' Sequence ' + run.seq.id + ' under ' + scenarioWords(state.preset) + ': ' + seqOutcomeText(run) + '.'
        : ' Under ' + scenarioWords(state.preset) + ': ' + outcomeOf(run);
    }
    if (effRestartPending) msg += ' ' + effRestartPending;
    effRestartPending = ''; effGesture = false;
    announce(msg);
  }
  function wireEffectiveness() {
    const R = P() && P().RATE_RANGE;
    if (!R) return;
    for (const [i, , help, k] of EFF_INPUTS) {
      const inp = $(i);
      if (!inp) continue;
      // the range and step come from CyberPath (the one source); the markup's values are only a no-script fallback
      inp.min = String(R[k][0]); inp.max = String(R[k][1]); inp.step = String(R.step);
      const h = $(help);
      if (h) h.textContent = h.textContent.replace(/\(\d+–\d+%\)/, '(' + pct(R[k][0]).replace('%', '') + '–' + pct(R[k][1]) + ')');
      // the explanation is screen-reader text; sighted users get it as the slider's and its label's tooltip
      const note = $('#csEffNote'), tip = (h ? h.textContent.replace(/\s+/g, ' ').trim() : '') + (note ? ' ' + note.textContent.trim() : '');
      if (tip) { inp.title = tip; if (inp.labels && inp.labels[0]) inp.labels[0].title = tip; }
      inp.addEventListener('input', () => { effGesture = true; setEffectiveness({ [k]: Number(inp.value) }); });
      inp.addEventListener('change', () => { effGesture = true; setEffectiveness({ [k]: Number(inp.value) }); flushEffectiveness(); effAnnounce(); });
      // a gesture that ends where it began fires no change event (e.g. a drag across a route change and back): end the
      // gesture there, so its pending restart text is never carried into a later, unrelated announcement (its restarts
      // were already announced by their own recomputes)
      const endGesture = () => setTimeout(() => { if (effGesture) { flushEffectiveness(); effRestartPending = ''; effGesture = false; } }, 60);
      ['pointerup', 'pointercancel', 'lostpointercapture', 'blur', 'touchend'].forEach(ev => inp.addEventListener(ev, endGesture));
    }
    const reset = $('#csEffReset');
    if (reset) reset.addEventListener('click', () => { effGesture = true; setEffectiveness(P().RATE); flushEffectiveness(); effAnnounce('Control Effectiveness reset to the defaults'); });
    // another tab changed the setting: follow it (the stored value is normalised again here)
    // (not a gesture here: its restart, if any, is announced by that recompute and not carried into a later summary)
    window.addEventListener('storage', e => { if (e.key === EFF_STORE) { const before = effKey(); effLoad(); effSyncUI(); if (effKey() !== before) { effGesture = false; effRestartPending = ''; effSchedule(); } } });
    effSyncUI();
  }

  // ---------- boot ----------
  function wireControls() {
    const refresh = $('#csRefresh');
    if (refresh) refresh.addEventListener('click', refreshArchitecture);
    const walk = $('#csWalk');
    if (walk) walk.addEventListener('click', toggleWalk);
    const wPrev = $('#csWalkPrev'); if (wPrev) wPrev.addEventListener('click', () => walkStep(-1));
    const wNext = $('#csWalkNext'); if (wNext) wNext.addEventListener('click', () => walkStep(1));
    const wReset = $('#csWalkReset'); if (wReset) wReset.addEventListener('click', walkReset);
    const modeGrp = $('#csWalkMode');
    if (modeGrp) {
      modeGrp.addEventListener('click', e => { const b = e.target.closest('.cs-modebtn'); if (b && b.getAttribute('aria-disabled') !== 'true') setWalkMode(b.dataset.mode); });
      modeGrp.addEventListener('keydown', e => {
        const btns = [...modeGrp.querySelectorAll('.cs-modebtn')];
        const idx = btns.indexOf(document.activeElement);
        if (idx < 0 || !['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(e.key)) return;
        e.preventDefault();
        e.stopPropagation();   // the arrow switches the MODE only — it must not also step the walk
        const back = e.key === 'ArrowLeft' || e.key === 'ArrowUp';
        const nx = btns[(idx + (back ? btns.length - 1 : 1)) % btns.length];
        nx.focus();
        if (nx.getAttribute('aria-disabled') !== 'true') setWalkMode(nx.dataset.mode);
      });
    }
    // keyboard: while the walk is active and focus is within the walk group (toggle + Prev/Move/Next/Reset), arrows
    // step, Home resets, Escape stops. Scoped to the group so it never hijacks arrows from the scenario/view roving
    // tablists or a text field. (Focus stays on the control; the move is announced via the #csWalkNow live region —
    // so we do NOT also accept arrows from a focused node, which would be a one-shot since focus never follows.)
    const wGroup = $('#csWalkGroup');
    document.addEventListener('keydown', e => {
      if (!state.walk.active) return;
      if (!(wGroup && wGroup.contains(document.activeElement))) return;
      if (e.key === 'ArrowRight' || e.key === 'ArrowDown') { e.preventDefault(); walkStep(1); }
      else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') { e.preventDefault(); walkStep(-1); }
      else if (e.key === 'Home') { e.preventDefault(); walkReset(); }
      else if (e.key === 'Escape') { e.preventDefault(); stopWalk(); if (walk) walk.focus(); }
    });
    // upload + mode switch (phase B)
    const file = $('#csFile');
    if (file) file.addEventListener('change', e => {
      const f = e.target.files && e.target.files[0];
      if (f) onUploadFile(f);
      e.target.value = '';   // allow re-uploading the same file
    });
    const example = $('#csExample');
    if (example) example.addEventListener('click', loadExample);
    const back = $('#csBackGen');
    if (back) back.addEventListener('click', backToGenerated);

    const scrim = $('#csScrim');
    if (scrim) scrim.addEventListener('click', closePanel);
    document.addEventListener('keydown', e => { if (e.key === 'Escape') closePanel(); });
    const panelEl = $('#csPanel');
    if (panelEl) panelEl.addEventListener('keydown', trapTab);

    // scenario strip
    const strip = $('#csPosture');
    if (strip) strip.replaceChildren(renderScenarioStrip());
    wireEffectiveness();   // CTRLEFF: the Control Effectiveness group beside it

    // the Bands | Wire-diagram view toggle (drawio only; updateModeUI reveals it)
    const vt = $('#csViewToggle');
    if (vt) { vt.replaceChildren(renderViewToggle()); vt.hidden = state.source !== 'drawio'; }

    // live refresh: another tab saved a new profile, or we returned to this tab
    window.addEventListener('storage', e => { if (e.key === (L.STORE_KEY || 'threatsim.sim.v1')) reload(); });
    // step 14: the saved Threat Modeling run is re-read AFTER the reload has re-rendered (which stops any walk), so a
    // changed or deleted run settles the idle mode in onTmChanged, which announces the switch (never silently)
    const backToTab = () => Promise.resolve(reload()).catch(() => {}).then(() => refreshTm());
    window.addEventListener('pageshow', backToTab);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) backToTab(); });
  }

  // ---------- step 13 (option 3): the pulled SigmaHQ rules, compiled once for the synthetic-telemetry check ----------
  // status: 'loading' | 'ok' | 'not-pulled' | 'unavailable' (a module missing) | 'error'. The index is read by the
  // console (CyberOps) through each step's `sigma` field; nothing here changes coverage or the route.
  // Only a successful load is memoised: 'not-pulled' and 'error' are retried by the next loadSigma() call, and
  // refreshSigma() (on returning to the tab) re-reads the stored meta, so a pull or a Remove on the Threat Library page in
  // another tab is picked up without a page reload.
  state.sigma = { status: 'loading', meta: null, index: null, error: '' };
  let sigmaLoad = null, sigmaCheck = null;
  function loadSigma() {
    if (sigmaLoad) return sigmaLoad;
    const DB = global.SigmaDB, T = global.CyberTelemetry;
    if (!DB || !T || !global.SigmaEval) { state.sigma = { status: 'unavailable', meta: null, index: null, error: '' }; return (sigmaLoad = Promise.resolve(state.sigma)); }
    const p = sigmaLoad = Promise.resolve().then(() => DB.loadRules()).then(res => {
      const rules = res && Array.isArray(res.rules) ? res.rules : [];
      if (!res || !res.meta || !rules.length) { state.sigma = { status: 'not-pulled', meta: null, index: null, error: '' }; return state.sigma; }
      state.sigma = { status: 'ok', meta: res.meta, index: T.indexRules(rules), error: '' };
      return state.sigma;
    }).catch(e => {
      state.sigma = { status: 'error', meta: null, index: null, error: (e && e.message) || String(e) };
      return state.sigma;
    }).then(st => {
      if (st.status !== 'ok' && sigmaLoad === p) sigmaLoad = null;   // never memoise a missing or failed load
      // a walk already on screen re-renders its current move so the console picks the rules up
      if (state.walk.active) renderWalkStep(false);
      return st;
    });
    return p;
  }
  const sigmaMetaKey = m => m ? [m.version, m.pulledAt, m.ruleCount].join('|') : '';
  /** Re-check the stored SigmaHQ meta and reload the rules when they changed (pulled, re-pulled or removed in another
   *  tab) or the last load did not succeed. Cheap when nothing changed: one meta read. */
  function refreshSigma() {
    const DB = global.SigmaDB;
    if (!DB || state.sigma.status === 'unavailable') return Promise.resolve(state.sigma);
    if (sigmaCheck) return sigmaCheck;
    const p = sigmaCheck = Promise.resolve(sigmaLoad || state.sigma)
      .then(() => (typeof DB.getMeta === 'function' ? DB.getMeta() : undefined))
      .then(meta => {
        const cur = state.sigma;
        const same = meta === undefined ? cur.status === 'ok'
          : cur.status === 'ok' ? !!meta && sigmaMetaKey(meta) === sigmaMetaKey(cur.meta)
          : cur.status === 'not-pulled' ? !meta : false;
        if (same) return cur;
        sigmaLoad = null;
        return loadSigma();
      }, () => (state.sigma.status === 'ok' ? state.sigma : (sigmaLoad = null, loadSigma())))
      .finally(() => { if (sigmaCheck === p) sigmaCheck = null; });
    return p;
  }
  if (typeof document !== 'undefined') {
    // only after the first load was started by init() (a 'loading' status with no load in flight means not started)
    const onBack = () => { if (sigmaLoad || state.sigma.status !== 'loading') refreshSigma(); };
    document.addEventListener('visibilitychange', () => { if (!document.hidden) onBack(); });
    window.addEventListener('pageshow', onBack);
    window.addEventListener('focus', onBack);
  }

  async function init() {
    if (!E || !M || !L) { if (typeof console !== 'undefined') console.error('CyberSim: missing a dependency (CyberEstate/CyberMap/CyberLoad)'); return; }
    effLoad();   // CTRLEFF: the viewer's stored Control Effectiveness (before anything renders a rate)
    wireControls();
    loadSigma();
    refreshTm();   // step 14: the saved Threat Modeling run (read-only); availability follows when it arrives
    await reload();
  }

  global.CyberSim = {
    init, reload, refreshArchitecture, state, rebuildEstate, loadSigma, refreshSigma,
    // step 9: the user-stepped walk (no timed auto-advance)
    startWalk, stopWalk, toggleWalk, walkStep, walkReset, walkStepInfo,
    // step 12: the modelled route
    setWalkMode, setRouteObjective, setRouteOrigin, routeSurface, hopKev, planFor, pathVerdict, routeBoard, routeGraph,
    // step 14: threat model sequences
    techniqueVerdict, seqRun, setSeq, refreshTm, tmseqAvailable, tmseqUnavailableReason,
    enterDrawio, backToGenerated, loadExample, onUploadFile, updateModeUI, setView,
    // CTRLEFF: the Control Effectiveness coefficients (set → persisted + recomputed on the next frame; flush runs it now)
    // (the API is not a slider gesture: a restart it causes is announced by its recompute only)
    setEffectiveness: o => { effGesture = false; effRestartPending = ''; return setEffectiveness(o); }, flushEffectiveness, getEffectiveness: () => effNow(), EFF_STORE,
  };

  if (typeof document !== 'undefined' && document.readyState !== 'loading') init();
  else if (typeof document !== 'undefined') document.addEventListener('DOMContentLoaded', init);
})(window);
