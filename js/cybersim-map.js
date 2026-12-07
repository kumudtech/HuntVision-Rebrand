/*
 * cybersim-map.js — the Cyber Simulation lens (phase C: the real colouring / driving layer).
 *
 * Global `CyberMap`. Pure and standalone (no DOM; reads only the engine result objects it is handed). This
 * module is the single kill-chain / coverage authority the estate builder (`cybersim-estate.js`) and the UI
 * (`cybersim.js`) import; it loads BEFORE `cybersim-estate.js` so the builder can call its band lens, and after
 * `sim-engine.js` so `nodeCoverage` can reuse the pure `SimEngine.techniqueStatus`.
 *
 * Public surface (the contract the UI and estate builder rely on):
 *   Placement / chrome (also used by buildGeneratedEstate):
 *     bandForTechnique(tech|{tech}) -> 0|1|2|3     band the technique's tactic(s) fold to (earliest banded stage)
 *     isPreAttack(tech|{tech})      -> bool         pure pre-attack technique (recon / resource-dev / ml-model-access)
 *     iconFor(band, domain, rand01) -> icon key     cosmetic icon from the band's set (seeded prng drives rand01)
 *     bandMeta(index)               -> { index, label, kindNote }   band chrome + the honesty sub-line
 *     PRESETS / DEFAULT_PRESET       the three scenario-ladder views (None · Baseline · Virtual Patching)
 *     scenarioMids(preset) / scenarioNote(preset)   the forced ATT&CK M-ids of a scenario + its hypothetical banner
 *   Colouring / verdict (phase C + step 6 scenario ladder):
 *     presetInPlace(inPlace, preset, domains) -> { mitigations:Set, detections:Set }   baseline posture + the forced layer
 *     nodeCoverage(node, resultsForDomain, preset, inPlace, domains) -> the per-node verdict (§4)
 *     chooseKev(t, resultsForDomain) -> { id, roles, text } | null            one KEV CVE from t.cves only (§5c)
 *   Phase B helpers (pure + tested here; NOT UI-wired until step 4):
 *     elementLayer(type, zone, context) -> { band, atlas?, note? }            §5b element -> band
 *     assignTechnique(band, candidates, used) -> techId | null                §5c pick an in-scope technique that fits
 *   Tables (exposed for tests / phase B): BAND_LABELS, FALLBACK_BAND, PRE_ATTACK_TACTICS, TACTIC_BAND,
 *     ICON_SETS, ATLAS_ICON_SETS, GLYPH.
 *
 * Honesty (PHASE-C-DESIGN.md §6): coverage vocabulary never attack-outcome; every non-grey verdict carries the
 * mInPlace/mTotal (and xInPlace/xTotal) fraction and the self-attestation clause; the `unmapped` grey state
 * intercepts a technique ATT&CK maps no control to BEFORE any status is read, so the board never paints a
 * solid-red lie about the user's controls; KEV is a mapping fact, never an exploit claim; no probability exists
 * anywhere in the COVERAGE verdict path (step 15: the modelled route / threat model sequences carry the user's own
 * modelled block rates — CyberPath.stepRate — which never feed back into the coverage colours).
 */
(function (global) {
  'use strict';

  // The four generated bands, labelled as tactic groupings (PHASE-C §5a / §6). Reused per domain; domains differ
  // by being separate boards, not by band geometry.
  const BAND_LABELS = ['Initial foothold', 'Identity & execution', 'Internal movement', 'Objectives'];
  const FALLBACK_BAND = 2;   // the honest fallback: an unlisted tactic lands in "Internal movement" ("tactic unbanded")

  // Pure pre-attack tactics (before any asset): their techniques render as off-estate chips, not host nodes
  // (PHASE-C §5a / §6). A technique is pre-attack only when EVERY one of its tactics is in this set; a technique
  // that also carries a later tactic bands normally. ATLAS `ml-model-access` is pre-attack per §5a (this corrects
  // the phase-A deviation that omitted it).
  const PRE_ATTACK_TACTICS = new Set(['reconnaissance', 'resource-development', 'ml-model-access']);

  // Kill-chain lens — tactic shortname -> band (PHASE-C §5a). Exhaustive over Enterprise, ICS, Mobile and ATLAS
  // tactic shortnames; pre-attack tactics are NOT here (they go to the strip), and any tactic not listed folds to
  // the fallback band. A multi-tactic technique takes the EARLIEST banded stage (lowest band index among its
  // listed tactics); only if none of its tactics is listed does it fall to the fallback. Mobile aligns with
  // Enterprise; Mobile-only tactics (network-effects, remote-service-effects) are unlisted -> fallback band 2.
  const TACTIC_BAND = {
    // 0 — Initial foothold
    'initial-access': 0,
    // 1 — Identity & execution
    'execution': 1, 'credential-access': 1, 'privilege-escalation': 1, 'defense-evasion': 1,
    'evasion': 1 /* ICS */, 'ml-attack-staging': 1 /* ATLAS */,
    // 2 — Internal movement
    'persistence': 2, 'discovery': 2, 'lateral-movement': 2, 'command-and-control': 2,
    // 3 — Objectives
    'collection': 3, 'exfiltration': 3, 'impact': 3,
    'inhibit-response-function': 3 /* ICS */, 'impair-process-control': 3 /* ICS */,
  };

  // Band -> icon-set skeleton: cosmetic only, never coverage. The icon keys ship as currentColor-tinted masks
  // under assets/sim-icons/ (Lucide, ISC — see assets/sim-icons/LICENSE). ATLAS prefers the AI-leaning icons.
  const ICON_SETS = [
    ['internet', 'public-cloud', 'cloud-infrastructure', 'remote-access', 'attack-surface', 'partners', 'network', 'branch'],
    ['identity', 'api', 'configuration', 'endpoint', 'code', 'saas'],
    ['application', 'components', 'cicd', 'server-infrastructure', 'campus', 'automated-operations'],
    ['data', 'data-center', 'ai-ready-data', 'model', 'iot', 'soc'],
  ];
  const ATLAS_ICON_SETS = [
    ['internet', 'public-cloud', 'attack-surface', 'remote-access'],
    ['identity', 'api', 'model', 'code'],
    ['application', 'automated-operations', 'components', 'model'],
    ['ai-ready-data', 'data', 'ai', 'model'],
  ];

  // The three scenario-ladder views (STEP6-SCENARIOS; step 15 removed Defense in Depth). The board is re-coloured by the
  // SAME binary coverage model (SimEngine.techniqueStatus) — only the inPlace mitigation set fed to the verdict changes:
  //   none              — the floor: no controls ({∅,∅}).
  //   baseline          — the user's real marked posture, exactly as state.inPlace (the old 'posture' lens, renamed).
  //   virtual-patching  — baseline PLUS a forcibly-added WAF + network-perimeter ATT&CK mitigation layer on perimeter
  //                       elements only (HYPOTHETICAL). On the modelled route / threat model sequences it also sets the
  //                       hypothetical perimeter block rate — the user's Control Effectiveness (CyberPath.stepRate).
  // The forced scenario is always labelled HYPOTHETICAL and names the exact M-ids it adds (scenarioNote /
  // scenarioMids / the scenario self-attestation) — it must never read as the user's real posture.
  const PRESETS = [
    { id: 'none', label: 'None' },
    { id: 'baseline', label: 'Baseline' },
    { id: 'virtual-patching', label: 'Virtual Patching' },
  ];
  const DEFAULT_PRESET = 'baseline';

  // The forced ATT&CK mitigation layers, by attackId (M-id) + human label (for the auditable tooltip / note).
  // GROUNDED: every id here was verified present in the live Enterprise ATT&CK model at build/test time (step6
  // M-id grounding test) — none is invented. They are Enterprise mitigation ids, so they only bite Enterprise
  // techniques that map to them; ICS/ATLAS/Mobile nodes are simply unaffected (honest, not a bug).
  const MID_LABELS = {
    M1050: 'Exploit Protection', M1037: 'Filter Network Traffic', M1031: 'Network Intrusion Prevention',
    M1021: 'Restrict Web-Based Content', M1030: 'Network Segmentation',
  };
  const VP_LAYER = ['M1050', 'M1037', 'M1031', 'M1021', 'M1030'];           // WAF + network perimeter
  // The forced layer each scenario adds. Baseline/None force nothing.
  const SCENARIO_LAYER = { 'virtual-patching': VP_LAYER };
  const FORCED_PRESETS = new Set(['virtual-patching']);

  /** A preset's human label ('Virtual Patching'), or the raw id when unknown. */
  function presetLabel(preset) {
    const p = PRESETS.find(x => x.id === preset);
    return p ? p.label : preset;
  }
  /**
   * The forced M-ids a scenario adds (a fresh array); [] for none/baseline. The UI uses this for the tooltip.
   * Step 13: Virtual Patching (the WAF + network-perimeter layer) applies at the PERIMETER only. With a `scope`
   * ({ perimeter: boolean }) the result is what the scenario adds on THAT element: off the perimeter, Virtual Patching
   * adds nothing. Without a scope: every M-id the scenario can add.
   */
  function scenarioMids(preset, scope) {
    if (!SCENARIO_LAYER[preset]) return [];
    if (scope && scope.perimeter === false) return [];
    return SCENARIO_LAYER[preset].slice();
  }
  /**
   * The one-line HYPOTHETICAL banner for a forced scenario, naming the exact forced M-ids, what it does to the modelled
   * block rates (step 15), and that nothing is executed. '' for none/baseline (no scenario note).
   */
  /** CTRLEFF: "95% " — Virtual Patching's current perimeter rate from CyberPath, or '' when CyberPath is not loaded. */
  function vpRateWords() {
    const P = global.CyberPath;
    return P && P.getEffectiveness && P.fmtPct ? P.fmtPct(P.getEffectiveness().vpPerimeter) + ' ' : '';
  }
  function scenarioNote(preset, source) {
    if (!FORCED_PRESETS.has(preset)) return '';
    const label = presetLabel(preset);
    // CTRLEFF: the perimeter rate is the user's Control Effectiveness (CyberPath — the one source of the coefficients)
    // CTRLEFF review: on a generated estate the control is hidden — a non-default rate then says where it is set
    const P = global.CyberPath;
    const ptr = source === 'generated' && P && P.effPointer ? P.effPointer('vpPerimeter') : '';
    const tail = ' Coverage shown is what those controls would add; on the modelled route and threat model sequences the scenario'
      + ' also sets a hypothetical ' + vpRateWords() + 'block rate on perimeter steps (' + (ptr ? ptr + '; ' : '') + 'an assumption, not a measured likelihood). No exploit is run.';
    // the perimeter definition is the one THIS estate uses (step 13 review: a generated estate has no topology, so it
    // must not be told "next to an external party"); without a source, no definition is claimed
    const def = source ? ' (' + perimeterDefinition(source) + ')' : '';
    return 'Hypothetical: ' + label + ' forcibly adds ' + VP_LAYER.join(', ')
      + ' (WAF + network perimeter) to your baseline on perimeter elements only' + def + '.' + tail;
  }
  /**
   * Step 13 review: the ONE wording of what "perimeter" means for an estate source, used verbatim by the banner, the
   * scenario tooltips, the HUD and the detail panel so they never disagree. It matches markPerimeter exactly:
   *   drawio    — an element (never an external party) next to an external party you drew, or whose trust ZONE is a
   *               DMZ / internet / perimeter / public / external zone (CyberPath.rolesOf → perimeter; label words never count);
   *   generated — no topology: the first band (initial foothold) stands in for the perimeter.
   */
  function perimeterDefinition(source) {
    return source === 'drawio'
      ? 'next to an external party you drew, or in a DMZ / internet / perimeter / public / external trust zone'
      : 'a generated estate has no topology, so its first band — initial foothold — stands in for the perimeter';
  }

  // Per-state glyph (the forced-colors carrier): ✓ M D ✕ · ∅ (PHASE-C §4 / §8). `·` for unmapped, `∅` for inert.
  const GLYPH = { covered: '✓', mitigated: 'M', detected: 'D', gap: '✕', unmapped: '·', inert: '∅' };

  // one shared numeric collator so CVE/id ordering is deterministic and cheap
  const idOrder = new Intl.Collator(undefined, { numeric: true }).compare;

  /** The technique object carried from either a raw technique or a `{ tech }` result entry (sim-engine.js). */
  function techOf(arg) {
    if (arg && typeof arg === 'object' && arg.tech && typeof arg.tech === 'object') return arg.tech;
    return arg;
  }
  /** A technique's tactic shortnames, always an array. */
  function tacticsOf(arg) {
    const t = techOf(arg);
    return t && Array.isArray(t.tactics) ? t.tactics : [];
  }

  /**
   * The band a technique folds to: 0 Initial foothold | 1 Identity & execution | 2 Internal movement | 3 Objectives.
   * A multi-tactic technique takes the EARLIEST (lowest) band among the tactics that ARE listed (PHASE-C §5a fixed
   * priority); only a technique whose every tactic is unlisted falls to the fallback (band 2). Deterministic —
   * never RNG. Accepts a technique object or a `{ tech }` result entry.
   */
  function bandForTechnique(arg) {
    const tactics = tacticsOf(arg);
    let band = Infinity;
    for (const name of tactics) {
      if (Object.prototype.hasOwnProperty.call(TACTIC_BAND, name)) {
        const b = TACTIC_BAND[name];
        if (b < band) band = b;
      }
    }
    return band === Infinity ? FALLBACK_BAND : band;
  }

  /** True when a technique is pure pre-attack (every tactic is recon / resource-dev / ml-model-access): a chip. */
  function isPreAttack(arg) {
    const tactics = tacticsOf(arg);
    return tactics.length > 0 && tactics.every(name => PRE_ATTACK_TACTICS.has(name));
  }

  /** A cosmetic icon key for a band, chosen from the band's set by a prng float in [0,1). Stable per node (the
   *  caller derives rand01 from the seed + node id), never encodes coverage. domain picks the ATLAS-leaning set. */
  function iconFor(band, domain, rand01) {
    const sets = domain === 'atlas' ? ATLAS_ICON_SETS : ICON_SETS;
    const set = sets[band] || sets[FALLBACK_BAND];
    const r = typeof rand01 === 'number' && rand01 >= 0 && rand01 < 1 ? rand01 : 0;
    return set[Math.min(set.length - 1, Math.floor(r * set.length))];
  }

  /** Band chrome: the label and the honesty sub-line. Generated estates only (the drawio "your trust zone"
   *  kindNote is phase B's). */
  function bandMeta(index) {
    return {
      index,
      label: BAND_LABELS[index] || BAND_LABELS[FALLBACK_BAND],
      kindNote: 'kill-chain stage — illustrative, not a network tier',
    };
  }

  // ---------- phase C: presets, the per-node verdict, KEV ----------

  /**
   * The inPlace set for a scenario (STEP6-SCENARIOS). Pure: returns a NEW object with NEW Sets, never mutating the
   * caller's. `domains` is the active domains, so a forced layer adds the key '<domain>|<M-id>' for every active
   * domain. Scenarios touch MITIGATIONS only — detections are carried through untouched.
   *   none              -> {∅, ∅}
   *   baseline          -> { new Set(mit), new Set(det) }                       (identical to the old 'posture')
   *   virtual-patching  -> { mit ∪ forced(VP_LAYER, domains),           new Set(det) }
   * Monotonic by construction: none ⊆ baseline ⊆ virtual-patching (as mitigation key sets),
   * so the covered/non-gap set only grows up the ladder. Note the forced keys use the M-id directly; nodeCoverage
   * additionally resolves each M-id to the mitigation-object id the live engine compares against (see there).
   */
  function presetInPlace(inPlace, preset, domains, scope) {
    const mit = inPlace && inPlace.mitigations ? inPlace.mitigations : new Set();
    const det = inPlace && inPlace.detections ? inPlace.detections : new Set();
    if (preset === 'none') return { mitigations: new Set(), detections: new Set() };
    const outMit = new Set(mit);                 // baseline == the user's real inPlace; scenarios add on top
    // step 13: the layer THIS element gets (Virtual Patching is perimeter-only; see scenarioMids). No scope → the full layer.
    const layer = SCENARIO_LAYER[preset] ? scenarioMids(preset, scope) : null;
    if (layer) for (const d of (domains || [])) for (const m of layer) outMit.add(d + '|' + m);
    return { mitigations: outMit, detections: new Set(det) };
  }

  /**
   * One KEV CVE for a technique — chosen ONLY from that technique's own t.cves (never CVE -> node). When several
   * qualify, order so a CVE whose role for THIS technique is `exploitation_technique` comes first, then by id
   * (deterministic). The wording is a mapping statement, not an exploit claim (PHASE-C §5c / §6). Empty t.cves ->
   * null (honest absence; no fabricated id). Roles are read from resultsForDomain.kev for THIS technique only.
   */
  function chooseKev(t, resultsForDomain) {
    if (!t || !Array.isArray(t.cves) || t.cves.length === 0) return null;
    const kev = resultsForDomain && resultsForDomain.kev;
    const techId = t.tech && t.tech.id;
    const roleOf = capId => {
      if (!kev || !kev.cves || techId == null) return new Set();
      const c = kev.cves.get(capId);
      const roles = c && c.roles ? c.roles.get(techId) : null;
      return roles instanceof Set ? roles : new Set();
    };
    const candidates = t.cves.slice().sort((a, b) => {
      const ea = roleOf(a).has('exploitation_technique') ? 0 : 1;
      const eb = roleOf(b).has('exploitation_technique') ? 0 : 1;
      if (ea !== eb) return ea - eb;
      return idOrder(a, b);
    });
    const id = candidates[0];
    const roles = [...roleOf(id)];
    const roleText = roles.length ? roles.map(r => String(r).replace(/_/g, ' ')).join(', ') : 'mapped';
    return { id, roles, text: 'CTID maps ' + id + ' to this technique (role: ' + roleText + ')' };
  }

  /** Coverage phrasing (PHASE-C §4/§6 exact wording). Every non-grey state carries the in-place/total fraction.
   *  Baseline wording is unchanged. Under a FORCED scenario "marked" would credit the user with controls the scenario
   *  adds, so it reads "in place, incl. scenario-added controls"; under None a gap would read as "you marked none" when
   *  None only SETS ASIDE what the user marked, so it says so. */
  function coverWords(state, m, mT, x, xT, preset) {
    if (preset && FORCED_PRESETS.has(preset)) {
      const scen = presetLabel(preset);
      switch (state) {
        case 'covered':
          return 'mitigation and detection in place, incl. controls the ' + scen + ' scenario adds (mitigations ' + m + ' of ' + mT
            + '; detections ' + x + ' of ' + xT + ')';
        case 'mitigated':
          return 'mitigation in place, incl. controls the ' + scen + ' scenario adds (' + m + ' of ' + mT + '); no detection in place';
        case 'detected':
          return 'detection marked in place (' + x + ' of ' + xT + '); no mitigation in place, even with the ' + scen + ' scenario';
        case 'gap':
          return 'control mapped — none in place, even with the ' + scen + ' scenario (mitigations 0 of ' + mT + '; detections 0 of ' + xT + ')';
        default: break;
      }
    }
    if (preset === 'none' && state === 'gap')
      return 'control mapped — none in place under the None scenario, which sets aside your marked controls (mitigations 0 of ' + mT + '; detections 0 of ' + xT + ')';
    switch (state) {
      case 'covered':
        return 'mitigation and detection marked in place (mitigations ' + m + ' of ' + mT
          + '; detections ' + x + ' of ' + xT + ')';
      case 'mitigated':
        return 'mitigation marked in place (' + m + ' of ' + mT + '); no detection in place';
      case 'detected':
        return 'detection marked in place (' + x + ' of ' + xT + '); no mitigation in place';
      case 'gap':
        return 'control mapped — none marked in place (mitigations 0 of ' + mT + '; detections 0 of ' + xT + ')';
      case 'unmapped':
        return 'no control mapped in the data';
      case 'inert':
        return 'no in-scope technique on this asset';
      default:
        return '';
    }
  }

  /**
   * The honest wording when a node has no KEV CVE (PHASE-C §6 "No KEV ≠ safer"). Two DISTINCT reasons must not be
   * conflated: a domain that DOES support KEV (enterprise-attack / mobile-attack, r.mappingStatus.kev === 'ok') but
   * whose technique simply has no mapped KEV CVE — the common case — vs a domain KEV is not mapped for at all
   * (ICS / ATLAS). An inert node has no technique, so no KEV concept. */
  function kevAbsentText(t, resultsForDomain) {
    if (!t) return '';
    const st = resultsForDomain && resultsForDomain.mappingStatus ? resultsForDomain.mappingStatus.kev : null;
    return st === 'ok'
      ? 'CTID maps no KEV CVE to this technique'
      : 'KEV not mapped for this domain';
  }

  /**
   * The self-attestation clause (PHASE-C §6): a coloured node is a claim the user made, not verified efficacy.
   * Under a FORCED scenario (virtual-patching) a covered/mitigated/detected node must NOT claim
   * "marked in place by you" alone — its colour includes controls the scenario forcibly adds, so it says so
   * (STEP6 honesty). Baseline/None keep the real-posture attestation.
   */
  function selfAttestFor(state, preset) {
    if (state === 'covered' || state === 'mitigated' || state === 'detected') {
      if (FORCED_PRESETS.has(preset))
        return 'includes controls the ' + presetLabel(preset) + ' scenario adds — not only what you marked in the Hunt Planning';
      return 'marked in place by you in the Hunt Planning';
    }
    if (state === 'gap')
      return preset === 'none' ? 'the None scenario sets aside every control you marked' : 'you have marked no control of this class';
    return '';   // unmapped / inert: nothing to attest
  }

  /**
   * Step 13 review: WHY a forced scenario adds none of THIS technique's mapped mitigations on this element (scope:
   * { perimeter, preAttack }). `alreadyMarked`: a mitigation the scenario would add here is one you already marked.
   */
  function noneAddedWhy(preset, scope, alreadyMarked) {
    const label = presetLabel(preset);
    const beyond = alreadyMarked ? ' beyond those you marked' : '';
    if (scope && scope.preAttack)
      return 'pre-attack activity off your estate — the ' + label + ' scenario adds none of this technique’s mapped mitigations here' + beyond;
    if (scope && scope.perimeter === false && scenarioMids(preset, scope).length === 0)
      return label + ' applies at the perimeter only, so it adds nothing on this element';
    return 'the ' + label + ' scenario adds none of this technique’s mapped mitigations here' + beyond;
  }

  function buildVerdict(state, t, resultsForDomain, mInPlace, mTotal, xInPlace, xTotal, preset, none) {
    // step 13 review: a forced scenario that adds NONE of this technique's mapped mitigations on this element (Virtual
    // Patching off the perimeter; a technique the forced layer does not map to; one you already marked) leaves it at
    // your baseline — baseline wording plus the reason, said ONCE (in selfAttest), never "includes controls the scenario adds"
    if (none) {
      const v = buildVerdict(state, t, resultsForDomain, mInPlace, mTotal, xInPlace, xTotal, 'baseline');
      if (v.selfAttest) v.selfAttest += ' (' + none.why + ')';
      v.scenarioAdded = [];
      v.scenarioAddsNone = true;
      v.scenarioWhy = none.why;
      v.offPerimeter = !!none.offPerimeter;
      return v;
    }
    const direct = !!(t && Array.isArray(t.evidence) && t.evidence.some(e => ((e && e.via) || []).length === 0));
    const kev = t ? chooseKev(t, resultsForDomain) : null;
    const grey = state === 'unmapped' || state === 'inert';
    return {
      state,
      glyph: GLYPH[state] || '·',
      mInPlace, mTotal, xInPlace, xTotal,
      fraction: grey ? null : { mInPlace, mTotal, xInPlace, xTotal },
      direct,
      kev,
      kevAbsent: kev ? '' : kevAbsentText(t, resultsForDomain),
      inWords: coverWords(state, mInPlace, mTotal, xInPlace, xTotal, preset),
      selfAttest: selfAttestFor(state, preset),
    };
  }

  /**
   * The per-node verdict (PHASE-C §4). Reads the node's technique from resultsForDomain, intercepts the
   * no-control-mapped case as grey `unmapped` BEFORE any status is read (the central honesty move — grey under
   * EVERY preset including Your-posture), then colours by the pure SimEngine.techniqueStatus under the preset's
   * subset of the real posture. Writes nothing to r/t.
   *   node:            { techId, domain, ... }
   *   resultsForDomain the r for node.domain (r.techniques is a Map techId -> t)
   *   preset           one of PRESETS ids
   *   inPlace          the user's real { mitigations:Set, detections:Set }
   *   domains          the active domains, threaded into presetInPlace so a forced layer keys every active domain
   */
  function nodeCoverage(node, resultsForDomain, preset, inPlace, domains, scope) {
    const t = node && resultsForDomain && resultsForDomain.techniques
      ? resultsForDomain.techniques.get(node.techId) : null;
    if (!t) return buildVerdict('inert', null, resultsForDomain, 0, 0, 0, 0, preset);
    const mTotal = Array.isArray(t.mitigations) ? t.mitigations.length : 0;
    const xTotal = Array.isArray(t.detections) ? t.detections.length : 0;
    // the grey `unmapped` interception fires FIRST, under EVERY scenario — forcing M-ids cannot colour a technique
    // that maps to no control at all (PHASE-C §4 / STEP6 honesty).
    if (mTotal === 0 && xTotal === 0) return buildVerdict('unmapped', t, resultsForDomain, 0, 0, 0, 0, preset);
    const SE = global.SimEngine;
    const effective = presetInPlace(inPlace, preset, domains, scope);
    // The forced layers are ATT&CK mitigation M-ids (M1050…). techniqueStatus compares '<domain>|<id>' against the
    // ids in t.mitigations, which in the LIVE model are the mitigation objects' ids (STIX course-of-action ids),
    // NOT the M-id. So translate each forced M-id to the id form THIS domain's model uses before the engine reads
    // it — otherwise a forced layer could never bite real data. The hand-built fixtures key t.mitigations by the
    // M-id directly, so the M-id key from presetInPlace already matches there and this adds nothing. Pure w.r.t.
    // the caller's inPlace (effective.mitigations is our own fresh Set).
    if (FORCED_PRESETS.has(preset) && resultsForDomain && resultsForDomain.mitigations) {
      const d = node.domain;
      for (const [id, e] of resultsForDomain.mitigations) {
        const a = e && e.obj ? e.obj.attackId : null;
        if (a && effective.mitigations.has(d + '|' + a)) effective.mitigations.add(d + '|' + id);
      }
    }
    const cov = SE.techniqueStatus(t, effective, node.domain);
    if (!FORCED_PRESETS.has(preset)) return buildVerdict(cov.status, t, resultsForDomain, cov.mInPlace, cov.mTotal, cov.xInPlace, cov.xTotal, preset);
    // step 13 review: what the scenario adds on THIS technique here = its mapped mitigations in place under the scenario
    // that you had NOT marked yourself (per technique, not per element). Empty → baseline wording + the reason.
    const added = scenarioAddedOn(t, node.domain, resultsForDomain, inPlace, effective);
    if (!added.length) {
      const forcedHere = scenarioMids(preset, scope);
      const alreadyMarked = mitAttackIdsOf(t, resultsForDomain).some(a => forcedHere.indexOf(a) !== -1);
      const offPerimeter = !!scope && scope.perimeter === false && !scope.preAttack && forcedHere.length < scenarioMids(preset).length;
      return buildVerdict(cov.status, t, resultsForDomain, cov.mInPlace, cov.mTotal, cov.xInPlace, cov.xTotal, preset,
        { why: noneAddedWhy(preset, scope, alreadyMarked), offPerimeter });
    }
    const v = buildVerdict(cov.status, t, resultsForDomain, cov.mInPlace, cov.mTotal, cov.xInPlace, cov.xTotal, preset);
    v.scenarioAdded = added;
    return v;
  }
  /** A technique's mapped mitigations as ATT&CK M-ids (the live model keys them by STIX id; fixtures by the M-id). */
  function mitAttackIdsOf(t, resultsForDomain) {
    const mm = resultsForDomain && resultsForDomain.mitigations;
    return (Array.isArray(t && t.mitigations) ? t.mitigations : []).map(id => {
      const e = mm && mm.get ? mm.get(id) : null;
      return (e && e.obj && e.obj.attackId) || id;
    });
  }
  /**
   * Step 13 review: the M-ids a forced scenario adds on THIS technique on this element — mapped mitigations in place
   * under `effective` (the scenario's set for the element's scope) that the user's own `inPlace` does not hold. Sorted,
   * de-duplicated. Never credits the user with a scenario control, never credits the scenario with a user's control.
   */
  function scenarioAddedOn(t, domain, resultsForDomain, inPlace, effective) {
    const user = (inPlace && inPlace.mitigations) || new Set();
    const mm = resultsForDomain && resultsForDomain.mitigations;
    const out = new Set();
    for (const id of (Array.isArray(t && t.mitigations) ? t.mitigations : [])) {
      const e = mm && mm.get ? mm.get(id) : null;
      const aid = (e && e.obj && e.obj.attackId) || id;
      const eff = effective.mitigations.has(domain + '|' + id) || effective.mitigations.has(domain + '|' + aid);
      const mine = user.has(domain + '|' + id) || user.has(domain + '|' + aid);
      if (eff && !mine) out.add(aid);
    }
    return [...out].sort(idOrder);
  }

  // ---------- phase B helpers (pure; NOT UI-wired until step 4) ----------

  // §5b word buckets. Reuse tm-parse's hasWord (whole-word match) when present; the §5b-specific zone words sit
  // alongside tm-parse's own BOUNDARY/DATASTORE/ENTITY lists so a drawio zone classifies the same way the threat-
  // model tab reads it.
  const LAYER0_WORDS = ['perimeter', 'dmz', 'external', 'internet', 'public'];
  const LAYER1_WORDS = ['identity', 'api', 'gateway', 'auth'];
  const LAYER2_WORDS = ['internal', 'app', 'service', 'mesh', 'process'];
  // band 3 (the target): the §5b words, as a self-contained superset consistent with tm-parse's DATASTORE_WORDS
  // (unioned at call time when tm-parse is loaded, so a drawio zone classifies the same way the threat-model tab reads it).
  const LAYER3_WORDS = ['data', 'store', 'datastore', 'database', 'db', 'vault', 'bucket', 'storage',
    'repository', 'repo', 'warehouse', 'data lake', 'historian', 's3', 'blob', 'backup'];

  function hasWordIn(text, words) {
    const TM = global.TMParse;
    const low = String(text || '').toLowerCase();
    if (TM && typeof TM.hasWord === 'function') return TM.hasWord(low, words);
    return words.some(w => new RegExp('\\b' + String(w).replace(/[-/\\^$*+?.()|[\]{}]/g, '\\$&') + '\\b').test(low));
  }
  function datastoreWords() {
    const TM = global.TMParse;
    return TM && Array.isArray(TM.DATASTORE_WORDS) ? LAYER3_WORDS.concat(TM.DATASTORE_WORDS) : LAYER3_WORDS;
  }

  /**
   * §5b: a drawio element's band from its type / zone label / context. An `ai`-flagged element goes to the ATLAS
   * sub-estate (band resolved there by its technique's tactics). A datastore / crown jewel is band 3 (the target).
   * Otherwise the zone/context words cascade perimeter -> identity -> internal -> data; unresolved -> band 2,
   * flagged "zone unclassified". Pure.
   */
  function elementLayer(type, zone, context) {
    const ctx = context && typeof context === 'object' ? context : {};
    if (ctx.ai) return { band: null, atlas: true, note: 'ai element — ATLAS sub-estate' };
    const text = String(zone || '') + ' ' + String(typeof context === 'string' ? context : (ctx.label || ''));
    if (type === 'datastore' || ctx.crownJewel || hasWordIn(text, datastoreWords())) return { band: 3 };
    if (hasWordIn(text, LAYER0_WORDS)) return { band: 0 };
    if (hasWordIn(text, LAYER1_WORDS)) return { band: 1 };
    if (hasWordIn(text, LAYER2_WORDS)) return { band: 2 };
    return { band: 2, note: 'zone unclassified' };
  }

  /**
   * §5c: pick an in-scope technique that fits a drawio element's band. `candidates` is an array of
   * { techId, tech } (the domain's in-scope techniques, caller-ordered — deterministically, e.g. ascending
   * attackId). Returns the first candidate whose bandForTechnique equals `band` and is not already in `used`
   * (a Set), or null when none fits (an inert element — never force-fit). Pure.
   */
  function assignTechnique(band, candidates, used) {
    for (const c of candidates || []) {
      if (!c) continue;
      if (used && used.has(c.techId)) continue;
      if (bandForTechnique(c.tech) === band) return c.techId;
    }
    return null;
  }

  /**
   * Step 12: ROLE-AWARE technique assignment for a drawio element (realism for the modelled route). Same contract as
   * assignTechnique — the technique must fold to the element's band and not be used yet; nothing is invented and an
   * element with no fitting technique stays inert — but among the fitting candidates it PREFERS the ATT&CK techniques
   * typical for the element's role (an edge gateway → Exploit Public-Facing Application / External Remote Services, a
   * hypervisor → Exploitation of Remote Services, a data store → Data from Information Repositories …), then an
   * ATT&CK family not yet used in the same band, then ascending attackId. Deterministic and seed-independent.
   *   info: { label, type, zone, context }   band: 0..3   candidates: [{techId, tech, attackId}]   used: Set(techId)
   *   familiesUsed: Set('T1078') per band (optional) — updated by the caller
   */
  const ROLE_PREFS = {
    perimeter: ['T1190', 'T1133', 'T1078', 'T1110', 'T1199', 'T1566'],
    user: ['T1566', 'T1078', 'T1189', 'T1204', 'T1110'],
    partner: ['T1199', 'T1195', 'T1078', 'T1133', 'T1566'],
    identity: ['T1078', 'T1110', 'T1556', 'T1003', 'T1558', 'T1552', 'T1098', 'T1021', 'T1562'],
    hypervisor: ['T1210', 'T1021', 'T1068', 'T1078', 'T1046', 'T1570'],
    network: ['T1557', 'T1040', 'T1021', 'T1046', 'T1210', 'T1018', 'T1090'],
    cicd: ['T1552', 'T1195', 'T1072', 'T1021', 'T1210', 'T1505', 'T1059'],
    server: ['T1210', 'T1190', 'T1059', 'T1068', 'T1021', 'T1505', 'T1071'],
    secrets: ['T1552', 'T1555', 'T1003', 'T1005', 'T1213', 'T1530'],
    backup: ['T1490', 'T1486', 'T1485', 'T1005', 'T1530', 'T1039'],
    audit: ['T1070', 'T1562', 'T1005', 'T1213', 'T1530'],
    data: ['T1005', 'T1213', 'T1530', 'T1039', 'T1041', 'T1567', 'T1486', 'T1485', 'T1565'],
    other: ['T1021', 'T1210', 'T1550', 'T1068', 'T1078', 'T1570', 'T1046'],
  };
  function elementRole(info) {
    const ctx = info && info.context && typeof info.context === 'object' ? info.context : {};
    const text = [info && info.label, ctx.purpose].filter(Boolean).join(' ').toLowerCase();
    const zone = String((info && info.zone) || '').toLowerCase();
    const has = words => words.some(w => text.indexOf(w) !== -1);
    if (info && info.type === 'entity') return /partner|vendor|supplier|third|provider/.test(text) ? 'partner' : 'user';
    if (has(['secret', 'key management', 'kms', 'hsm', 'vault', 'credential store'])) return 'secrets';
    if (has(['backup', 'storage'])) return 'backup';
    if (has(['audit', 'log', 'lineage', 'evidence'])) return 'audit';
    if (info && info.type === 'datastore') return 'data';
    if (has(['waf', 'firewall', 'gateway', 'vpn', 'edge', 'ddos', 'ingress', 'reverse proxy']) || /dmz|internet|perimeter/.test(zone)) return 'perimeter';
    if (has(['identity', 'iam', 'sso', 'directory', 'siem', 'security operations', 'secops'])) return 'identity';
    if (has(['hypervisor', 'virtualis', 'virtualiz', 'vmware', 'esxi', 'vcenter'])) return 'hypervisor';
    if (has(['network', 'router', 'switch', 'segmentation', 'connectivity', 'backbone'])) return 'network';
    if (has(['ci/cd', 'cicd', 'pipeline', 'mlops', 'llmops', 'devops', 'deploy', 'registry'])) return 'cicd';
    return 'server';
  }
  function assignTechniqueFor(info, band, candidates, used, familiesUsed) {
    const prefs = ROLE_PREFS[elementRole(info)] || ROLE_PREFS.other;
    const rankOf = aid => {
      const i = prefs.findIndex(p => aid === p || aid.indexOf(p + '.') === 0);
      if (i >= 0) return i;
      const j = ROLE_PREFS.other.findIndex(p => aid === p || aid.indexOf(p + '.') === 0);
      return j >= 0 ? 50 + j : 100;
    };
    let best = null, bestKey = null;
    for (const c of candidates || []) {
      if (!c || (used && used.has(c.techId)) || bandForTechnique(c.tech) !== band) continue;
      const aid = String(c.attackId || (c.tech && c.tech.attackId) || '');
      const fam = aid.split('.')[0];
      const key = [rankOf(aid), familiesUsed && familiesUsed.has(fam) ? 1 : 0];
      if (!best || key[0] < bestKey[0] || (key[0] === bestKey[0] && key[1] < bestKey[1])) { best = c; bestKey = key; }
      // ties keep the earlier candidate (candidates arrive in ascending attackId) — deterministic
    }
    return best ? best.techId : null;
  }

  global.CyberMap = {
    assignTechniqueFor, elementRole, ROLE_PREFS,
    // placement + chrome (also used by buildGeneratedEstate)
    bandForTechnique, isPreAttack, iconFor, bandMeta,
    PRESETS, DEFAULT_PRESET,
    // step6 scenario ladder: forced layers + hypothetical framing
    scenarioMids, scenarioNote, perimeterDefinition, scenarioAddedOn, presetLabel, VP_LAYER, SCENARIO_LAYER, MID_LABELS, FORCED_PRESETS,
    // phase C: verdict, presets, KEV
    nodeCoverage, presetInPlace, chooseKev,
    // phase B helpers (pure; wired in step 4)
    elementLayer, assignTechnique,
    // data the above fold from (exposed for tests / phase B)
    BAND_LABELS, FALLBACK_BAND, PRE_ATTACK_TACTICS, TACTIC_BAND, ICON_SETS, ATLAS_ICON_SETS, GLYPH,
  };
})(window);
