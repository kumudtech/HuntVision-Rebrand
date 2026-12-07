/*
 * tm-reconstruct.js — from any diagram to the data-flow diagram the threat model reads (the architecture-to-drawio-dfd
 * skill's steps 4 to 7, in the browser). Global `TMReconstruct`.
 *
 *   read the file (TMParse, with its Scene) ─► already a CSA DFD? (DfdBuild.isDfdScene) ─► read as drawn (asDrawn)
 *                                            └► the rules (DfdBuild.build, in the build worker) ─► finishOutcome:
 *      step 4  DfdCheck.check(raw, fix: false): the errors as found; TMParse.finish's repairs become questions;
 *              DfdCheck.check(fix: true, redraw: 'always'): the fixes; the errors left
 *      step 5  the self-check (everything read used or explained, counts, zones, order, read back, reach)
 *      step 6  roundTrip: DfdCheck.toDrawio(readable) ─► TMParse.parseDrawio ─► ★ tidy ─► same()? ─► THE model
 *      step 7  the deliverables: the .drawio, a preview .png, the skill's model.json, a summary
 *
 * Nothing leaves the browser: no request is made here but for the app's own build worker script. Text in a diagram is
 * data: it is never acted on, and it reaches the page only through textContent.
 *
 * API:
 *   candidates(file)                 → {kind, list: [{n, label, kind, score}], best}  (pages or slides; a PDF's pages
 *                                       scored by TMPdf, up to 50 of them and for at most 10 s)
 *   fromFile(file, {onStage, signal, page, asDrawn, rebuild, overrides}) → Outcome
 *   fromImage(image, opts)           → Outcome  (a picture: TMVision reads it, the rules rebuild it with picture
 *                                       tolerances; the picture is the original beside the result)
 *   fromScene(scene, opts)           → Outcome
 *   fromModel(reply, opts)           → Outcome  (the Claude upgrade, §7: Claude's reading of a picture, scaled to the
 *                                       picture's pixels, then steps 4 to 6; compared with the in-browser draft)
 *   asDrawn(model, scene, meta)      → Outcome  (an input that is already a DFD: today's model, verified)
 *   rebuild(recon, overrides, opts)  → Outcome  (the analyst's decisions replayed by scene id)
 *   roundTrip(model, method)         → {model, drawio, readback: {equal, diffs}}
 *   same(a, b)                       → {equal, diffs}
 *   reach(model, run)                → {ran, crownJewels, unreached, exposurePoints, pairs, notShown, sequences}
 *                                       (run: the threat model run of this model, {sequences, uncovered}: which pairs it
 *                                       shows as attack sequences; without one, none is said to be shown or not)
 *   preview(outcome, model, opts)    → Promise<Blob> (PNG)
 *   skillJson(outcome, model, opts)  → the skill's model.json
 *   editedSinceBuild(outcome, model) → true | false | null (whether the model.json must be the layout's)
 *   summary(outcome, model, opts)    → text (§6.5)
 *   stop()                           → terminate the build worker and any picture reading under way
 *   Outcome = {kind: 'as-drawn'|'translated'|'skill', model, drawio, recon, original, build?, image?}
 *   original = {kind: 'shapes', scene} | {kind: 'pdf-page', blob, size, pageNo, scene} (a PDF page as rendered)
 *            | {kind: 'picture', blob, size, work, scene} (the picture itself) | null
 *
 * A PDF (js/tm-pdf.js): its best page (or the one chosen) is read from its drawing operators into a Scene and rebuilt
 * like any other; a page that is a picture (a scan, one big embedded picture) is rendered as a PNG and read by the
 * picture reader (js/tm-vision.js), as is any picture, picture-only slide or draw.io page that is only a picture.
 */
(function (global) {
  'use strict';

  const clone = v => JSON.parse(JSON.stringify(v));
  const str = v => (v == null ? '' : String(v));
  const plural = (n, one, many) => `${n.toLocaleString('en')} ${n === 1 ? one : many || one + 's'}`;
  const now = () => (global.performance ? global.performance.now() : Date.now());
  const STAR = /\s*★\s*$/u;
  const norm = s => str(s).replace(STAR, '').replace(/\s+/g, ' ').trim();
  const ITEMS_MAX = 400;
  /**
   * Picture reading ships as beta while the held-out real-world pictures miss the floors (SPEC2 §10.2: El ≥ .70, Flows
   * ≥ .60, Dir ≥ .55). Set from the measured result (tests2/realworld, read-back model, png): MEASURED is the held-out
   * part of the first split (6 pictures), MEASURED_B the second held-out part (4 pictures, read only at the final gate).
   * Beta is on while either misses a floor. While on, a picture's comparison carries a banner and every data flow is
   * listed for the analyst to check, in a list of its own (tier 'beta': "Check every data flow against the picture"),
   * apart from the reading's own questions (tier 'model', what it suspects it got wrong). fromScene's opts.beta overrides
   * it (the tests read both ways).
   */
  const BETA_MEASURED = Object.freeze({ set: 'held-out real-world pictures (6), png', El: 0.65, Flows: 0.17, Dir: 0.05 });
  const BETA_MEASURED_B = Object.freeze({ set: 'held-out B real-world pictures (4), png', El: 0.47, Flows: 0.18, Dir: 0.04 });
  const BETA_FLOORS = Object.freeze({ El: 0.70, Flows: 0.60, Dir: 0.55 });
  const misses = m => Object.keys(BETA_FLOORS).some(k => m[k] < BETA_FLOORS[k]);
  const PICTURE_BETA = Object.freeze({ on: misses(BETA_MEASURED) || misses(BETA_MEASURED_B), floors: BETA_FLOORS, measured: BETA_MEASURED, measuredB: BETA_MEASURED_B });
  /** Ids of the confirmation kinds (§10.2 "Orchestrator decision"): what the picture does not say, not a suspected mistake. */
  const CONFIRMATIONS = Object.freeze(['F-DIR-NO-ARROWS', 'F-DIR-NO-ARROWS-BULK', 'F-BUS-EXPAND', 'F-BUS-BULK']);
  /** Ids of beta's checks: data flows drawn in the picture whose reading is uncertain (not confirmations); tier 'beta'. */
  const BETA_CHECKS = Object.freeze(['F-BETA-CHECK', 'F-BETA-BULK']);
  const RECON_MAX = 256 * 1024, SCENE_MAX = 150 * 1024;
  const SMALL = 150;   // shapes + lines a scene may have to be built on the page when the worker can't start

  const abort = signal => { if (signal && signal.aborted) { const e = new Error('Reading cancelled.'); e.name = 'AbortError'; throw e; } };

  // ---------------------------------------------------------------- the build worker (js/tm-build-worker.js)

  let worker = null, ready = null, seq = 0, idle = 0, busy = 0;
  const waiting = new Map();
  /** Cancel, a new upload, leaving the page: the build worker and any picture reading under way end. */
  function stop() {
    if (global.TMVision) global.TMVision.stop();
    stopBuild();
  }
  /** The build worker alone (its 5-minute idle stop): a picture being read is not the build worker's to end. */
  function stopBuild() {
    clearTimeout(idle);
    if (worker) { try { worker.terminate(); } catch (_) { /* gone */ } }
    worker = null;
    ready = null;
    for (const w of waiting.values()) w.reject(Object.assign(new Error('Reading cancelled.'), { name: 'AbortError' }));
    waiting.clear();
  }
  function startBuildWorker() {
    if (ready) return ready;
    const L = global.TMLoad;
    if (!L || !L.startWorker) return Promise.reject(new Error('the build worker can’t be started here'));
    ready = new Promise((resolve, reject) => {
      let w;
      try { w = L.startWorker(L.abs('js/tm-build-worker.js'), { name: 'tm-build' }); } catch (e) { reject(e); return; }
      worker = w;
      const t = setTimeout(() => reject(new Error('the build worker didn’t start')), 20000);
      w.onmessage = e => {
        const m = e.data || {};
        if (m.ready) { clearTimeout(t); resolve(w); return; }
        const p = waiting.get(m.id);
        if (!p) return;
        waiting.delete(m.id);
        if (m.ok) p.resolve(m.result); else p.reject(Object.assign(new Error(m.error || 'the build failed'), { code: m.code || null }));
      };
      w.onerror = e => {
        clearTimeout(t);
        const err = new Error(`the build worker failed${e && e.message ? `: ${e.message}` : ''}`);
        reject(err);
        for (const p of waiting.values()) p.reject(err);
        waiting.clear();
        try { w.terminate(); } catch (_) { /* gone */ }
        if (worker === w) { worker = null; ready = null; }
      };
    });
    ready.catch(() => { ready = null; });
    return ready;
  }
  /** One job in the build worker (or on the page, for a small one when the worker can't start). */
  async function call(cmd, payload, { signal, size = Infinity } = {}) {
    abort(signal);
    clearTimeout(idle);
    busy++;
    try { return await job(cmd, payload, { signal, size }); } finally {
      // kept while the comparison is in use; let go after 5 minutes with no job (a job still running keeps it)
      if (--busy === 0) { clearTimeout(idle); idle = setTimeout(stopBuild, 5 * 60 * 1000); }
    }
  }
  async function job(cmd, payload, { signal, size }) {
    let w = null;
    try { w = await startBuildWorker(); } catch (e) {
      if (size > SMALL) throw e;
    }
    abort(signal);
    let out;
    if (!w) {
      out = cmd === 'build' ? global.DfdBuild.build(payload.scene, payload.opts || {})
        : cmd === 'check' ? global.DfdCheck.check(payload.model, payload.opts || {})
          : global.DfdBuild.isDfdScene(payload.scene, payload.model);
    } else {
      out = await new Promise((resolve, reject) => {
        const id = ++seq;
        waiting.set(id, { resolve, reject });
        const onAbort = () => { stop(); };
        if (signal) signal.addEventListener('abort', onAbort, { once: true });
        w.postMessage(Object.assign({ id, cmd }, payload));
      });
    }
    abort(signal);
    return out;
  }
  const sizeOf = scene => ((scene && scene.shapes) || []).length + ((scene && scene.lines) || []).length;

  // ---------------------------------------------------------------- comparing two models (step 6)

  /** Are two models the same decomposition (ids, labels, types, zones, context, marks, flows)? → {equal, diffs ≤ 50}. */
  function same(a, b) {
    const diffs = [];
    const add = d => { if (diffs.length < 50) diffs.push(d); };
    const ctxKeys = ['purpose', 'sensitivity', 'auth', 'trust'];
    const by = list => new Map((list || []).map(x => [str(x.id), x]));
    const cmpSets = (what, A, B) => {
      for (const id of A.keys()) if (!B.has(id)) add(`${what} ${id} is missing after the round trip`);
      for (const id of B.keys()) if (!A.has(id)) add(`${what} ${id} appeared in the round trip`);
    };
    const za = by(a.zones), zb = by(b.zones), ea = by(a.elements), eb = by(b.elements), fa = by(a.flows), fb = by(b.flows);
    cmpSets('Zone', za, zb); cmpSets('Element', ea, eb); cmpSets('Flow', fa, fb);
    for (const [id, x] of za) {
      const y = zb.get(id);
      if (!y) continue;
      if (norm(x.label) !== norm(y.label)) add(`Zone ${id}: label "${norm(x.label)}" became "${norm(y.label)}"`);
      if ((x.parent || null) !== (y.parent || null)) add(`Zone ${id}: parent ${x.parent || 'none'} became ${y.parent || 'none'}`);
    }
    for (const [id, x] of ea) {
      const y = eb.get(id);
      if (!y) continue;
      if (norm(x.label) !== norm(y.label)) add(`Element ${id}: label "${norm(x.label)}" became "${norm(y.label)}"`);
      for (const k of ['type', 'zone']) if ((x[k] || null) !== (y[k] || null)) add(`Element ${id}: ${k} ${x[k] || 'none'} became ${y[k] || 'none'}`);
      for (const k of ctxKeys) if (norm((x.context || {})[k]) !== norm((y.context || {})[k])) add(`Element ${id}: ${k} changed`);
      for (const k of ['crownJewel', 'ai']) { const u = x[k] == null ? null : x[k], v = y[k] == null ? null : y[k]; if (u !== v) add(`Element ${id}: ${k} ${u} became ${v}`); }
    }
    for (const [id, x] of fa) {
      const y = fb.get(id);
      if (!y) continue;
      if (x.source !== y.source || x.target !== y.target) add(`Flow ${id}: ${x.source} → ${x.target} became ${y.source} → ${y.target}`);
      if (!!x.bidirectional !== !!y.bidirectional) add(`Flow ${id}: two-way ${!!x.bidirectional} became ${!!y.bidirectional}`);
      if (!!x.directionAssumed !== !!y.directionAssumed) add(`Flow ${id}: assumed direction ${!!x.directionAssumed} became ${!!y.directionAssumed}`);
      if (norm(x.label) !== norm(y.label)) add(`Flow ${id}: label "${norm(x.label)}" became "${norm(y.label)}"`);
    }
    return { equal: !diffs.length, diffs };
  }

  /**
   * Step 6: the model written as the readable draw.io file and read back from it, the ★ tidied, compared. The model
   * returned is the one read back, with the name, notes, source and page of the model given.
   */
  async function roundTrip(model, method) {
    const built = method === 'claude' ? 'claude' : method === 'rules' ? 'rules' : undefined;
    const xml = global.DfdCheck.toDrawio(model, { readable: true, built });
    const base = str(model.source && model.source.file).replace(/\.[a-z0-9]{1,6}$/i, '') || 'diagram';
    const back = await global.TMParse.parseDrawio(xml, base + '.drawio');
    for (const e of back.elements) if (e.crownJewel === true && STAR.test(e.label)) e.label = e.label.replace(STAR, '');
    const readback = same(model, back);
    back.name = str(model.name);
    back.notes = (model.notes || []).slice();
    back.source = Object.assign({}, model.source || {}, { via: 'drawio' });
    if (model.page) back.page = clone(model.page);
    delete back.warnings;
    const fixedBack = global.TMParse.finish(back);   // (its warnings again, as every model the page holds has)
    fixedBack.source = Object.assign({}, fixedBack.source, { via: 'drawio' });
    if (built) fixedBack.source.built = built;
    return { model: fixedBack, drawio: xml, readback };
  }

  // ---------------------------------------------------------------- reach (the attack surface, flow only)

  /**
   * Can an attacker reach the crown jewels, over the data flows alone? The attack surface's own rules, with no threat
   * model: every flow is a hop. → {crownJewels, unreached, exposurePoints (not covered, why), pairs, notShown, sequences}.
   */
  function reach(model, run = null) {
    const AS = global.AttackSurface;
    if (!AS) return null;
    const m = global.TMParse.finish(clone(model));
    const surf = AS.build(m, [], { flowOnly: true });
    const seqs = AS.sequences(surf);
    const label = id => { const e = m.elements.find(x => x.id === id); return e ? str(e.label) : id; };
    // Which pairs are shown as attack sequences is the threat model's own choice, made by the run from its threat events
    // (TMEngine.run), not by these flow-only sequences: known only from a run of this very model (run: its non-AI
    // sequences and its surface's uncovered list). Before one, no pair is said to be shown or not.
    const runSeqs = run && Array.isArray(run.sequences) ? run.sequences.filter(q => q && !q.ai && q.origin) : null;
    const shown = new Set();
    // (an exposure point's id is its origin and the zone it enters, the same on both surfaces: built from the model alone)
    for (const q of runSeqs || []) shown.add(`${q.origin.id}\u0000${q.crownJewel}`);
    const pairs = [];
    for (const p of surf.exposurePoints || []) {
      let r;
      try { r = AS.routes(surf, p.id); } catch (_) { continue; }
      for (const [t, route] of r) {
        // hops along a data flow whose direction wasn't drawn (Open question 1): the pair rests on that assumption
        const assumed = route.path.slice(1).filter((id, k) => AS.hopOk(surf, route.path[k], id).assumedDir).length;
        const isShown = runSeqs ? shown.has(`${p.id}\u0000${t}`) : null;
        pairs.push(Object.assign({ point: p.id, origin: str(p.label || (p.origin && p.origin.label) || p.id), crownJewel: t, jewel: label(t), path: route.path.map(label), shown: isShown },
          assumed ? { assumed } : {}));
      }
    }
    const unc = runSeqs && run.uncovered ? run.uncovered : seqs.uncovered;
    return {
      ran: !!runSeqs,
      crownJewels: (surf.crownJewels || []).map(c => ({ id: c.id, label: label(c.id), target: !!c.target })),
      unreached: (unc.crownJewels || []).map(u => ({ id: u.id, label: label(u.id), why: u.why, whyCode: u.whyCode })),
      exposurePoints: (unc.exposurePoints || []).filter(u => u.whyCode !== 'same-path').map(u => {
        const p = (surf.exposurePoints || []).find(x => x.id === u.id) || {};
        return { id: u.id, label: str(p.label || (p.origin && p.origin.label) || u.id), why: u.why, whyCode: u.whyCode };
      }),
      // notShown (after a run): every reachable pair that is not itself one of the run's sequences. The threat model
      // does not show one sequence per pair: one per entry point (its most important crown jewel), the others it
      // reaches while their route is its own, and one for each crown jewel no other sequence ends at, at most cap in all
      // (full: all used). Before a run it is empty, and sequences is null.
      pairs: pairs.length, notShown: runSeqs ? pairs.filter(p => !p.shown) : [], sequences: runSeqs ? runSeqs.length : null, cap: AS.CAP || 12,
      full: !!runSeqs && runSeqs.length >= (AS.CAP || 12),
    };
  }

  // ---------------------------------------------------------------- the reading's questions (uncertainties)

  const FIELD_TEXT = { label: 'name', type: 'type', ends: 'ends', direction: 'direction', kind: 'trust zone or grouping' };
  /** A model position for an item, to number it by: zones in reading order, then top-left to bottom-right. */
  function positions(model) {
    const pos = new Map();
    const g = x => (x && x.geometry ? x.geometry : null);
    const zones = new Map(model.zones.map(z => [z.id, z]));
    for (const z of model.zones) if (g(z)) pos.set(z.id, { x: g(z).x, y: g(z).y, zone: z.id });
    for (const e of model.elements) if (g(e)) pos.set(e.id, { x: g(e).x + g(e).w / 2, y: g(e).y + g(e).h / 2, zone: e.zone || null });
    for (const f of model.flows) {
      const a = pos.get(f.source), b = pos.get(f.target);
      if (a && b) pos.set(f.id, { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2, zone: a.zone });
    }
    const zoneOrder = new Map(model.zones.slice().filter(z => g(z)).sort((p, q) => Math.round(g(p).y / 80) - Math.round(g(q).y / 80) || g(p).x - g(q).x).map((z, i) => [z.id, i]));
    return { pos, zoneOrder, zones };
  }

  /** The questions of a build (and of steps 4 and 6), as the review list keeps them (§2.4), numbered by position. */
  function itemsOf(build, extra, model, prev) {
    const RULES = global.DfdBuild.RULES || {};
    const items = [];
    for (const d of build ? build.uncertainties : []) {
      const subj = d.subject || {};
      const what = subj.ends || subj.label || '';
      const text = d.ask || `${what ? `${what}: ` : ''}${RULES[d.rule] || d.rule}${d.value != null && typeof d.value !== 'object' && d.value !== true ? ` (${str(d.value).slice(0, 80)})` : ''}`;
      items.push({ id: d.id, key: `${d.field}|${subj.kind}|${subj.line || subj.ref}`, tier: d.tier || 'model', field: d.field, text: text.slice(0, 300),
        ask: d.ask ? str(d.ask).slice(0, 300) : null, conf: d.conf, rule: d.rule, modelId: subj.modelId || null, sceneRef: str(subj.line || subj.ref).slice(0, 200),
        ends: subj.ends ? str(subj.ends).slice(0, 200) : undefined, value: typeof d.value === 'string' || typeof d.value === 'number' || typeof d.value === 'boolean' ? d.value : null,
        evidence: (d.evidence || []).slice(0, 3).map(v => str(v).slice(0, 200)), alternatives: (d.alternatives || []).slice(0, 8).map(v => str(v).slice(0, 120)),
        alternativeRefs: (d.alternativeRefs || []).slice(0, 8), zoneEnd: d.zoneEnd || undefined, rejoin: d.rejoin || undefined, dangling: d.dangling || undefined,
        legendFix: d.legendFix ? { line: str(d.legendFix.line).slice(0, 200), ends: Array.isArray(d.legendFix.ends) ? d.legendFix.ends.map(x => str(x).slice(0, 200)) : null,
          direction: d.legendFix.direction || undefined, names: (d.legendFix.names || []).map(x => str(x).slice(0, 120)) } : undefined,
        refs: ((d.refs && d.refs.scene) || []).slice(0, 40), state: 'open' });
    }
    for (const x of extra) items.push(Object.assign({ state: 'open', evidence: [], alternatives: [], refs: [] }, x));
    // the bulk row comes after the flows it answers for; numbering by position
    const { pos, zoneOrder } = positions(model);
    const at = it => pos.get(it.modelId) || { x: 1e9, y: 1e9, zone: null };
    const zo = it => { const z = at(it).zone; return z != null && zoneOrder.has(z) ? zoneOrder.get(z) : 1e6; };
    items.sort((a, b) => zo(a) - zo(b) || Math.round(at(a).y / 40) - Math.round(at(b).y / 40) || at(a).x - at(b).x || str(a.id).localeCompare(str(b.id)));
    // numbers stay with their question across a rebuild (prev: the record before it), new questions take the next ones
    const old = new Map(((prev && prev.uncertainties) || []).map(u => [u.key, u]));
    let next = Math.max(0, ...((prev && prev.uncertainties) || []).map(u => u.n || 0));
    const used = new Set();
    for (const it of items) {
      const o = it.key && old.get(it.key);
      if (o && !used.has(o.n)) { it.n = o.n; used.add(o.n); if (o.state && o.state !== 'open') it.state = o.state; }
    }
    for (const it of items) if (!it.n) it.n = ++next;
    // one row for several questions: the bulk two-way row holds each arrowless line's own direction question (shown
    // inside it, one click answers them all: Open question 1); each of them is still a question of its own (§10.2)
    const group = (field, pick) => {
      const head = items.find(it => it.field === field && !it.answered);
      if (!head) return null;
      const under = items.filter(it => it !== head && !it.answered && it.modelId && pick(it));
      head.members = under.map(it => it.modelId).slice(0, 400);
      for (const it of under) it.under = head.n;
      return under;
    };
    const dir = group('directionBulk', it => it.field === 'direction' && it.rule === 'F-DIR-NO-ARROWS');
    const dirHead = dir && items.find(it => it.field === 'directionBulk' && !it.answered);
    if (dirHead) dirHead.text = `${dir.length} lines have no arrowheads, so each was read as two-way, its direction assumed. If they are two-way network links, say so once; otherwise set each line’s direction.`;
    group('typeBulk', it => it.field === 'type' && it.rule === 'T-DEFAULT-PROCESS');
    const bus = group('busBulk', it => it.field === 'ends' && it.rule === 'F-BUS-EXPAND');
    const busHead = bus && items.find(it => it.field === 'busBulk' && !it.answered);
    if (busHead) busHead.text = `${plural(bus.length, 'data flow was', 'data flows were')} inferred from lines that join several components (buses): the picture does not say which pairs exchange data. If every pair a bus joins does, say so once; otherwise check each pair.`;
    const beta = group('betaBulk', it => it.field === 'flowCheck' && it.rule === 'F-BETA-CHECK');
    const betaHead = beta && items.find(it => it.field === 'betaBulk' && !it.answered);
    if (betaHead) betaHead.text = `Picture reading is approximate: check every data flow against the picture. ${plural(beta.length, 'data flow is', 'data flows are')} listed below that no other question asks about.`;
    for (const it of items) {
      if (it.tier !== 'model' || !it.modelId) continue;
      // a zone-or-grouping question: its answer decides the zone of every component drawn in it (shown with it)
      if (it.field === 'kind' && model.zones.some(z => z.id === it.modelId)) it.members = model.elements.filter(e => e.zone === it.modelId).map(e => e.id).slice(0, 40);
    }
    // a question answered before that the analyst's decision now settles (the rules no longer ask it) stays listed, as
    // answered, with its number: the page shows it in a closed "Answered" group
    const ids = new Set(model.elements.map(e => e.id).concat(model.flows.map(f => f.id), model.zones.map(z => z.id)));
    const kept = new Set(items.map(it => it.key));
    for (const o of (prev && prev.uncertainties) || []) {
      if (!o || o.state === 'open' || !o.key || kept.has(o.key) || used.has(o.n)) continue;
      used.add(o.n);
      items.push(Object.assign(clone(o), { answered: true, modelId: o.modelId && ids.has(o.modelId) ? o.modelId : null }));
    }
    return items.slice(0, ITEMS_MAX);
  }

  // ---------------------------------------------------------------- step 4 helpers

  /** The zone a point is drawn in (the innermost holding it), as DfdCheck and TMParse.finish reckon it. */
  function innermost(model, p) {
    let best = null;
    for (const z of model.zones) {
      const g = z.geometry;
      if (!g || p.x < g.x || p.x > g.x + g.w || p.y < g.y || p.y > g.y + g.h) continue;
      if (!best || g.w * g.h < best.geometry.w * best.geometry.h) best = z;
    }
    return best ? best.id : null;
  }
  const onBorder = (g, p, d) => (Math.abs(p.x - g.x) <= d || Math.abs(p.x - g.x - g.w) <= d) && p.y >= g.y - d && p.y <= g.y + g.h + d
    || (Math.abs(p.y - g.y) <= d || Math.abs(p.y - g.y - g.h) <= d) && p.x >= g.x - d && p.x <= g.x + g.w + d;
  /**
   * Before the check's fixes: an element whose centre lies in a zone other than the one the rules gave it (on a border,
   * or in a zone drawn over it) is moved the least way to a spot in its own zone, so the check's zone fix (it trusts the
   * box) cannot override the rules' zone; one outside every zone is moved out of any zone box over it.
   */
  function nudge(model) {
    let moved = 0;
    for (const e of model.elements) {
      const g = e.geometry;
      if (!g) continue;
      const want = e.zone || null;
      const c = { x: g.x + g.w / 2, y: g.y + g.h / 2 };
      // (a centre within 2 px of a zone's border is moved too: the .drawio's whole numbers could put it either side)
      const clear = p => innermost(model, p) === want && !model.zones.some(z => z.geometry && onBorder(z.geometry, p, 2));
      if (clear(c)) continue;
      let found = null;
      for (let r = 4; r <= 2400 && !found; r += r < 40 ? 4 : 12) {
        for (let k = 0; k < 16 && !found; k++) {
          const a = (k / 16) * 2 * Math.PI, p = { x: c.x + r * Math.cos(a), y: c.y + r * Math.sin(a) };
          if (clear(p)) found = p;
        }
      }
      if (!found) continue;
      g.x += found.x - c.x;
      g.y += found.y - c.y;
      moved++;
    }
    return moved;
  }

  /** Kendall's τ between two orders of the same items (by x or y). */
  function tau(a, b) {
    let c = 0, d = 0, firstSwap = null;
    for (let i = 0; i < a.length; i++) {
      for (let j = i + 1; j < a.length; j++) {
        const s = Math.sign(a[i].v - a[j].v) * Math.sign(b[i].v - b[j].v);
        if (s > 0) c++; else if (s < 0) { d++; if (!firstSwap) firstSwap = [a[i].id, a[j].id]; }
      }
    }
    return { tau: c + d ? (c - d) / (c + d) : 1, firstSwap };
  }

  // ---------------------------------------------------------------- the outcome of a build (steps 4 to 6, and 5)

  async function finishOutcome(build, scene, ctx) {
    const t0 = now();
    const { signal, onStage = () => {}, file, kind, input, why, prev, timings = {} } = ctx;
    const method = ctx.method === 'claude' ? 'claude' : 'rules';   // Claude's reading of a picture (fromModel) or the rules'
    const B = global.DfdBuild, P = global.TMParse;
    const tm = B.toTM(build.model, { method, kind, file });
    if (scene && scene.source) {
      if (scene.source.page) tm.source.page = scene.source.page;
      if (scene.source.slide) tm.source.slide = scene.source.slide;
    }
    // A diagram that marks its crown jewels (★, the words, crown_jewel=yes) or the analyst's decisions name them: the
    // other components are not crown jewels (§5.2: "the others are set to No"), so the threat model doesn't take more
    // from their words. They are still proposed, and can be ticked.
    const settled = new Set();
    if (tm.elements.some(e => e.crownJewel === true)) {
      for (const e of tm.elements) if (e.type !== 'entity' && e.crownJewel !== true && e.crownJewel !== false) { e.crownJewel = false; settled.add(String(e.id)); }
    }
    // step 4, as found (before TMParse.finish repairs anything in silence)
    onStage('check', 'Checking the data-flow diagram…');
    const found = await call('check', { model: tm, opts: { fix: false } }, { signal });
    const errorsFound = found.findings.filter(f => f.level === 'error').map(f => ({ code: f.code, text: f.text }));
    const fixedIn = P.finish(clone(tm));
    const repairs = fixedIn.notes.filter(n => !(tm.notes || []).includes(n));
    fixedIn.source = Object.assign({}, fixedIn.source, tm.source);
    nudge(fixedIn);
    const fx = await call('check', { model: fixedIn, opts: { fix: true, redraw: 'always' } }, { signal });
    const errorsLeft = fx.findings.filter(f => f.level === 'error').map(f => ({ code: f.code, text: f.text }));
    timings.check = Math.round(now() - t0);
    // step 6
    onStage('drawio', 'Writing the draw.io file and reading it back…');
    const t1 = now();
    nudge(fx.model);   // (the layout can leave an element inside a zone box the rules didn't put it in: the .drawio would say otherwise)
    const rt = await roundTrip(fx.model, method);
    abort(signal);
    timings.drawio = Math.round(now() - t1);
    const model = rt.readback.equal ? rt.model : Object.assign(clone(fx.model), { source: Object.assign({}, fx.model.source, { via: 'drawio' }) });
    if (!rt.readback.equal && global.console) console.warn('Read back from the .drawio differs:', rt.readback.diffs);
    model.notes = (build.model.notes || []).concat(fx.notes.filter(n => !(build.model.notes || []).includes(n)), ['Read back from the CSA data-flow diagram (.drawio) HuntVision wrote.']);
    model.source = Object.assign({ kind, file, method, via: 'drawio' }, scene && scene.source && scene.source.page ? { page: scene.source.page } : {},
      scene && scene.source && scene.source.slide ? { slide: scene.source.slide } : {}, { built: method });
    const fixedModel = P.finish(model);
    Object.assign(fixedModel.source, { via: 'drawio', built: method });
    const extra = [];
    for (const n of repairs) extra.push({ id: `finish-${extra.length}`, key: `finish|${n}`, tier: 'model', field: 'repair', text: n.slice(0, 300), rule: 'FINISH', conf: 0.5 });
    for (const e of errorsLeft) extra.push({ id: `check-${extra.length}`, key: `check|${e.code}|${e.text}`, tier: 'model', field: 'check', text: e.text.slice(0, 300), rule: 'DFD-CHECK', conf: 0.5 });
    for (const d of rt.readback.diffs) extra.push({ id: `readback-${extra.length}`, key: `readback|${d}`, tier: 'model', field: 'readback', text: d, rule: 'READBACK', conf: 0.5 });
    const proposing = settled.size ? Object.assign(clone(fixedModel), { elements: fixedModel.elements.map(e => (settled.has(String(e.id)) ? Object.assign(clone(e), { crownJewel: null }) : e)) }) : fixedModel;
    const crown = { candidates: B.proposeCrownJewels(proposing).map(c => ({ id: c.id, label: c.label, score: c.score, why: c.why, tier: c.tier, preticked: c.preticked })),
      confirmed: fixedModel.elements.some(e => e.crownJewel === true), at: null, marked: fixedModel.elements.filter(e => e.crownJewel === true).map(e => e.id) };
    // step 5, the self-check
    const check = { errorsFound, fixed: fx.fixes.map(f => ({ code: f.code, text: f.text })), errorsLeft };
    const self = (scene && scene.source && scene.source.kind === 'raster' ? pictureCheck(build, scene, fixedModel) : []).concat(ctx.selfFirst || [], selfCheck(build, fixedModel, fx, found, rt.readback, scene));
    // beta (§10.2): a picture's every data flow listed for the analyst to check, those no other question asks about, in
    // their own list (tier 'beta'), not among the reading's own questions: they are not suspected mistakes, and listing
    // every flow there would bury the questions that are
    const picture = !!(scene && scene.source && scene.source.kind === 'raster');
    const beta = picture && (ctx.beta != null ? !!ctx.beta : PICTURE_BETA.on);
    if (beta) {
      const asked = new Set((build.uncertainties || []).filter(d => (d.tier || 'model') === 'model' && d.subject && d.subject.modelId).map(d => d.subject.modelId));
      const el = x => norm((fixedModel.elements.find(e => e.id === x) || {}).label) || x;
      const checks = fixedModel.flows.filter(f => !asked.has(f.id)).map(f => {
        const ref = str(((build.sceneIds || {}).flows || {})[f.id] || f.id).slice(0, 200);
        return { id: `beta-${f.id}`, key: `flowCheck|flow|${ref}`, tier: 'beta', field: 'flowCheck', modelId: f.id, sceneRef: ref, rule: 'F-BETA-CHECK', conf: 0.5,
          ends: `${el(f.source)} → ${el(f.target)}`, text: `Check this data flow against the picture: ${el(f.source)} ${f.bidirectional ? '↔' : '→'} ${el(f.target)}${f.label ? ` (${str(f.label).slice(0, 60)})` : ''}.` };
      });
      if (checks.length) extra.push({ id: 'beta', key: 'betaBulk|model|flows', tier: 'beta', field: 'betaBulk', rule: 'F-BETA-BULK', conf: 0.5, text: 'Picture reading is approximate: check every data flow against the picture.' }, ...checks);
    }
    if (typeof ctx.more === 'function') for (const x of ctx.more(fixedModel)) extra.push(x);   // (fromModel: Claude's notes, its assumptions, the draft's differences)
    const items = itemsOf(build, extra, fixedModel, prev);
    const recon = {
      v: 1, method, rev: null, input, why: why || '',
      beta: beta ? { on: true, measured: PICTURE_BETA.measured, floors: PICTURE_BETA.floors } : undefined,
      uncertainties: items, overrides: clone(ctx.overrides || {}),
      accounted: build.accounted ? { shapes: build.accounted.shapes, lines: build.accounted.lines, texts: build.accounted.texts, noise: build.accounted.noise, unaccounted: build.accounted.unaccounted } : null,
      counts: build.counts, check, readback: rt.readback, crown, zonesChecked: prev && Array.isArray(prev.zonesChecked) ? prev.zonesChecked.filter(z => fixedModel.zones.some(x => x.id === z)) : [],
      self, sceneIds: build.sceneIds, skill: build.model, shapeKey: shapeKey(fixedModel),
      // every container the rules read, zone or grouping (or frame), so either reading can be chosen (a rebuild)
      containers: (build.decisions || []).filter(d => d.field === 'kind' && d.subject && d.subject.kind === 'container').slice(0, 200)
        .map(d => ({ ref: str(d.subject.ref).slice(0, 200), label: str(d.subject.label).slice(0, 120), kind: d.value, rule: d.rule, conf: d.conf })),
      scene: sceneForRecord(scene), fates: null, timings: Object.assign(timings, { total: Math.round((timings.read || 0) + (timings.build || 0) + (timings.check || 0) + (timings.drawio || 0)) }),
    };
    // each scene item's fate, kept with the scene (for the comparison after a reload)
    if (recon.scene && build.accounted) recon.fates = build.accounted.byId;
    return { kind: 'translated', model: fixedModel, pre: fx.model, drawio: rt.drawio, build, recon, original: scene ? { kind: 'shapes', scene } : null, fates: build.accounted ? build.accounted.byId : null };
  }

  /**
   * §3.4.1, against the picture: ink nothing explains, texts placed on no component, icons with no caption, line ends
   * on nothing, arrowheads not used. Never plain ok: it ends by asking for the zone-by-zone check.
   */
  function pictureCheck(build, scene, model) {
    const out = [];
    const fate = (build.accounted && build.accounted.byId) || {};
    const cov = scene.inkCoverage, regions = (scene.unexplained || []).length;
    const pct = cov == null ? null : Math.round(cov * 100);
    if (regions || (cov != null && cov < 0.85)) {
      out.push({ level: 'warn', code: 'ink', refs: (scene.unexplained || []).map(r => r.id),
        text: `${regions ? `${plural(regions, 'region')} of the picture ${regions === 1 ? 'was' : 'were'} not explained (marked in magenta)` : 'Some of the picture was not explained'}${pct != null ? `: ${pct} % of its ink is explained by what was read` : ''}.` });
    } else out.push({ level: 'warn', code: 'ink', text: `Everything drawn in the picture is explained by what was read${pct != null ? ` (${pct} % of its ink)` : ''}, but small things can still be missed.` });
    const loose = (scene.texts || []).filter(t => ['unplaced', 'annotation'].includes(fate[t.id])).length;
    const bare = model.elements.filter(e => /^Unnamed (icon|shape)/.test(str(e.label))).length;
    // (each of the four is said with its count, none too: the reader can still have missed what it didn't find)
    out.push({ level: 'warn', code: 'captions', text: `${plural(loose, 'text')} placed on no component; ${plural(bare, 'component')} with no caption${bare ? ' (named by HuntVision)' : ''}.` });
    const dangling = (scene.lines || []).filter(l => fate[l.id] === 'dangling').length;
    const askedEnds = ((build && build.uncertainties) || []).filter(d => d.rule === 'F-DANGLING').length;
    out.push({ level: 'warn', code: 'ends', text: `${plural(dangling, 'line')} ${dangling === 1 ? 'ends' : 'end'} on no component${dangling ? (askedEnds ? ` (marked on the picture; ${askedEnds} near a component ${askedEnds === 1 ? 'is' : 'are'} under Check the reading)` : ' (marked on the picture)') : ''}.` });
    const heads = (scene.noise || []).filter(n => n.what === 'arrowhead-unused').length;
    out.push({ level: 'warn', code: 'heads', text: `${plural(heads, 'arrowhead')} found in the picture ${heads === 1 ? 'is' : 'are'} on no line.` });
    out.push({ level: 'warn', code: 'zone-by-zone', text: 'The reader can miss components, lines and arrowheads. Go zone by zone in the comparison: each component once, each arrow the right way.' });
    return out;
  }

  /** §3.4 for every input: each item ok, warn or error. */
  function selfCheck(build, model, fx, found, readback, scene) {
    const out = [];
    const acc = build.accounted;
    if (acc) {
      const n = acc.shapes.total, l = acc.lines.total, t = acc.texts.total;
      const ocr = scene && scene.source && scene.source.kind === 'raster' ? (scene.noise || []).filter(x => x.what === 'ocr-word').length : 0;
      out.push(acc.unaccounted.length
        ? { level: 'error', code: 'unaccounted', text: `${plural(acc.unaccounted.length, 'item')} the reader found ${acc.unaccounted.length === 1 ? 'was' : 'were'} not used or explained (see Check the reading).` }
        : { level: 'ok', code: 'accounted', text: `Everything the reader found was used or explained (${plural(n, 'shape')}, ${plural(l, 'line')}, ${plural(t, 'text')}${ocr ? `; OCR noise ${ocr} (not text)` : ''}).` });
      const lf = acc.lines.fate || {};
      const notFlows = (lf.legend || 0) + (lf.leader || 0) + (lf.boundary || 0) + (lf.dangling || 0) + (lf.notflow || 0);
      const c = build.counts;
      const parts = [c.expanded.bus ? `${plural(new Set(Object.values(build.sceneIds.flows).filter(f => f.group.length > 1).map(f => f.line)).size || 1, 'bus', 'buses')} (${c.expanded.bus} extra)` : '',
        c.expanded.duplicateMerged ? `${plural(c.expanded.duplicateMerged, 'duplicate')} merged` : '', notFlows ? `${plural(notFlows, 'line')} not data flows (see the list)` : ''].filter(Boolean);
      const explained = (lf.flow || 0) + (lf.bus || 0) + (lf.duplicate || 0) + notFlows === l;
      out.push({ level: explained ? 'ok' : 'warn', code: 'counts', text: `${plural(l, 'line')} → ${plural(model.flows.length, 'data flow')}${parts.length ? `: ${parts.join(', ')}` : ''}.` });
    }
    const mism = found.findings.filter(f => f.code === 'zone-mismatch').length;
    const after = fx.findings.filter(f => f.code === 'outside-own-zone' || f.code === 'inside-other-zone').length;
    out.push(mism + after ? { level: 'warn', code: 'zones', text: `${plural(mism + after, 'element')} ${mism + after === 1 ? 'is' : 'are'} not drawn in the zone the diagram shows ${mism + after === 1 ? 'it' : 'them'} in.` }
      : { level: 'ok', code: 'zones', text: 'Every element sits in the zone the diagram shows it in.' });
    // order: the layout keeps the diagram's order (Kendall τ on x and y, overall and per zone)
    const src = new Map((build.model.elements || []).map(e => [e.id, e]));
    const ids = model.elements.filter(e => src.has(e.id) && e.geometry).map(e => e.id);
    const c = (e, k) => (k === 'x' ? e.x + e.w / 2 : e.y + e.h / 2);
    const g = (e, k) => (k === 'x' ? e.geometry.x + e.geometry.w / 2 : e.geometry.y + e.geometry.h / 2);
    const byId = new Map(model.elements.map(e => [e.id, e]));
    let worst = null;
    const groups = [['', ids]].concat(model.zones.map(z => [z.id, ids.filter(id => byId.get(id).zone === z.id)]));
    for (const [zid, list] of groups) {
      if (list.length < 3) continue;
      for (const k of ['x', 'y']) {
        const r = tau(list.map(id => ({ id, v: c(src.get(id), k) })), list.map(id => ({ id, v: g(byId.get(id), k) })));
        if (!worst || r.tau < worst.tau) worst = Object.assign(r, { zone: zid, axis: k });
      }
    }
    if (worst && worst.tau < 0.85) {
      const nm = id => `"${str((byId.get(id) || {}).label)}"`;
      out.push({ level: 'warn', code: 'order', text: `The layout changes the diagram's order (τ ${worst.tau.toFixed(2)} on ${worst.axis}): ${worst.firstSwap ? `${nm(worst.firstSwap[0])} and ${nm(worst.firstSwap[1])} swapped` : ''}.` });
    } else out.push({ level: 'ok', code: 'order', text: 'The layout keeps the diagram’s order.' });
    out.push(readback.equal
      ? { level: 'ok', code: 'readback', text: `Read back from the .drawio: identical (${plural(model.zones.length, 'zone')}, ${plural(model.elements.length, 'element')}, ${plural(model.flows.length, 'flow')}).` }
      : { level: 'error', code: 'readback', text: `Read back from the .drawio: ${plural(readback.diffs.length, 'difference')} (${readback.diffs.slice(0, 3).join('; ')}).` });
    out.push({ level: 'ok', code: 'reach', text: 'Reach: see “Can an attacker reach the crown jewels?” below.' });
    return out;
  }

  /** The scene as the record keeps it (≤ SCENE_MAX stringified): coordinates rounded, OCR words dropped; else none. */
  function sceneForRecord(scene) {
    if (!scene) return null;
    const r = v => (typeof v === 'number' ? Math.round(v * 10) / 10 : Array.isArray(v) ? v.map(r) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).filter(([k]) => k !== 'words' && k !== 'underPicture').map(([k, x]) => [k, r(x)])) : v);
    const s = r(scene);
    return JSON.stringify(s).length <= SCENE_MAX ? s : null;
  }

  // ---------------------------------------------------------------- the readers

  /** The pages or slides of a file, with what each holds (§3.9), from a reading with its Scene. */
  function candidatesOf(r) {
    const sc = r && r.scene;
    if (!sc) return { kind: 'none', list: [], best: null };
    const list = [];
    if (Array.isArray(sc.pages)) {
      for (const p of sc.pages) {
        const k = p.picture && !p.elements ? 'picture' : p.elements || p.flows ? 'shapes' : p.content ? 'mixed' : 'empty';
        list.push({ n: p.n, kind: k, score: p.flows * 10 + p.elements, label: `Page ${p.n}${p.name ? ` (${p.name})` : ''}: ${k === 'picture' ? 'picture' : k === 'empty' ? 'empty' : `${plural(p.elements, 'shape')}, ${plural(p.flows, 'connector')}`}` });
      }
      return { kind: 'page', list, best: sc.source.page || 1 };
    }
    if (Array.isArray(sc.slides)) {
      for (const p of sc.slides) {
        const k = p.picture && !p.elements ? 'picture' : p.elements ? (p.picture ? 'mixed' : 'shapes') : 'empty';
        list.push({ n: p.n, kind: k, score: p.flows * 10 + p.elements, label: `Slide ${p.n}: ${k === 'picture' ? 'picture' : k === 'empty' ? 'no diagram' : `${plural(p.elements, 'shape')}, ${plural(p.flows, 'connector')}`}` });
      }
      return { kind: 'slide', list, best: sc.source.slide || null };
    }
    return { kind: 'none', list: [], best: null };
  }
  /** Refuse a file over its limit from its size alone, before any of it is read into memory or hashed. */
  function checkSize(file) {
    const big = /\.pdf$/i.test(str(file.name)) ? global.TMPdf.tooLarge(file.size) : global.TMParse.tooLarge(file);
    if (big) { const e = new Error(big); e.plain = true; throw e; }
  }
  async function candidates(file) {
    checkSize(file);
    if (/\.pdf$/i.test(file.name)) {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const doc = await global.TMPdf.open(bytes, { key: global.TMScene.hash(bytes) });
      return pdfCandidates(doc);
    }
    if (/\.(pptx|potx)$/i.test(file.name) && global.TMLoad) await global.TMLoad.loadScript('pptx');
    try { return candidatesOf(await global.TMParse.parseFile(file, { scene: true })); } catch (_) { return { kind: 'none', list: [], best: null }; }
  }

  /**
   * The analyst's earlier decisions on this file (opts.overrides, opts.prev), kept only for the page or slide they were
   * made on: scene ids are unique within a page only, so another page's decisions would land on unrelated items.
   */
  function samePlace(opts, input) {
    const p = opts.prev && opts.prev.input;
    const at = x => `${(x && x.page) || ''}|${(x && x.slide) || ''}`;
    if (opts.prev && (!p || at(p) !== at(input))) return {};
    return { overrides: opts.overrides, prev: opts.prev };
  }
  async function fromFile(file, opts = {}) {
    const { onStage = () => {}, signal } = opts;
    const t0 = now();
    const name = str(file.name) || 'diagram';
    const ext = name.includes('.') ? name.split('.').pop().toLowerCase() : '';
    checkSize(file);
    onStage('parse', `Reading ${name}…`);
    if ((ext === 'pptx' || ext === 'potx') && global.TMLoad) await global.TMLoad.loadScript('pptx');
    abort(signal);
    const bytes = new Uint8Array(await file.arrayBuffer());
    const hash = global.TMScene.hash(bytes);
    if (ext === 'pdf') return fromPdf(file, bytes, hash, opts, t0);
    if (global.TMPdf) global.TMPdf.close();   // another file: the PDF open before it is let go
    const r = await global.TMParse.parseFile(file, { scene: true, page: opts.page });
    abort(signal);
    const read = Math.round(now() - t0);
    if (r.image) {   // a picture, a picture-only slide or draw.io page: read in the browser (§3.7)
      const input = { kind: ext || 'file', file: name, size: bytes.length, hash, page: r.image.page || undefined, slide: r.image.slide || undefined };
      const out = await fromImage(r.image, { onStage, signal, input, file: name, ...samePlace(opts, input), timings: { read },
        why: ext === 'pptx' || ext === 'potx' ? `the slide is a picture of a diagram` : /^(drawio|xml|svg|png)$/.test(ext) && r.image.name !== name ? 'the draw.io page is a picture of a diagram' : 'it is a picture of a diagram' });
      // (the deck's other slides, or the file's other pages, can still be chosen)
      out.candidates = r.scene ? candidatesOf(r)
        : r.slides ? candidatesOf({ scene: { slides: r.slides, source: { slide: r.image.slide } } })
          : r.pages && r.pages.length > 1 ? candidatesOf({ scene: { pages: r.pages, source: { page: r.image.page } } }) : null;
      return out;
    }
    const cands = candidatesOf(r);
    const input = { kind: ext || 'file', file: name, size: bytes.length, hash, page: r.scene && r.scene.source && r.scene.source.page || undefined, slide: r.scene && r.scene.source && r.scene.source.slide || undefined };
    if (r.skill) {
      const out = await fromSkill(r.skill, { onStage, signal, input, file: name, timings: { read } });
      out.candidates = cands;
      return out;
    }
    if (!r.scene) {   // a saved decomposition: the analyst's own work counts as a DFD
      const out = await asDrawn(r.model, null, { input, why: 'it is a saved decomposition', saved: true, timings: { read } });
      out.candidates = cands;
      return out;
    }
    const kind = /^(pptx|potx)$/.test(ext) ? 'pptx' : 'drawio';
    if (opts.asDrawn) {
      const out = await asDrawn(r.model, r.scene, { input, why: 'you chose to read it as drawn', chosen: true, timings: { read } });
      out.candidates = cands;
      return out;
    }
    let verdict = { dfd: false, why: '', whyNot: '' };
    if (!opts.rebuild) {
      onStage('check', 'Checking whether it is already a data-flow diagram…');
      try { verdict = await call('isDfd', { scene: r.scene, model: r.model }, { signal, size: sizeOf(r.scene) }); } catch (e) { if (e.name === 'AbortError') throw e; }
    }
    if (verdict.dfd) {
      const out = await asDrawn(r.model, r.scene, { input, why: verdict.why, timings: { read } });
      out.candidates = cands;
      return out;
    }
    let out;
    try {
      out = await fromScene(r.scene, { onStage, signal, input, file: name, kind, why: opts.rebuild ? 'you asked for it to be rebuilt' : verdict.whyNot, ...samePlace(opts, input), timings: { read } });
    } catch (e) {
      // too large to rebuild in the browser (over 600 shapes or 500 lines): read as drawn, as before the rebuild
      // existed, rather than not at all (unless the analyst asked for the rebuild: then the message says why not)
      if (e.code !== 'too-large' || opts.rebuild) throw e;
      const n = k => (r.scene[k] || []).length;
      out = await asDrawn(r.model, r.scene, { input, why: `it is too large to rebuild in the browser (${plural(n('shapes'), 'shape')}, ${plural(n('lines'), 'line')})`, tooLarge: true, timings: { read } });
    }
    out.candidates = cands;
    out.underPicture = r.scene.underPicture || null;
    return out;
  }

  // ---------------------------------------------------------------- PDF (js/tm-pdf.js)

  const PDF_PAGES = 50, PDF_SCORE_MS = 10000;
  /** What a PDF page holds, for the page select ("Page 3: 14 boxes, 12 connectors"). */
  function pdfLabel(n, s) {
    const what = s.kind === 'shapes' ? `${plural(s.boxes, 'box', 'boxes')}, ${plural(s.connectors, 'connector')}${s.arrowheads ? `, ${plural(s.arrowheads, 'arrowhead')}` : ''}`
      : s.kind === 'picture' ? 'picture'
        : s.kind === 'mixed' ? `picture with ${plural(s.boxes, 'box', 'boxes')} drawn over it`
          : s.kind === 'complex' ? 'too complex to read as shapes (read as a picture)'
            : s.kind === 'dense' ? 'too detailed to read in the browser'
            : s.kind === 'unscored' ? 'not looked at (time ran out)'
              : s.texts ? 'text only' : 'empty';
    return `Page ${n}: ${what}`;
  }
  /**
   * The pages of an open PDF and what each holds (§3.9): the first 50, scored until 10 s have gone (the rest are listed
   * unscored). The best is the highest score.
   */
  async function pdfCandidates(doc, { onStage = () => {}, signal } = {}) {
    const total = doc.pages, upto = Math.min(total, PDF_PAGES);
    const list = [];
    const t0 = now();
    for (let n = 1; n <= upto; n++) {
      abort(signal);
      if (now() - t0 > PDF_SCORE_MS) { list.push({ n, kind: 'unscored', score: null, label: pdfLabel(n, { kind: 'unscored' }) }); continue; }
      if (total > 1) onStage('pages', `Looking for the diagram: page ${n} of ${total}…`);
      let s;
      try { s = await doc.score(n, { signal }); } catch (e) {
        if (e.name === 'AbortError') throw e;
        s = { kind: 'empty', score: 0, texts: 0, error: str(e.message).slice(0, 200) };
      }
      list.push({ n, kind: s.kind, score: s.score, label: pdfLabel(n, s), counts: { boxes: s.boxes, connectors: s.connectors, arrowheads: s.arrowheads, texts: s.texts, imageShare: s.imageShare } });
    }
    const scored = list.filter(x => x.score != null && x.kind !== 'empty' && x.kind !== 'dense');
    const best = scored.length ? scored.reduce((a, b) => (b.score > a.score ? b : a)).n : 1;
    return { kind: 'page', list, best, total, more: Math.max(0, total - upto) };
  }
  /** The pages not looked at: past the first 50, or after the 10 s of scoring ran out (said in the status line). */
  function pdfUnseen(cands) {
    const out = [];
    const late = cands.list.filter(x => x.kind === 'unscored').map(x => x.n);
    if (late.length) out.push(`Page${late.length > 1 ? `s ${late[0]}–${late[late.length - 1]} were` : ` ${late[0]} was`} not looked at: time ran out.`);
    if (cands.more) out.push(`Only the first ${cands.list.length} of ${cands.total} pages were looked at.`);
    return out.join(' ');
  }
  /** Why this page was read (§3.9: "Read page 3: it has the most connectors"), and the pages not looked at. */
  function pdfWhy(cands, n, chosen) {
    const unseen = pdfUnseen(cands);
    const with_ = s => [s, unseen].filter(Boolean).join(' ');
    if (chosen) return with_(`Read page ${n}, as you chose.`);
    const others = cands.list.filter(x => x.n !== n && x.kind !== 'empty');
    if (cands.list.length < 2) return unseen;
    const it = cands.list.find(x => x.n === n) || {};
    if (!others.length) return with_(`Read page ${n}: the other pages${unseen ? ' looked at' : ''} hold no drawing.`);
    if (it.kind === 'shapes' && others.every(x => x.kind !== 'shapes')) return with_(`Read page ${n}: it is the only page drawn with shapes and connectors.`);
    if (it.kind === 'shapes') return with_(`Read page ${n}: it has the most boxes, connectors and arrowheads.`);
    return with_(`Read page ${n}: it is the page most like a diagram.`);
  }
  /**
   * A page with nothing drawn to rebuild (text only, a cover, a table: fewer than two boxes, or no line that joins
   * them) is not read as a diagram: it would only turn table cells into components (§8 "No boxes were found").
   */
  function pdfNothing(cands, n, name, chosen) {
    const it = cands.list.find(x => x.n === n) || {};
    const k = it.counts || {};
    if (it.kind !== 'empty' || ((k.boxes || 0) >= 2 && (k.connectors || 0) >= 1)) return null;
    const looked = cands.list.filter(x => x.kind !== 'unscored').length;
    const where = chosen ? `page ${n} holds no` : looked > 1 ? `none of the ${looked} pages looked at holds` : 'its page holds no';
    const e = new Error(`No diagram was found in ${name}: ${where} boxes joined by lines (text and tables are not read as a diagram).`
      + `${pdfUnseen(cands) ? ` ${pdfUnseen(cands)}` : ''} Upload the diagram on its own (a picture, a .drawio file or a one-page PDF), or decompose the system by hand.`);
    e.plain = true;
    return e;
  }

  async function fromPdf(file, bytes, hash, opts, t0) {
    const { onStage = () => {}, signal } = opts;
    const name = str(file.name) || 'diagram.pdf';
    const doc = await global.TMPdf.open(bytes, { key: hash, signal });
    abort(signal);
    const cands = await pdfCandidates(doc, { onStage, signal });
    const chosen = Number.isInteger(opts.page) && opts.page >= 1 && opts.page <= doc.pages;
    const n = chosen ? opts.page : cands.best;
    cands.best = n;
    const nothing = pdfNothing(cands, n, name, chosen);
    if (nothing) throw nothing;
    cands.why = pdfWhy(cands, n, chosen);
    onStage('pdf', `Reading page ${n}${doc.pages > 1 ? ` of ${doc.pages}` : ''} of ${name}…`);
    const pg = await doc.readPage(n, { signal, file: name });
    abort(signal);
    const read = Math.round(now() - t0);
    if (!pg.vector) {   // a scan, or one big picture: the page as rendered goes to the picture reader
      const base = name.replace(/\.pdf$/i, '');
      const image = { blob: pg.blob, mediaType: 'image/png', name: `${base} (page ${n}).png`, width: pg.size[0], height: pg.size[1], pdf: { file: name, page: n, kind: pg.kind } };
      const input = { kind: 'pdf', file: name, size: bytes.length, hash, page: n, vector: false };
      const out = await fromImage(image, { onStage, signal, input, file: name, ...samePlace(opts, input), timings: { read },
        why: `${doc.pages > 1 ? `page ${n} of the PDF` : 'the PDF'} is a picture (a scan or an embedded image), not drawn shapes` });
      out.candidates = cands;
      out.page = n;
      return out;
    }
    const input = { kind: 'pdf', file: name, size: bytes.length, hash, page: n, vector: true };
    const out = await fromScene(pg.scene, { onStage, signal, input, file: name, kind: 'pdf',
      why: `${doc.pages > 1 ? `page ${n} of the PDF` : 'the PDF'} is a drawing, not a data-flow diagram in CSA notation`,
      ...samePlace(opts, input), timings: { read } });
    out.original = { kind: 'pdf-page', blob: pg.render.blob, size: pg.render.size, pageNo: n, scene: pg.scene };
    out.candidates = cands;
    out.underPicture = pg.scene.underPicture || null;
    out.page = n;
    return out;
  }

  /**
   * A picture (or a PDF page or slide that is one), read in the browser (TMVision, §3.7) and rebuilt by the rules with
   * picture tolerances. The picture is kept as the original beside the result.
   */
  async function fromImage(image, opts = {}) {
    const { onStage = () => {}, signal } = opts;
    if (!global.TMVision) throw new Error('the picture reader (tm-vision.js) is not loaded');
    const t0 = now();
    let scene;
    try {
      scene = await global.TMVision.read(image.blob, { signal, onStage, name: image.name || opts.file || 'picture' });
    } catch (e) {
      const err = e instanceof Error ? e : new Error(String(e && e.message || e || 'the picture reader failed').slice(0, 300));
      if (err.name !== 'AbortError') err.picture = image;   // the page offers the picture to the hand (or Claude) instead
      throw err;
    }
    abort(signal);
    const input = opts.input || { kind: 'picture', file: image.name };
    scene.source.file = opts.file || image.name;
    if (input.page) scene.source.page = input.page;
    if (input.slide) scene.source.slide = input.slide;
    const timings = Object.assign({}, opts.timings || {}, { read: Math.round((opts.timings && opts.timings.read || 0) + now() - t0) });
    let out;
    try {
      out = await fromScene(scene, { onStage, signal, picture: true, kind: 'raster', input, file: scene.source.file, why: opts.why, overrides: opts.overrides, prev: opts.prev, timings });
    } catch (e) {
      // too noisy to rebuild, and no text in it: most likely a photo (§8), said as such
      if (e.code === 'too-large' && !(scene.texts || []).length) {
        const n = k => (scene[k] || []).length;
        const err = new Error(`No text was found: this may be a photo or a hand drawing. It is too noisy to rebuild in the browser (${n('shapes')} shapes, ${n('lines')} lines): decompose it by hand, or export the diagram from the drawing tool as .drawio.`);
        err.plain = true;
        throw err;
      }
      throw e;
    }
    out.original = { kind: 'picture', blob: image.blob, mediaType: image.mediaType, name: image.name, size: [scene.page.w, scene.page.h], work: scene.source.work, scene };
    out.image = image;
    // a photo, a blank page or a hand drawing: no text, or no box or icon, was found (§8); the build still ran
    const noText = !(scene.texts || []).length, noShapes = !(scene.shapes || []).some(x => x.kind !== 'star');
    if (noText || noShapes) {
      out.nothing = `No ${noText && noShapes ? 'text or boxes were' : noText ? 'text was' : 'boxes were'} found: this may be a photo or a hand drawing.`;
      const items = out.recon.uncertainties;
      if (!items.some(u => u.key === 'reading|nothing')) {
        items.unshift({ id: 'nothing', key: 'reading|nothing', n: Math.max(0, ...items.map(u => u.n || 0)) + 1, tier: 'model', field: 'reading', rule: 'PICTURE-EMPTY', conf: 0.2,
          text: `${out.nothing} Check every component and data flow against the picture, or decompose it by hand.`, evidence: [], alternatives: [], refs: [], state: 'open' });
      }
    }
    return out;
  }

  async function fromScene(scene, opts = {}) {
    const { onStage = () => {}, signal } = opts;
    onStage('build', 'Building the data-flow diagram…');
    const t0 = now();
    const build = await call('build', { scene, opts: { picture: !!opts.picture, overrides: opts.overrides || {} } }, { signal, size: sizeOf(scene) });
    abort(signal);
    const timings = Object.assign({}, opts.timings || {}, { build: Math.round(now() - t0) });
    const src = scene.source || {};
    return finishOutcome(build, scene, { signal, onStage, file: opts.file || src.file || '', kind: opts.kind || src.kind || 'drawio',
      input: opts.input || { kind: src.kind, file: src.file }, why: opts.why, prev: opts.prev, overrides: opts.overrides, timings, beta: opts.beta });
  }

  /** The DFD skill's model.json: already a reading, in source coordinates; steps 4 onwards. */
  async function fromSkill(json, ctx) {
    const build = { model: json, uncertainties: [], decisions: [], accounted: null, sceneIds: { zones: {}, elements: {}, flows: {} },
      counts: { drawn: { zones: (json.zones || []).length, components: (json.elements || []).length, lines: (json.flows || []).length },
        model: { zones: (json.zones || []).length, elements: (json.elements || []).length, flows: (json.flows || []).length }, expanded: { bus: 0, duplicateMerged: 0, zoneEndRepointed: 0 } } };
    const out = await finishOutcome(build, null, Object.assign({}, ctx, { kind: str((json.source || {}).kind) || 'skill', why: 'it is the DFD skill’s model.json: read as an already-translated reading' }));
    out.kind = 'skill';
    out.recon.method = 'rules';
    out.recon.skillInput = true;
    return out;
  }

  // ---------------------------------------------------------------- the Claude upgrade (§7): Claude's reading, steps 4 onwards

  // how alike two labels are (0 to 1), as the corpus scorer reckons it (corpus/score.js: bigram Dice, shared words,
  // and short tokens that tell siblings apart, "PLC-1" and "PLC-2", never matching)
  const lnorm = s => str(s).toLowerCase().replace(/[★☆]/g, ' ').replace(/&/g, ' and ').replace(/[^a-z0-9]+/g, ' ').trim();
  const words = s => lnorm(s).split(' ').filter(Boolean);
  function bigrams(s) {
    const t = lnorm(s).replace(/ /g, '');
    const out = new Map();
    for (let i = 0; i < t.length - 1; i++) { const b = t.slice(i, i + 2); out.set(b, (out.get(b) || 0) + 1); }
    return { out, n: Math.max(0, t.length - 1) };
  }
  function dice(a, b) {
    const A = bigrams(a), B = bigrams(b);
    if (!A.n || !B.n) return lnorm(a) === lnorm(b) && lnorm(a) ? 1 : 0;
    let inter = 0;
    for (const [k, v] of A.out) inter += Math.min(v, B.out.get(k) || 0);
    return (2 * inter) / (A.n + B.n);
  }
  const distinct = t => t.filter(w => /^\d+$/.test(w) || w.length === 1 || /^[a-z]\d+$/.test(w));
  function labelSim(a, b) {
    const na = lnorm(a), nb = lnorm(b);
    if (!na || !nb) return 0;
    if (na === nb) return 1;
    const A = words(a), B = words(b), SA = new Set(A), SB = new Set(B);
    let inter = 0;
    for (const w of SA) if (SB.has(w)) inter++;
    const lo = Math.min(SA.size, SB.size), hi = Math.max(SA.size, SB.size);
    const contain = lo ? (inter / lo) * (0.6 + (0.4 * lo) / hi) : 0;
    let s = Math.max(dice(a, b), contain, inter / (SA.size + SB.size - inter));
    const da = distinct(A), db = distinct(B);
    if (da.length && db.length && da.join(' ') !== db.join(' ')) s = Math.min(s, 0.5);
    return s;
  }
  /** Centres scaled into [0, 1] over a set of boxes' own extent (two readings in different units compared), or null. */
  function centres(boxes) {
    const list = [...boxes.values()].filter(Boolean);
    if (list.length < 2) return () => null;
    const x0 = Math.min(...list.map(b => b.x)), y0 = Math.min(...list.map(b => b.y));
    const W = Math.max(...list.map(b => b.x + b.w)) - x0 || 1, H = Math.max(...list.map(b => b.y + b.h)) - y0 || 1;
    return id => { const b = boxes.get(id); return b ? [(b.x + b.w / 2 - x0) / W, (b.y + b.h / 2 - y0) / H] : null; };
  }
  /** One-to-one greedy matching by label (≥ min), a little by position: Map(a id → b id). */
  function matchByLabel(a, b, min, ca, cb) {
    const pairs = [];
    for (const p of a) {
      for (const t of b) {
        const s = labelSim(p.label, t.label);
        if (s < min) continue;
        const u = ca(p.id), v = cb(t.id);
        pairs.push({ p: p.id, t: t.id, s: s + (u && v ? 0.08 * Math.max(0, 1 - Math.hypot(u[0] - v[0], u[1] - v[1]) / 0.25) : 0) });
      }
    }
    pairs.sort((x, y) => y.s - x.s);
    const m = new Map(), used = new Set();
    for (const { p, t } of pairs) if (!m.has(p) && !used.has(t)) { m.set(p, t); used.add(t); }
    return m;
  }
  const boxesOf = list => new Map((list || []).map(x => {
    const g = x.geometry || x;
    return [str(x.id), g && [g.x, g.y, g.w, g.h].every(Number.isFinite) ? { x: g.x, y: g.y, w: g.w, h: g.h } : null];
  }));

  /**
   * What Claude's reading and the in-browser draft disagree on (§7): an element, or a data flow between two elements
   * both have, that one has and the other lacks. Positions come from each reading in the picture's own pixels (the
   * draft's build, Claude's scaled reply) when given. → review items (tier model).
   */
  function draftDifferences(claude, draft, { claudeAt = null, draftAt = null } = {}) {
    const out = [];
    if (!claude || !draft) return out;
    const ca = centres(claudeAt || boxesOf(claude.elements)), da = centres(draftAt || boxesOf(draft.elements));
    const emap = matchByLabel(claude.elements, draft.elements, 0.55, ca, da);
    const back = new Map([...emap].map(([c, d]) => [d, c]));
    const cl = id => norm((claude.elements.find(e => e.id === id) || {}).label) || id;
    const dl = id => norm((draft.elements.find(e => e.id === id) || {}).label) || id;
    for (const e of claude.elements) {
      if (emap.has(e.id)) continue;
      out.push({ id: `diff-c-${e.id}`, key: `diff|claude|element|${lnorm(e.label)}`, tier: 'model', field: 'diff', modelId: e.id, rule: 'CLAUDE-VS-DRAFT', conf: 0.5,
        text: `Claude found “${cl(e.id)}”; the in-browser draft didn’t. Check it against the picture.` });
    }
    for (const e of draft.elements) {
      if (back.has(e.id)) continue;
      out.push({ id: `diff-d-${e.id}`, key: `diff|draft|element|${lnorm(e.label)}`, tier: 'model', field: 'diff', modelId: null, rule: 'CLAUDE-VS-DRAFT', conf: 0.5,
        text: `The in-browser draft found “${dl(e.id)}”; Claude didn’t. Check the picture: add it by hand if it is there.` });
    }
    const pair = (a, b) => (a < b ? `${a}\u0000${b}` : `${b}\u0000${a}`);
    const draftPairs = new Set(draft.flows.map(f => pair(f.source, f.target)));
    const claudePairs = new Set();
    for (const f of claude.flows) {
      const s = emap.get(f.source), t = emap.get(f.target);
      if (!s || !t) continue;   // (an end the draft lacks is said once, as that element)
      claudePairs.add(pair(s, t));
      if (draftPairs.has(pair(s, t))) continue;
      out.push({ id: `diff-cf-${f.id}`, key: `diff|claude|flow|${lnorm(cl(f.source))}|${lnorm(cl(f.target))}`, tier: 'model', field: 'diff', modelId: f.id, rule: 'CLAUDE-VS-DRAFT', conf: 0.5,
        ends: `${cl(f.source)} → ${cl(f.target)}`, text: `Claude found a data flow ${cl(f.source)} ${f.bidirectional ? '↔' : '→'} ${cl(f.target)}; the in-browser draft didn’t.` });
    }
    for (const f of draft.flows) {
      if (!back.has(f.source) || !back.has(f.target) || claudePairs.has(pair(f.source, f.target))) continue;
      out.push({ id: `diff-df-${f.id}`, key: `diff|draft|flow|${lnorm(dl(f.source))}|${lnorm(dl(f.target))}`, tier: 'model', field: 'diff', modelId: null, rule: 'CLAUDE-VS-DRAFT', conf: 0.5,
        ends: `${dl(f.source)} → ${dl(f.target)}`, text: `The in-browser draft found a data flow ${dl(f.source)} ${f.bidirectional ? '↔' : '→'} ${dl(f.target)}; Claude didn’t. Check the picture: add it by hand if it is there.` });
    }
    return out;
  }

  /**
   * Claude's reading of a picture (the api/tm/decompose job's answer: a model with geometry and context in the pixels
   * of the picture sent, which imageForClaude may have made smaller), through steps 4 to 6 as the rules' reading goes:
   * flow ids as the reading gives them (else f1…), geometry scaled back to the source picture's pixels, then the check as found, the fixes, the readable
   * .drawio (tvBuilt="claude") read back, ★ tidied and compared. Its questions: the check's, the context Claude assumed,
   * Claude's notes, and what it and the in-browser draft (opts.draft: {model, skill}) disagree on.
   *   opts: {sent: {w, h}, source: {w, h}, file, input, original, draft, signal, onStage}
   */
  async function fromModel(reply, opts = {}) {
    const { onStage = () => {}, signal } = opts;
    const r = reply && typeof reply === 'object' ? reply : {};
    const list = v => (Array.isArray(v) ? v : []);
    const sent = opts.sent || {}, src = opts.source && opts.source.w > 0 ? opts.source : sent;
    const kx = sent.w > 0 && src.w > 0 ? src.w / sent.w : 1, ky = sent.h > 0 && src.h > 0 ? src.h / sent.h : kx;
    const r1 = v => Math.round(v * 10) / 10;
    const flat = o => {
      const g = (o && o.geometry) || o || {};
      const v = ['x', 'y', 'w', 'h'].map(k => Number(g[k]));
      return v.every(Number.isFinite) ? { x: r1(v[0] * kx), y: r1(v[1] * ky), w: r1(v[2] * kx), h: r1(v[3] * ky) } : {};
    };
    const ctxOf = (e, k) => str((e.context && typeof e.context === 'object' ? e.context[k] : e[k]) || '').slice(0, 500);
    const flag = v => (v === true ? true : v === false ? false : null);
    const file = str(opts.file) || 'picture';
    // a reading's flow ids (the server keeps a flow's id through the check passes, so Claude's changes and notes name
    // the flows kept here) when they are f1, f2, … each once; else (an older reading) f1… by their place
    const given = list(r.flows).filter(f => f && typeof f === 'object').map(f => str(f.id));
    const keepIds = given.every(id => /^f[1-9][0-9]{0,5}$/.test(id)) && new Set(given).size === given.length;
    // the reading as the DFD skill's model.json has it (flat boxes in the source picture's pixels): the build Claude's
    // reading stands for, so model.json is in source coordinates as the draft's is
    const skill = {
      name: str(r.name).slice(0, 200), source: { file, width: src.w || null, height: src.h || null, kind: 'picture' },
      zones: list(r.zones).filter(z => z && typeof z === 'object').map(z => Object.assign({ id: str(z.id), label: str(z.label).slice(0, 200), parent: z.parent == null ? null : str(z.parent) }, flat(z))),
      elements: list(r.elements).filter(e => e && typeof e === 'object').map(e => Object.assign({ id: str(e.id), label: str(e.label).slice(0, 200), type: str(e.type), zone: e.zone == null ? null : str(e.zone) }, flat(e),
        { purpose: ctxOf(e, 'purpose'), sensitivity: ctxOf(e, 'sensitivity'), auth: ctxOf(e, 'auth'), trust: ctxOf(e, 'trust'), crownJewel: flag(e.crownJewel), ai: flag(e.ai) })),
      flows: list(r.flows).filter(f => f && typeof f === 'object').map((f, i) => ({ id: keepIds ? str(f.id) : `f${i + 1}`, source: str(f.source), target: str(f.target), label: str(f.label).slice(0, 200), bidirectional: !!f.bidirectional })),
      notes: list(r.notes).filter(n => typeof n === 'string' && n.trim()).slice(0, 50).map(n => `Claude’s note: ${n.slice(0, 500)}`),
    };
    const build = { model: skill, uncertainties: [], decisions: [], accounted: null, sceneIds: { zones: {}, elements: {}, flows: {} }, counts: null };
    const draft = opts.draft && opts.draft.model ? opts.draft : null;
    let differences = 0;
    // what Claude's check passes changed (SPEC3), each a row to check
    const changes = list(opts.changes).filter(c => typeof c === 'string' && c.trim()).slice(0, 50).map(c => c.slice(0, 400));
    const ASSUMED = /\(assumed\)\s*$/i;
    const more = model => {
      const items = [];
      skill.notes.forEach((n, i) => items.push({ id: `note-${i}`, key: `note|${n.slice(0, 120)}`, tier: 'model', field: 'note', rule: 'CLAUDE-NOTE', conf: 0.5, text: n.slice(0, 300) }));
      changes.forEach((c, i) => items.push({ id: `change-${i}`, key: `change|${c.slice(0, 120)}`, tier: 'model', field: 'note', rule: 'CLAUDE-CHANGE', conf: 0.5,
        text: `Claude changed this when it checked its reading against the picture: ${c}`.slice(0, 300) }));
      // a name Claude gave an unlabelled icon or zone, a flow label not written in the picture: marked "(assumed)", to check
      for (const z of model.zones || []) {
        if (!ASSUMED.test(str(z.label))) continue;
        items.push({ id: `assumed-zone-${z.id}`, key: `label|zone|${z.id}`, tier: 'model', field: 'label', modelId: z.id, rule: 'CLAUDE-ASSUMED-ZONE', conf: 0.5,
          text: `Claude assumed the trust zone “${norm(z.label)}”: the picture doesn’t name it. Check what the zone is and name it.`.slice(0, 300) });
      }
      for (const e of model.elements) {
        if (!ASSUMED.test(str(e.label))) continue;
        items.push({ id: `named-${e.id}`, key: `label|element|${e.id}`, tier: 'model', field: 'label', modelId: e.id, rule: 'CLAUDE-NAMED', conf: 0.5,
          text: `Claude named this icon “${norm(e.label)}”: the picture doesn’t name it. Check what it is and name it.`.slice(0, 300) });
      }
      for (const f of model.flows) {
        if (!ASSUMED.test(str(f.label))) continue;
        const end = id => norm((model.elements.find(e => e.id === id) || {}).label) || id;
        items.push({ id: `assumed-label-${f.id}`, key: `label|flow|${f.id}`, tier: 'model', field: 'label', modelId: f.id, rule: 'CLAUDE-ASSUMED-LABEL', conf: 0.5,
          ends: `${end(f.source)} → ${end(f.target)}`,
          text: `Claude assumed the label “${norm(f.label)}” of the data flow ${end(f.source)} → ${end(f.target)}: it isn’t written in the picture.`.slice(0, 300) });
      }
      for (const e of model.elements) {
        for (const k of ['purpose', 'sensitivity', 'auth', 'trust']) {
          if (!/\(assumed/i.test(str((e.context || {})[k]))) continue;
          items.push({ id: `assumed-${e.id}-${k}`, key: `context.${k}|element|${e.id}`, tier: 'fill', field: `context.${k}`, modelId: e.id, rule: 'CLAUDE-ASSUMED', conf: 0.5,
            text: `Claude assumed the ${k} of ${norm(e.label) || e.id}: ${str((e.context || {})[k]).slice(0, 160)}` });
        }
      }
      if (draft) {
        const diffs = draftDifferences(model, draft.model, { claudeAt: boxesOf(skill.elements), draftAt: draft.skill ? boxesOf(draft.skill.elements) : null });
        differences = diffs.length;
        items.push(...diffs);
      }
      return items;
    };
    const selfFirst = [{ level: 'warn', code: 'claude', text: 'Claude read the picture (it was sent to Anthropic’s API). It can miss or misread components, lines and arrowheads: go zone by zone in the comparison, each component once, each arrow the right way.' }];
    const out = await finishOutcome(build, null, { signal, onStage, file, kind: 'image', method: 'claude', input: opts.input || { kind: 'picture', file },
      why: '', prev: null, overrides: {}, timings: {}, more, selfFirst: draft ? selfFirst.concat([{ level: 'warn', code: 'draft', text: '' }]) : selfFirst });
    if (draft) {
      const row = out.recon.self.find(x => x.code === 'draft');
      Object.assign(row, differences ? { text: `Compared with the in-browser draft: ${plural(differences, 'difference')} (under Check the reading).` }
        : { level: 'ok', text: 'Compared with the in-browser draft: the same components and data flows.' });
    }
    out.recon.sent = { w: sent.w || null, h: sent.h || null };
    out.recon.claude = { differences: draft ? differences : null };
    if (opts.passes && typeof opts.passes === 'object') {   // the reading's passes (SPEC3): those run, the one kept, why a check stopped
      const p = opts.passes;
      out.recon.claude.passes = { run: list(p.run).filter(Number.isInteger).slice(0, 3), kept: Number.isInteger(p.kept) ? p.kept : null,
        errors: list(p.errors).filter(Number.isInteger).slice(0, 3), stopped: p.stopped ? str(p.stopped).slice(0, 300) : null, changes: changes.length };
      if (p.run && p.run.length > 1) out.recon.self.push({ level: 'ok', code: 'claude-check', text: `Claude checked its reading against the picture (${plural(p.run.length, 'pass', 'passes')}; the reading of pass ${p.kept} is kept, with ${plural(list(p.errors)[list(p.run).indexOf(p.kept)] || 0, 'error')} left for the DFD check).` });
      if (p.stopped) out.recon.self.push({ level: 'warn', code: 'claude-stopped', text: `Claude’s reading of pass ${p.kept} is kept: ${str(p.stopped).slice(0, 200)}.` });
    }
    out.original = opts.original || null;
    return out;
  }

  /**
   * An input that is already a data-flow diagram, read as drawn: today's model, with one addition (an edge drawn with no
   * arrowhead at either end is two-way, its direction assumed), its .drawio written and read back to verify (a
   * difference only warns). The page runs its usual check (setModel's fixed()) on it.
   */
  async function asDrawn(model, scene, meta = {}) {
    const m = clone(model);
    const extra = [];
    if (scene) {
      const flows = new Map(m.flows.map(f => [str(f.id), f]));
      for (const l of scene.lines || []) {
        if (l.arrowStart || l.arrowEnd) continue;
        const id = str(l.id);
        const f = flows.get(id.replace(/^d/, '')) || flows.get('f' + id.replace(/^p/, ''));
        if (!f || (f.bidirectional && f.directionAssumed)) continue;
        f.bidirectional = true;
        f.directionAssumed = true;
        const el = x => (m.elements.find(e => e.id === x) || {}).label || x;
        extra.push({ id: `arrowless-${f.id}`, key: `direction|flow|${id}`, tier: 'model', field: 'direction', modelId: f.id, sceneRef: id,
          text: `Which way does data go between ${el(f.source)} and ${el(f.target)}? The line has no arrowheads, so it was read as two-way.`,
          ask: `Which way does data go between ${el(f.source)} and ${el(f.target)}?`, rule: 'F-DIR-NO-ARROWS', conf: 0.5,
          alternatives: [`${el(f.source)} → ${el(f.target)}`, `${el(f.target)} → ${el(f.source)}`, 'both ways'], ends: `${el(f.source)} → ${el(f.target)}` });
      }
      if (extra.length) m.notes = (m.notes || []).concat([`${plural(extra.length, 'connector has', 'connectors have')} no arrowheads: read as two-way, direction assumed.`]);
      // three or more: one row confirms them all ("Lines without arrowheads are two-way network links", Open question 1),
      // each line's own question inside it, as for a rebuilt diagram
      if (extra.length >= 3) {
        extra.push({ id: 'arrowless-bulk', key: 'directionBulk|model|flows', tier: 'model', field: 'directionBulk', modelId: null, sceneRef: 'flows',
          text: `${extra.length} lines have no arrowheads, so each was read as two-way, its direction assumed.`, rule: 'F-DIR-NO-ARROWS-BULK', conf: 0.5,
          ask: 'Are the lines without arrowheads two-way network links?', alternatives: ['two-way', 'set each line’s direction'] });
      }
    }
    // the deliverables, written and verified from the model the page will hold (its check's fixes made)
    let fx;
    try { fx = global.DfdCheck.check(m, { fix: true }); } catch (_) { fx = { model: m, findings: [], fixes: [] }; }
    let rt = null;
    try { rt = await roundTrip(fx.model, 'as-drawn'); } catch (e) { rt = { drawio: null, readback: { equal: false, diffs: [`The .drawio couldn’t be written: ${e.message}`] } }; }
    const items = itemsOf(null, extra, fx.model, meta.prev);
    const recon = {
      v: 1, method: 'as-drawn', rev: null, input: meta.input || null, why: meta.why || '', chosen: !!meta.chosen, saved: !!meta.saved, tooLarge: !!meta.tooLarge,
      uncertainties: items, overrides: {}, accounted: null, counts: null,
      check: { errorsFound: [], fixed: (fx.fixes || []).map(f => ({ code: f.code, text: f.text })), errorsLeft: (fx.findings || []).filter(f => f.level === 'error').map(f => ({ code: f.code, text: f.text })) },
      readback: rt.readback, crown: { candidates: global.DfdBuild.proposeCrownJewels(fx.model), confirmed: true, at: null, marked: [] }, zonesChecked: [],
      self: [rt.readback.equal ? { level: 'ok', code: 'readback', text: 'Read back from the .drawio: identical.' }
        : { level: 'warn', code: 'readback', text: `Read back from the .drawio: ${plural(rt.readback.diffs.length, 'difference')} (${rt.readback.diffs.slice(0, 3).join('; ')}). The model as drawn is kept.` }],
      scene: sceneForRecord(scene), timings: meta.timings || {},
    };
    return { kind: 'as-drawn', model: m, drawio: rt.drawio, recon, original: scene ? { kind: 'shapes', scene } : null };
  }

  /** A rebuild with the analyst's decisions (by scene id), from the scene kept in the record. */
  async function rebuild(recon, overrides, opts = {}) {
    if (!recon || !recon.scene) throw new Error('Upload the diagram again to change this.');
    const src = recon.scene.source || {};
    const out = await fromScene(recon.scene, Object.assign({}, opts, { overrides, prev: recon, input: recon.input, why: recon.why,
      file: (recon.input && recon.input.file) || src.file, kind: src.kind, picture: src.kind === 'raster' }));
    // a PDF page keeps its rendering beside the rebuilt diagram
    const o = opts.original;
    if (o && o.kind === 'pdf-page' && o.blob && src.kind === 'pdf' && o.pageNo === src.page) out.original = Object.assign({}, o, { scene: recon.scene });
    if (o && o.kind === 'picture' && o.blob && src.kind === 'raster') out.original = Object.assign({}, o, { scene: recon.scene });
    return out;
  }

  // ---------------------------------------------------------------- step 7: the deliverables

  /**
   * What the skill's model.json can't carry over from the model onto the build's own (source coordinates): the layout,
   * which zone each element and zone is in, which elements and flows there are, which two elements a flow joins. A short
   * key; the system's name, element names, types, context, crown jewels, AI elements, zone names and a flow's label and
   * direction are carried over (skillJson).
   */
  function shapeKey(model) {
    const g = x => (x.geometry ? ['x', 'y', 'w', 'h'].map(k => Math.round(Number(x.geometry[k]) || 0)) : null);
    const s = JSON.stringify([(model.zones || []).map(z => [str(z.id), str(z.parent), g(z)]), (model.elements || []).map(e => [str(e.id), str(e.zone), g(e)]),
      (model.flows || []).map(f => [str(f.id), [str(f.source), str(f.target)].sort()])]);
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
    return `${s.length}:${h.toString(16)}`;
  }
  /**
   * Whether the model was changed since the build in a way the build's own model.json can't carry (shapeKey): a moved or
   * resized box, an element in another zone, an element or flow added or removed. Confirming crown jewels, setting an
   * AI element, naming, typing, filling in context or setting a direction is not. null when the record doesn't say (an older one).
   */
  function editedSinceBuild(outcome, model) {
    const recon = (outcome && outcome.recon) || outcome || {};
    return recon.shapeKey ? shapeKey(model) !== recon.shapeKey : null;
  }

  /** The skill's model.json: the build's own (source coordinates) while the model is unedited, else the model as laid out. */
  function skillJson(outcome, model, { edited = false } = {}) {
    const recon = (outcome && outcome.recon) || outcome || {};
    const byId = new Map(model.elements.map(e => [e.id, e]));
    const base = recon.skill;
    if (base && !edited) {
      const j = clone(base);
      for (const e of j.elements || []) {
        const m = byId.get(e.id);
        if (!m) continue;
        Object.assign(e, { label: m.label, type: m.type, crownJewel: m.crownJewel == null ? null : m.crownJewel, ai: m.ai == null ? null : m.ai });
        if (m.context) for (const k of ['purpose', 'sensitivity', 'auth', 'trust']) e[k] = m.context[k] || '';
      }
      if (str(model.name)) j.name = str(model.name);
      const zoneById = new Map(model.zones.map(z => [z.id, z])), flowById = new Map(model.flows.map(f => [f.id, f]));
      for (const z of j.zones || []) { const m = zoneById.get(z.id); if (m) z.label = m.label; }
      for (const f of j.flows || []) {
        const m = flowById.get(f.id);
        if (!m) continue;
        Object.assign(f, { source: m.source, target: m.target, label: m.label, bidirectional: !!m.bidirectional });
        if (m.directionAssumed) f.directionAssumed = true; else delete f.directionAssumed;
      }
      j.notes = (model.notes || []).slice();
      j.crownJewelCandidates = ((recon.crown && recon.crown.candidates) || []).map(c => ({ id: c.id, label: c.label, why: c.why, score: c.score, preticked: c.preticked }));
      return j;
    }
    const geo = g => (g ? { x: g.x, y: g.y, w: g.w, h: g.h } : {});
    return {
      name: str(model.name) || 'Data flow diagram',
      source: { file: str(model.source && model.source.file), width: (model.page && model.page.w) || 0, height: (model.page && model.page.h) || 0, kind: str(model.source && model.source.kind) },
      coordinates: 'layout',
      zones: model.zones.map(z => Object.assign({ id: z.id, label: z.label, parent: z.parent || null }, geo(z.geometry))),
      elements: model.elements.map(e => Object.assign({ id: e.id, label: e.label, type: e.type, zone: e.zone || null }, geo(e.geometry),
        { purpose: (e.context || {}).purpose || '', sensitivity: (e.context || {}).sensitivity || '', auth: (e.context || {}).auth || '', trust: (e.context || {}).trust || '',
          crownJewel: e.crownJewel == null ? null : e.crownJewel, ai: e.ai == null ? null : e.ai })),
      flows: model.flows.map(f => Object.assign({ id: f.id, source: f.source, target: f.target, label: f.label, bidirectional: !!f.bidirectional }, f.directionAssumed ? { directionAssumed: true } : {})),
      notes: (model.notes || []).slice(),
      crownJewelCandidates: ((recon.crown && recon.crown.candidates) || []).map(c => ({ id: c.id, label: c.label, why: c.why, score: c.score, preticked: c.preticked })),
    };
  }

  /** An (entry point, crown jewel) pair with its shortest path: "Partner → Card Vault: Partner → API → Card Vault". */
  const pairText = p => `${p.origin} → ${p.jewel}: ${p.path.join(' → ')}${p.assumed ? ` (${plural(p.assumed, 'hop')} along a data flow whose direction wasn’t drawn)` : ''}`;

  /** The summary (§6.5), plain text. */
  function summary(outcome, model, { reachInfo = null } = {}) {
    const recon = (outcome && outcome.recon) || outcome || {};
    const types = { entity: 0, process: 0, cluster: 0, datastore: 0 };
    for (const e of model.elements) types[e.type] = (types[e.type] || 0) + 1;
    const assumed = model.flows.filter(f => f.directionAssumed).length;
    const lines = [];
    const kinds = [types.entity ? plural(types.entity, 'entity', 'entities') : '', types.process ? plural(types.process, 'process', 'processes') : '',
      types.cluster ? plural(types.cluster, 'cluster') : '', types.datastore ? plural(types.datastore, 'data store') : ''].filter(Boolean).join(', ');
    lines.push(`Data-flow diagram: ${plural(model.zones.length, 'trust zone')} · ${plural(model.elements.length, 'element')} (${kinds || 'none'}) · ${plural(model.flows.length, 'data flow')}${assumed ? ` (${assumed} with an assumed direction)` : ''}`);
    const c = recon.counts;
    if (c && c.drawn) {
      const lf = (recon.accounted && recon.accounted.lines && recon.accounted.lines.fate) || {};
      const nf = (lf.legend || 0) + (lf.leader || 0) + (lf.boundary || 0) + (lf.dangling || 0) + (lf.notflow || 0);
      lines.push(`Counted in the diagram: ${plural(c.drawn.zones, 'zone')} · ${plural(c.drawn.components, 'component')} · ${plural(c.drawn.lines, 'line')}${nf ? ` (${nf} not data flows)` : ''}`);
    }
    const marked = new Set((recon.crown && recon.crown.marked) || []);
    const jewels = model.elements.filter(e => e.crownJewel === true).map(e => `${e.label}${marked.has(e.id) ? ' ★ (marked)' : ' (confirmed)'}`);
    const notConfirmed = ((recon.crown && recon.crown.candidates) || []).filter(x => !model.elements.some(e => e.id === x.id && e.crownJewel === true)).map(x => x.label);
    lines.push(`Crown jewels: ${jewels.length ? jewels.join(' · ') : 'none confirmed'}${notConfirmed.length ? ` — proposed, not confirmed: ${notConfirmed.join(', ')}` : ''}`);
    const assumptions = [];
    for (const e of model.elements) if (/\(unnamed\)|^Unnamed element/.test(e.label)) assumptions.push(`"${e.label}" named by HuntVision`);
    if (assumed) assumptions.push(`${plural(assumed, 'line')} without arrowheads read as two-way`);
    for (const u of recon.uncertainties || []) {
      if (u.field === 'kind' && /grouping/i.test(str(u.value))) assumptions.push(`${u.text.replace(/\.$/, '')}`);
      if (u.field === 'ends' && /ZONE-END/.test(u.rule)) assumptions.push(u.text.replace(/ Is that right\?$/, ''));
    }
    const ctxAssumed = model.elements.reduce((n, e) => n + ['purpose', 'sensitivity', 'auth', 'trust'].filter(k => /\(assumed/i.test(str((e.context || {})[k]))).length, 0);
    if (ctxAssumed) assumptions.push(`${plural(ctxAssumed, 'context value')} "(assumed …)"`);
    if (assumptions.length) lines.push(`Assumptions (${assumptions.length}): ${assumptions.slice(0, 12).join(' · ')}`);
    // (to fill in: an element's context questions count once, as the review list shows them)
    const open = t => { const l = (recon.uncertainties || []).filter(u => u.tier === t && u.state === 'open'); return t !== 'fill' ? l.length : new Set(l.map(u => (/^context/.test(u.field) && u.modelId ? `e ${u.modelId}` : `n ${u.n}`))).size; };
    const zc = (recon.zonesChecked || []).length;
    const betaOpen = (recon.uncertainties || []).filter(u => u.tier === 'beta' && u.rule === 'F-BETA-CHECK' && u.state === 'open').length;
    lines.push(`To check: ${open('model')}${betaOpen ? ` · data flows to check against the picture (beta): ${betaOpen}` : ''} · to fill in: ${open('fill')} · spellings: ${open('spelling')} · zones checked: ${zc} of ${model.zones.length}`);
    lines.push('The threat model shows up to 12 attack sequences, from the entry points to every crown jewel they reach, not one for every (entry point, crown jewel) pair; the register lists every threat event.'
      + (reachInfo && !reachInfo.ran && reachInfo.pairs ? ` ${plural(reachInfo.pairs, '(entry point, crown jewel) pair')} ${reachInfo.pairs === 1 ? 'is' : 'are'} reachable over the data flows; the pairs the threat model doesn't show as sequences are listed here once it has been run.` : '')
      + (reachInfo && reachInfo.ran && reachInfo.notShown.length ? ` Not shown as sequences in the threat model run: ${plural(reachInfo.notShown.length, '(entry point, crown jewel) pair')} reachable over the data flows${reachInfo.full ? ' (all 12 sequences are used)' : ''} — see "Can an attacker reach the crown jewels?". Each, with its shortest path over the data flows:` : ''));
    // every reachable pair that is not a sequence of its own, with its shortest path (Open question 2): all of them
    for (const p of (reachInfo && reachInfo.notShown) || []) lines.push(`  ${pairText(p)}`);
    return lines.join('\n');
  }

  /**
   * The preview .png: the original above (the picture, a PDF page as rendered, else the wireframe of what was read), the DFD with its
   * legend below, paper colours.
   */
  async function preview(outcome, model, { document: doc = global.document } = {}) {
    const S = new XMLSerializer();
    const parts = [];
    const recon = (outcome && outcome.recon) || {};
    const original = (outcome && outcome.original) || null;
    const scene = (original && original.scene) || recon.scene;
    let page = null;
    if (original && (original.kind === 'pdf-page' || original.kind === 'picture') && original.blob && global.createImageBitmap) {
      try { page = await global.createImageBitmap(original.blob); } catch (_) { page = null; }
    }
    if (page) parts.push(page);
    else if (scene && global.TMScene && global.TMScene.wireframe) {
      try { parts.push(global.TMScene.wireframe(scene, { document: doc, fates: (outcome && outcome.fates) || {} })); } catch (_) { /* the DFD alone */ }
    }
    parts.push(global.DfdCheck.toSvg(model, { document: doc, legend: true, paper: true }));
    const W = 2000;
    const imgs = [];
    for (const svg of parts) {
      if (!svg.viewBox) {   // the rendered page
        imgs.push({ img: svg, h: Math.round((W * svg.height) / (svg.width || 1)) });
        continue;
      }
      const vb = svg.viewBox && svg.viewBox.baseVal && svg.viewBox.baseVal.width ? svg.viewBox.baseVal : null;
      const vw = vb ? vb.width : 1000, vh = vb ? vb.height : 600;
      svg.setAttribute('width', String(W));
      svg.setAttribute('height', String(Math.round((W * vh) / vw)));
      svg.style.removeProperty && svg.style.removeProperty('max-width');
      const url = URL.createObjectURL(new Blob([S.serializeToString(svg)], { type: 'image/svg+xml' }));
      try {
        const img = new Image();
        await new Promise((res, rej) => { img.onload = res; img.onerror = () => rej(new Error('the preview couldn’t be drawn')); img.src = url; });
        imgs.push({ img, h: Math.round((W * vh) / vw) });
      } finally { URL.revokeObjectURL(url); }
    }
    let H = imgs.reduce((n, x) => n + x.h, 0) + 20 * (imgs.length + 1);
    let scale = Math.min(1, 8000 / Math.max(W + 40, H));
    const canvas = doc.createElement('canvas');
    canvas.width = Math.round((W + 40) * scale);
    canvas.height = Math.round(H * scale);
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    let y = 20;
    for (const x of imgs) { ctx.drawImage(x.img, 20 * scale, y * scale, W * scale, x.h * scale); y += x.h + 20; }
    if (page && page.close) page.close();
    return new Promise((res, rej) => canvas.toBlob(b => (b ? res(b) : rej(new Error('the preview couldn’t be written'))), 'image/png'));
  }

  // ---------------------------------------------------------------- the record kept with the decomposition

  /** The record as kept in this browser (≤ 256 KB): trimmed scene first, then evidence and refs, then fill/spelling items. */
  function forStorage(recon) {
    if (!recon) return null;
    let r = clone(recon);
    const size = () => JSON.stringify(r).length;
    if (size() <= RECON_MAX) return r;
    r.scene = null;
    r.fates = null;
    if (size() <= RECON_MAX) return r;
    for (const u of r.uncertainties) { u.evidence = []; u.refs = []; }
    r.skill = null;
    if (size() <= RECON_MAX) return r;
    r.uncertainties = r.uncertainties.filter(u => u.tier === 'model' || u.tier === 'beta');
    if (size() <= RECON_MAX) return r;
    r.uncertainties = r.uncertainties.slice(0, 50);
    return size() <= RECON_MAX ? r : null;
  }

  /** A record read back from this browser, checked: plain objects and bounded sizes (§2.4), or null. */
  function validRecord(r) {
    if (!r || typeof r !== 'object' || r.v !== 1 || !['rules', 'claude', 'as-drawn'].includes(r.method)) return null;
    if (JSON.stringify(r).length > RECON_MAX * 1.1) return null;
    if (!Array.isArray(r.uncertainties)) r.uncertainties = [];
    r.uncertainties = r.uncertainties.filter(u => u && typeof u === 'object' && typeof u.text === 'string' && Number.isInteger(u.n)).slice(0, ITEMS_MAX)
      .map(u => Object.assign(u, { state: ['open', 'accepted', 'changed'].includes(u.state) ? u.state : 'open', tier: BETA_CHECKS.includes(u.rule) ? 'beta' : ['model', 'fill', 'spelling'].includes(u.tier) ? u.tier : 'model',
        under: Number.isInteger(u.under) ? u.under : undefined, members: Array.isArray(u.members) ? u.members.filter(x => typeof x === 'string').slice(0, 400) : undefined }));
    if (!r.overrides || typeof r.overrides !== 'object') r.overrides = {};
    if (!Array.isArray(r.zonesChecked)) r.zonesChecked = [];
    r.zonesChecked = r.zonesChecked.filter(z => typeof z === 'string').slice(0, 500);
    if (!r.crown || typeof r.crown !== 'object') r.crown = { candidates: [], confirmed: false };
    if (!Array.isArray(r.crown.candidates)) r.crown.candidates = [];
    if (r.scene && (typeof r.scene !== 'object' || !Array.isArray(r.scene.shapes))) r.scene = null;
    if (r.fates && (typeof r.fates !== 'object' || Array.isArray(r.fates))) r.fates = null;
    if (!Array.isArray(r.self)) r.self = [];
    if (typeof r.shapeKey !== 'string') delete r.shapeKey;
    if (r.beta != null && !(r.beta && typeof r.beta === 'object' && r.beta.on === true)) delete r.beta;
    return r;
  }

  global.TMReconstruct = Object.freeze({
    candidates, fromFile, fromImage, fromScene, fromModel, draftDifferences, asDrawn, rebuild, roundTrip, same, reach, pairText, preview, skillJson, editedSinceBuild, shapeKey, summary, stop,
    forStorage, validRecord, positions, nudge, PICTURE_BETA, CONFIRMATIONS, BETA_CHECKS,
  });
})(globalThis);
