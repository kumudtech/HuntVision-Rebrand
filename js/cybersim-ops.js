/*
 * cybersim-ops.js — the simulated Threat Actor + Security Analyst dual-screen renderer. Global `CyberOps`.
 *
 * Self-contained: it owns the #csOps section, listens for the walk's `cs:walkstep` event, and renders each move:
 *   - a TARGET panel (element, technique, tactic, the CTID-mapped KEV CVEs) above the Threat Actor terminal;
 *   - a TELEMETRY panel above the Security Analyst terminal: the log sources (e.g. "WinEventLog:Sysmon" ·
 *     "EventCode=1") the technique's ATT&CK detection analytics draw on, mapped from the threat profile, each marked
 *     ✓ when a detection that uses it is marked in place;
 *   - two fixed-size, scrolling terminals that KEEP their history (one block per move), each with a /clear button
 *     outside it. The Threat Actor terminal shows a simulated lab prompt before each illustrative command.
 * It reads only the event detail — it NEVER writes coverage, the board, or the summary table.
 *
 * Honesty: the commands are curated + illustrative (CyberPlaybook) and never run; the analyst view reflects the
 * user's REAL marked detections (the move's coverage); KEV CVEs are a CTID mapping, never a finding about the asset;
 * the telemetry is ATT&CK's own detection analytics. A persistent banner + "not executed" / "example" labels say so.
 */
(function (global) {
  'use strict';
  var doc = global.document;
  if (!doc) return;

  var MAX_BLOCKS = 150;            // scrollback cap per terminal (oldest blocks drop off)
  var PS1_USER = 'actor@sim-lab', PS1_DIR = '~';

  function el(tag, attrs, kids) {
    var n = doc.createElement(tag);
    attrs = attrs || {};
    Object.keys(attrs).forEach(function (k) {
      if (k === 'class') n.className = attrs[k];
      else if (k === 'text') n.textContent = attrs[k];
      else n.setAttribute(k, attrs[k]);
    });
    (kids || []).forEach(function (c) { if (c != null) n.appendChild(typeof c === 'string' ? doc.createTextNode(c) : c); });
    return n;
  }
  var $ = function (sel, root) { return (root || doc).querySelector(sel); };
  var span = function (cls, text) { return el('span', { class: cls, text: text }); };

  // ---------- terminal building blocks ----------
  function ps1() {   // ┌──(actor@sim-lab)-[~]
    return el('div', { class: 'ln ln-ps1' }, [span('ps-frame', '┌──('), span('ps-user', PS1_USER),
      span('ps-frame', ')-['), span('ps-dir', PS1_DIR), span('ps-frame', ']')]);
  }
  function cmdLine(text) {   // └─# <command>
    return el('div', { class: 'ln ln-cmd' }, [span('ps-frame', '└─'), span('ps-hash', '# '), span('ln-text', text)]);
  }
  // text with <wbr> break opportunities after natural separators (":" "/" "=" "," "_"), so a long log-source id
  // wraps at a separator rather than mid-token
  function breakable(text) {
    var out = [];
    String(text).split(/([:/=,_])/).forEach(function (part, i, arr) {
      if (!part) return;
      out.push(part);
      if (/^[:/=,_]$/.test(part) && i < arr.length - 1) out.push(doc.createElement('wbr'));
    });
    return out;
  }
  function tagLine(cls, tag, text) { return el('div', { class: 'ln ' + cls }, [span('ln-tag', tag + ' '), span('ln-text', text)]); }

  function screen(kind, titleText, clearLabel) {
    var head = el('div', { class: 'cs-screen-head' }, [
      el('span', { class: 'cs-screen-dot', 'aria-hidden': 'true' }),
      el('span', { class: 'cs-screen-title', text: titleText }),
      el('span', { class: 'cs-screen-tag' }),
    ]);
    var log = el('div', { class: 'cs-tlog', role: 'log', 'aria-live': 'off', 'aria-label': titleText + ' history' });
    var tail = el('div', { class: 'cs-ttail', 'aria-hidden': 'true' });
    var body = el('div', { class: 'cs-screen-body cs-tbody', tabindex: '0', role: 'region', 'aria-label': titleText + ' terminal (scrollable history)' }, [log, tail]);
    var box = el('section', { class: 'cs-screen cs-' + kind, 'aria-label': titleText }, [head, body]);
    var clear = el('button', { type: 'button', class: 'cs-btn cs-btn-sm cs-clear', 'aria-label': clearLabel }, ['/clear']);
    return { box: box, body: body, log: log, tail: tail, tag: $('.cs-screen-tag', head), clear: clear };
  }

  function panel(cls, titleText, subText) {
    // a keyboard-reachable, named scroll region (the panel content can exceed its fixed height)
    var body = el('div', { class: 'cs-ops-pbody', tabindex: '0', role: 'region', 'aria-label': titleText + ' (scrollable)' });
    var sub = subText ? el('span', { class: 'cs-ops-psub', text: ' · ' + subText }) : null;
    var box = el('section', { class: 'cs-ops-panel ' + cls, 'aria-label': titleText }, [
      el('div', { class: 'cs-ops-phead' }, [titleText].concat(sub ? [sub] : [])), body]);
    return { box: box, body: body, sub: sub };
  }

  var refs = null;
  var keys = { atk: null, soc: null };   // last appended block per terminal (no duplicate on a same-move re-render)

  function build() {
    var section = $('#csOps');
    if (!section) return null;
    var atk = screen('attacker', 'Threat Actor', 'Clear the Threat Actor terminal');
    var soc = screen('soc', 'Security Analyst', 'Clear the Security Analyst terminal');
    // the KEV caveat lives in the header, where the panel's fixed height can never clip it
    var target = panel('cs-target', 'Target', 'KEV = CISA catalogue examples for this kind of product — not checked against your asset');
    // the subtitle follows the SigmaHQ pull state (teleSub) — it never says events were checked when no rule is loaded
    var tele = panel('cs-telemetry', 'Telemetry', teleSub(null));
    var colA = el('div', { class: 'cs-ops-col' }, [target.box, el('div', { class: 'cs-ops-tools' }, [atk.clear]), atk.box]);
    var colB = el('div', { class: 'cs-ops-col' }, [tele.box, el('div', { class: 'cs-ops-tools' }, [soc.clear]), soc.box]);
    var screens = el('div', { class: 'cs-ops-screens' }, [colA, colB]);
    var idle = el('p', { class: 'cs-ops-idle', id: 'csOpsIdle' },
      ['Start the step-through walk above to replay each move here — the threat actor’s illustrative commands on '
        + 'the left, and what your marked detections would surface on the right.']);
    var status = el('p', { class: 'cs-ops-status', id: 'csOpsStatus', role: 'status', 'aria-live': 'polite' });
    // while the walk is active this section is a STICKY console dock (stepping scrolls the graph to the current node,
    // which would otherwise push these screens off-screen) — so it carries its own compact step controls.
    var prev = el('button', { type: 'button', class: 'cs-btn cs-btn-sm', 'aria-label': 'Previous move' }, ['◀']);
    var next = el('button', { type: 'button', class: 'cs-btn cs-btn-sm', 'aria-label': 'Next move' }, ['▶']);
    var stop = el('button', { type: 'button', class: 'cs-btn cs-btn-sm', 'aria-label': 'Stop the walk' }, ['■ Stop']);
    var pos = el('span', { class: 'cs-ops-pos', 'aria-hidden': 'true' });
    // the ACTIVE scenario, always visible in the dock (every verdict on the walk depends on it)
    var scen = el('span', { class: 'cs-ops-scen' });
    prev.addEventListener('click', function () { if (global.CyberSim) global.CyberSim.walkStep(-1); });
    next.addEventListener('click', function () { if (global.CyberSim) global.CyberSim.walkStep(1); });
    stop.addEventListener('click', function () { if (global.CyberSim) global.CyberSim.stopWalk(); });
    var ctl = el('div', { class: 'cs-ops-ctl', role: 'group', 'aria-label': 'Step the walk from the threat actor and analyst view' }, [prev, pos, next, stop]);
    section.append(status, ctl, screens, idle);

    ctl.append(scen);
    var r = { section: section, screens: screens, idle: idle, status: status, ctl: ctl, pos: pos, scen: scen, atk: atk, soc: soc, target: target, tele: tele };
    atk.clear.addEventListener('click', function () { clearTerm('atk'); });
    soc.clear.addEventListener('click', function () { clearTerm('soc'); });
    resetTail(r);
    // the dock's height is the page's top scroll padding, so stepping / focusing never parks a node under the dock
    if (global.ResizeObserver) new global.ResizeObserver(function () { publishDock(section); }).observe(section);
    global.addEventListener('resize', function () { publishDock(section); });
    return r;
  }

  // publish the dock height ONLY while it is actually pinned (sticky) — below 720px wide / on very short screens it
  // is static, and a stale height there would push every stepped node off the bottom of the viewport
  function publishDock(section) {
    section = section || (refs && refs.section);
    if (!section) return;
    var pinned = section.classList.contains('cs-ops-live') && global.getComputedStyle(section).position === 'sticky';
    // the CSS sizes the panels from the viewport height alone; the dock's header can wrap (narrower docked screens), so
    // measure, and shrink the panels by any shortfall from 240px of graph under the dock — never below the size that
    // shows Element, Technique, rate and Mitigations (the same floor as the CSS: (100vh − 380px) / 3, at least 80px)
    section.style.removeProperty('--panel-h');
    if (pinned) {
      var panel = section.querySelector('.cs-ops-panel');
      var top = parseFloat(global.getComputedStyle(section).top) || 0;
      var short = 240 - (global.innerHeight - (top + section.getBoundingClientRect().height));
      if (panel && short > 0) {
        var ph = panel.getBoundingClientRect().height, floor = Math.max(80, (global.innerHeight - 380) / 3);
        var want = Math.max(floor, ph - short);
        if (want < ph - 0.5) section.style.setProperty('--panel-h', Math.floor(want) + 'px');
      }
    }
    var h = pinned ? section.getBoundingClientRect().height : 0;
    doc.documentElement.style.setProperty('--cs-dock-h', Math.round(h) + 'px');
  }

  function resetTail(r) {
    r = r || refs;
    // the threat actor terminal always ends at a fresh prompt; the analyst terminal at its tail -f
    r.atk.tail.replaceChildren(ps1(), el('div', { class: 'ln ln-cmd' }, [span('ps-frame', '└─'), span('ps-hash', '# '), span('cs-cursor', '█')]));
    if (!r.soc.log.childNodes.length) {
      r.soc.log.append(el('div', { class: 'ln ln-shell' }, [span('ps-user', 'analyst@soc'), span('ps-frame', ':~$ '),
        span('ln-text', 'tail -f /var/log/siem/alerts.log   # illustrative feed')]));
    }
  }

  function nearBottom(body) { return body.scrollHeight - body.scrollTop - body.clientHeight < 48; }
  function append(term, block) {
    // still "following" if the user has not scrolled since our last auto-scroll (which may have stopped at the TOP of
    // a tall block, i.e. not at the bottom)
    var stick = nearBottom(term.body) || (term.autoTop != null && Math.abs(term.body.scrollTop - term.autoTop) < 4);
    term.log.append(block);
    var blocks = term.log.querySelectorAll('.cs-tblock');
    for (var i = 0; i < blocks.length - MAX_BLOCKS; i++) blocks[i].remove();
    // follow new output unless the user scrolled up to read; a block taller than the terminal is shown from its TOP so
    // the move's separator + command line stay in view (its KEV / note lines are a scroll away)
    if (stick) {
      var bottom = term.body.scrollHeight - term.body.clientHeight;
      term.body.scrollTop = Math.min(bottom, Math.max(0, block.offsetTop - 6));   // never scroll past the move's own top
      term.autoTop = term.body.scrollTop;
    } else {
      term.autoTop = null;
    }
  }

  function clearTerm(which) {
    if (!refs) return;
    var term = which === 'atk' ? refs.atk : refs.soc;
    term.log.replaceChildren();
    // keep keys[which]: a same-move re-render (view toggle, scenario repaint with no change) must not re-print what
    // the user just cleared; the next real step has a different key and logs normally
    resetTail();
    term.body.scrollTop = 0;
    term.autoTop = 0;
    refs.status.textContent = (which === 'atk' ? 'Threat Actor' : 'Security Analyst') + ' terminal cleared.';
  }

  function sepText(step, withTactic, pb) {
    var parts = ['move ' + ((step.index || 0) + 1) + '/' + (step.total || 1), pb.attacker.technique];
    if (withTactic && pb.attacker.tactic && pb.attacker.tactic !== '—') parts.push(pb.attacker.tactic);
    // label every non-Baseline block, so history read later never passes a None/hypothetical result off as your posture
    if (step.preset && step.preset !== 'baseline') parts.push('scenario: ' + (step.presetLabel || step.preset));
    return '── ' + parts.join(' · ') + ' ──';
  }

  // ---------- step 12: the modelled-route lines ----------
  // a carrier / transit network crossed between sites (MPLS, WAN …): an external party, an assumption — never evaluated
  function TRANSIT_LINE(step) {
    return 'crossing ' + (step.label || 'a carrier network') + ' — an external carrier network between your sites, outside your control: the route crosses it (an assumption); not compromised by the model, no rate';
  }
  function ctlList(list, withSource) {
    return list.map(function (m) { return m.id + (m.name ? ' ' + m.name : '') + (withSource ? (m.source === 'you' ? ' (marked by you)' : ' (added by the scenario — hypothetical)') : ''); }).join('; ');
  }
  // an external party (starting point) or a person inside the boundary is never evaluated — show no technique for it
  function notEvaluated(h) { return h && (h.result === 'origin' || (h.result === 'not-modelled' && h.verdict && h.verdict.why === 'insider')); }
  function placeWords(step) { return global.CyberPath && global.CyberPath.placeWords ? global.CyberPath.placeWords(step.preset) : 'marked in place'; }
  // step 14: a threat-model sequence step (the route shape, source 'tmseq')
  function isSeq(step) { return !!(step.route && step.route.source === 'tmseq'); }
  function routePos(step) {
    var r = step.route || {}, n = r.hopsTotal || 0, h = r.hop;
    if (isSeq(step)) {
      if (step.outcomeStep) return 'Outcome (after ' + n + ' step' + (n === 1 ? '' : 's') + ')';
      // a carrier network the sequence crosses: an external party, not rated (as the route words it)
      if (h && h.transit) return 'Step ' + h.hopNo + ' of ' + n + ' — carrier network (after rated step ' + (h.afterRated || 0) + ' of ' + (h.ratedTotal || 0) + '; not rated)';
      return 'Step ' + (h ? h.hopNo : (step.index || 0) + 1) + ' of ' + n + ' (+ outcome)';
    }
    if (step.outcomeStep) return 'Outcome (after ' + n + ' hop' + (n === 1 ? '' : 's') + ')';
    if (h && h.transit) return 'Carrier network (after hop ' + (h.afterHop || 0) + ' of ' + n + '; not rated)';
    if (h && h.role === 'origin') return 'Start (then ' + n + ' hop' + (n === 1 ? '' : 's') + ')';
    if (h) return 'Hop ' + h.hopNo + ' of ' + n + ' (+ start, outcome)';
    return 'Step ' + ((step.index || 0) + 1) + ' / ' + (step.total || 1);
  }
  function routeSep(step) {
    var h = step.route && step.route.hop;
    if (isSeq(step)) {
      var tm = step.route.tm || {};
      return '── ' + ['tm-seq ' + tm.seqId + ' · ' + (step.outcomeStep ? 'outcome' : 'step ' + (h ? h.hopNo + '/' + h.hops : '?')),
        step.outcomeStep ? '' : (step.attackId ? step.attackId + (step.name ? ' ' + step.name : '') : 'no technique cited'),
        'scenario: ' + step.route.scenario].filter(Boolean).join(' · ') + ' ──';
    }
    var tech = (step.outcomeStep || notEvaluated(h)) ? (step.outcomeStep ? '' : (step.label || '')) : (step.attackId ? step.attackId + (step.name ? ' ' + step.name : '') : (step.label || ''));
    var parts = [h ? (h.transit ? 'carrier network (not rated)' : h.role === 'origin' ? 'start' : 'hop ' + h.hopNo + '/' + h.hops) : 'outcome', tech,
      'scenario: ' + (step.route ? step.route.scenario : (step.presetLabel || step.preset))];
    return '── ' + parts.filter(Boolean).join(' · ') + ' ──';
  }
  /** The route lines for one step; returns true when the step shows the attempt's commands (an evaluated hop). */
  function routeAttackerLines(b, step) {
    var r = step.route, h = r && r.hop, v = (h && h.verdict) || {};
    if (r && r.replanned) b.append(tagLine('ln-info', '[~]', 'route re-planned under ' + r.scenario + ': ' + r.outcomeText));
    if (step.outcomeStep) { b.append(tagLine('ln-out', '[=]', 'OUTCOME under ' + r.scenario + ': ' + r.outcomeText)); return false; }
    if (!h) return true;
    if (isSeq(step)) {
      var tm = r.tm || {};
      b.append(tagLine('ln-info', '[TM]', 'threat model step ' + h.hopNo + '/' + h.hops + (tm.stepTitle ? ': “' + tm.stepTitle + '”' : '') + ' — technique cited: '
        + (step.attackId ? step.attackId + (step.name ? ' ' + step.name : '') : 'none') + (tm.outOfScope ? ' (not attributed to your profile in ATT&CK — judged anyway)' : '')));
      if (h.result === 'origin') {
        b.append(tagLine('ln-info', '[*]', h.transit ? TRANSIT_LINE(step)
          : 'starting position: ' + (step.label || 'an external party') + ' — an external party outside your control (not compromised by the model, no rate)'));
        return false;
      }
      if (h.result === 'not-modelled') {
        b.append(tagLine('ln-note', '[?]', 'not modelled — ' + (tm.reason || 'no technique to judge') + '; modelled block chance 0% — a gap in the model, not protection.'));
        return false;
      }
      return true;
    }
    if (h.result === 'origin') {
      b.append(tagLine('ln-info', '[*]', h.transit ? TRANSIT_LINE(step)
        : 'starting position: next to ' + (step.label || 'an external party') + ' — an external party outside your control (not compromised by the model)'));
      return false;
    }
    if (h.result === 'not-modelled') {
      b.append(tagLine('ln-note', '[?]', 'not modelled — ' + (v.why === 'insider' ? 'a person inside your boundary' : 'no in-scope technique on this element')
        + '; modelled block chance 0% — a gap in the model, not protection.'));
      return false;
    }
    return true;
  }
  /** Step 15: a rate as a percentage (CyberPath's formatter: never "0%" for a non-zero rate, never "100%" below 1). */
  function pct(v) { return global.CyberPath && global.CyberPath.fmtPct ? global.CyberPath.fmtPct(v) : (Math.round((v || 0) * 10000) / 100) + '%'; }
  /** Step 15: the attempt's modelled block rate — the user's model (step 16: in words, never its formula), never a block
   *  verdict; the in-place mitigations it rests on name who put them there. */
  function routeResultLine(b, step) {
    var h = step.route && step.route.hop, v = (h && h.verdict) || {};
    if (!h || h.result !== 'attempt') return;
    var flow = h.noFlow ? ' (no drawn data flow from the previous step — the threat model’s step order)' : h.againstFlow ? ' (moved against the data-flow direction — an assumption)' : '';
    var band = global.CyberPath && global.CyberPath.rateBand ? global.CyberPath.rateBand(h.p) : '';
    b.append(tagLine('ln-rate ln-rate-' + band, '[%]', (step.route.rateLine || ('modelled block chance ' + pct(h.p))) + flow));
    var inP = (v.relevant || []).filter(function (m) { return m.inPlace; });
    if (inP.length) b.append(tagLine('ln-note', '[i]', 'relevant mitigations ' + placeWords(step) + ': ' + ctlList(inP, true) + ' — a mitigation in place lowers the modelled chance of getting through; it does not guarantee a block'));
    if (v.awareness && v.awareness.length) b.append(tagLine('ln-note', '[i]', 'in place but not counted (awareness / recovery type): ' + ctlList(v.awareness, true)));
    if (v.unmapped) b.append(tagLine('ln-note', '[i]', 'ATT&CK maps no control to this technique'));
    b.append(tagLine('ln-note', '[i]', 'the rate is the model you set, an assumption — not a measured likelihood; the attempt is illustrative and nothing is executed'));
  }

  function attackerBlock(step, pb) {
    if (step.route) {
      var rb = el('div', { class: 'cs-tblock' }, [el('div', { class: 'ln ln-sep', text: routeSep(step) })]);
      if (!routeAttackerLines(rb, step)) return rb;
      pb.attacker.commands.forEach(function (c) {
        if (pb.attacker.describe || /^#\s/.test(c)) rb.append(tagLine('ln-info', '[*]', c.replace(/^#\s*/, '')));
        else rb.append(ps1(), cmdLine(c));
      });
      routeResultLine(rb, step);
      // step 15: every evaluated step is an attempt (with a modelled chance of being stopped) — its KEV examples apply
      if (step.route.hop && step.route.hop.result === 'attempt') kevLines(rb, step);
      return rb;
    }
    var b = el('div', { class: 'cs-tblock' }, [el('div', { class: 'ln ln-sep', text: sepText(step, true, pb) })]);
    pb.attacker.commands.forEach(function (c) {
      if (pb.attacker.describe || /^#\s/.test(c)) {
        b.append(tagLine('ln-info', '[*]', c.replace(/^#\s*/, '')));   // a described action, not a command line
      } else {
        b.append(ps1(), cmdLine(c));
      }
    });
    kevLines(b, step);
    b.append(tagLine('ln-note', '[i]', pb.attacker.note));
    return b;
  }
  function kevLines(b, step) {
    var k = step.kev || {}, kev = k.cves || [];
    kev.slice(0, 3).forEach(function (c) {
      b.append(tagLine('ln-kev', '[KEV]', c.id + (c.name ? ' — ' + c.name : '') + '  (' + (c.why || 'CTID mapping') + ')'));
    });
    if (kev.length > 3) b.append(tagLine('ln-kev', '[KEV]', '+' + (kev.length - 3) + ' more'));
    if (kev.length && k.notChecked) b.append(tagLine('ln-note', '[i]', k.notChecked));
    var V = k.vendorName || k.vendor || '';
    if (k.vendorMissing) b.append(tagLine('ln-note', '[i]', 'the KEV mapping names no ' + V + ' product — showing other vendors’ examples of this kind'));
    else if (k.vendorNoFit) b.append(tagLine('ln-note', '[i]', 'the KEV mapping names no ' + V + ' product of this kind — showing other vendors’ examples'));
  }

  // ---------- step 13 (option 3): synthetic events + the pulled SigmaHQ rules ----------
  var LEVELS = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
  var SYNTH_NOTE = 'synthetic events, composed from the illustrative command or behaviour above — not captured from any system';
  var ENTITY_NOTE = 'an external party — its systems and logs are not yours, so no event is composed for it (and no SigmaHQ rule is offered)';
  /** Does this step represent an attempt whose telemetry we can compose? (never the start, an unmodelled element,
   *  the outcome, or an element with no in-scope technique) */
  function attemptStep(step) {
    if (step.outcomeStep) return false;
    var h = step.route && step.route.hop;
    if (step.route) return !!(h && h.result === 'attempt');
    return !!(step.attackId || step.name) && step.coverage !== 'inert';
  }
  /** Compose this move's synthetic events and match them against the pulled rules. Pure w.r.t. the step. */
  function synthFor(step, pb) {
    var T = global.CyberTelemetry, sig = step.sigma || { status: 'unavailable' };
    var out = { status: sig.status || 'unavailable', events: [], notes: [], matches: [], meta: sig.meta || null, error: sig.error || '' };
    if (!T || !attemptStep(step)) return out;
    // a drawn external party (tour mode — the route never evaluates one): its systems are not yours, so no estate-host
    // event, internal address or deploy candidate is composed for it
    if (!step.route && step.elemType === 'entity') {
      out.notes = [ENTITY_NOTE];
      return out;
    }
    var h = step.route && step.route.hop;
    // the kill-chain tour has no route hop: a move the active scenario's mitigations block (CyberSim's pathVerdict, via
    // the step's `tourVerdict`) is composed in its refused form, exactly as the route shows the same element
    var tv = !step.route && step.tourVerdict && /^blocked/.test(step.tourVerdict.result || '') ? step.tourVerdict : null;
    var r = T.eventsFor({
      attackId: step.attackId || null, name: step.name || null, tactics: step.tactics || [], domain: step.domain || null,
      label: step.label || '', elemType: step.elemType || '', commands: (pb.attacker.commands || []).slice(),
      // step 15: a route / sequence step is an ATTEMPT (composed as attempted, never in a refused form — no step is a
      // guaranteed block); the tour keeps its step-12 verdict, so the controls modelled as blocking decide its failed form
      describe: !!pb.attacker.describe, step: step.index || 0, result: h ? 'attempt' : (tv ? tv.result : null),
      blockers: h ? [] : (tv && Array.isArray(tv.blockers) ? tv.blockers.map(function (m) { return typeof m === 'string' ? m : m.id; }) : []),
    }, { baseTime: step.synthBase });
    out.events = (r && r.events) || [];
    // notes are strings; tolerate { t } objects defensively so a shape change never breaks the console. The composer's
    // own "All events are synthetic" reminder is dropped: the console and the Telemetry panel carry their own.
    out.notes = ((r && r.notes) || []).map(function (n) { return typeof n === 'string' ? n : (n && typeof n.t === 'string' ? n.t : String(n)); })
      .filter(function (n) { return !/^All events are synthetic/.test(n); });
    if (out.status === 'ok' && sig.index && out.events.length) out.matches = T.matchRules(out.events, sig.index, { attackId: step.attackId || null }) || [];
    return out;
  }
  /** The curated example alert lines. A BLOCKED attempt that still alerts gets a neutral line about the refused attempt,
   *  never the success-form example (e.g. "new scheduled task created") the composer's blocked note contradicts. */
  function curatedAlerts(pb, blocked) {
    if (blocked) return ['[example] the blocked attempt itself raises an alert — activity consistent with this technique on the affected element (it did not succeed)'];
    return pb.soc.alerts.length ? pb.soc.alerts : ['[example] activity consistent with this technique on the affected element'];
  }
  /** Distinct rules among the matches (one rule can match several events of a move, e.g. net.exe and its net1.exe child). */
  function distinctRules(matches) {
    var seen = {}, n = 0;
    matches.forEach(function (m) { var id = m.rule && m.rule.id; if (id && !seen[id]) { seen[id] = 1; n++; } });
    return n;
  }
  /** The single match the console may tie to THIS move: one tagged with the move's technique, never an untagged one
   *  (a rule written for another technique is never quoted as this move's alert or deploy candidate). */
  function taggedMatch(matches) {
    for (var i = 0; i < matches.length; i++) if (matches[i].tagged) return matches[i];
    return null;
  }
  /** The first match NOT tagged with the move's technique (shown only with its "written for …, not …" caveat). */
  function untaggedMatch(matches) {
    for (var i = 0; i < matches.length; i++) if (!matches[i].tagged) return matches[i];
    return null;
  }
  /** The ATT&CK technique ids a rule is tagged with (its parsed `attack.techniques`, else its `attack.tXXXX` tags). */
  function ruleTechs(rule) {
    rule = rule || {};
    if (rule.attack && Array.isArray(rule.attack.techniques)) return rule.attack.techniques.map(function (t) { return String(t).toUpperCase(); });
    return (Array.isArray(rule.tags) ? rule.tags : []).map(String).filter(function (t) { return /^attack\.t\d{4}(\.\d{3})?$/i.test(t); })
      .map(function (t) { return t.slice(7).toUpperCase(); });
  }
  function ruleWords(m) {
    var r = m.rule || {};
    return (r.level || 'unrated') + ' · “' + (r.title || r.id) + '” — rule by ' + (r.author || 'an unnamed author');
  }
  /** "[SIGMA] also matches …": an untagged rule, never tied to the move's technique or to a marked detection. */
  function untaggedLine(b, m, attackId) {
    var techs = ruleTechs(m.rule);
    b.append(tagLine('ln-sigma', '[SIGMA]', 'also matches this synthetic event: ' + ruleWords(m) + ' — a rule written for '
      + (techs.length ? techs.join(', ') : 'no ATT&CK technique') + ', not ' + (attackId || 'this technique')
      + '; not tied to any detection you marked, and not a claim the rule is deployed'));
  }
  function sigmaStatusLine(b, syn) {
    // only when this move composed events — a move with none (ICS, off-estate, no command) has nothing to check
    if (!syn.events.length) return;
    if (syn.status === 'not-pulled') b.append(tagLine('ln-note', '[i]', 'SigmaHQ rules not pulled — pull them on the Threat Library page to check these synthetic events against real, open detection rules'));
    else if (syn.status === 'loading') b.append(tagLine('ln-note', '[i]', 'SigmaHQ rules loading…'));
    else if (syn.status === 'error') b.append(tagLine('ln-note', '[i]', 'SigmaHQ rules could not be loaded (' + syn.error + ') — the synthetic events are not checked'));
  }
  /** The analyst's synthetic log lines for an attempt (the alert / candidate lines are added by the caller). */
  function logLines(b, syn) {
    syn.events.slice(0, 2).forEach(function (ev) { b.append(tagLine('ln-log', '[LOG]', ev.line)); });
    if (syn.events.length > 2) b.append(tagLine('ln-log', '[LOG]', '+' + (syn.events.length - 2) + ' more synthetic event' + (syn.events.length === 3 ? '' : 's') + ' (see Telemetry)'));
    syn.notes.slice(0, 2).forEach(function (n) { b.append(tagLine('ln-note', '[i]', n)); });
    if (syn.events.length) b.append(tagLine('ln-note', '[i]', SYNTH_NOTE));
  }
  /** Detection IN PLACE: the alert line quotes a matching SigmaHQ rule (author retained, DRL 1.1) ONLY when the rule
   *  is tagged with the move's technique. Returns true when a rule was quoted (so the caller drops its curated example
   *  alert); otherwise the caller shows its curated example and then sigmaAlertAfter(). */
  function sigmaAlert(b, syn, detWords, attackId) {
    var m = taggedMatch(syn.matches);
    if (!m) return false;
    b.append(tagLine('ln-alert', '[ALERT]', '[example] Sigma ' + ruleWords(m) + ' — matches the synthetic event for '
      + (syn.events[m.eventIndex] ? syn.events[m.eventIndex].host : 'the element')));
    var more = distinctRules(syn.matches) - 1;
    if (more > 0) b.append(tagLine('ln-sigma', '[SIGMA]', '+' + more + ' more matching rule' + (more === 1 ? '' : 's') + ' (see Telemetry)'));
    b.append(tagLine('ln-note', '[i]', 'a public SigmaHQ rule tagged with ' + (attackId || 'this technique') + ', matching a synthetic event — an example of what your marked detection'
      + (detWords ? ' (' + detWords + ')' : '') + ' could raise; not a real log, and not a claim the rule is deployed'));
    return true;
  }
  /** After a curated example alert (no rule tagged with the technique matched): say so, and show an untagged match
   *  only with its "written for …, not …" caveat — never tied to the marked detection. */
  function sigmaAlertAfter(b, syn, attackId, hasAlert) {
    if (syn.status !== 'ok' || !syn.events.length) return;
    var u = untaggedMatch(syn.matches);
    b.append(tagLine('ln-note', '[i]', (u ? 'no pulled SigmaHQ rule tagged with ' + (attackId || 'this technique') + ' matches these synthetic events'
      : 'no rule in the pulled SigmaHQ set matches these synthetic events') + (hasAlert === false ? '' : ' — the alert line is an illustrative example')));
    if (u) untaggedLine(b, u, attackId);
  }
  /** No detection in place: a matching rule tagged with the move's technique is a CANDIDATE to deploy, never an alert. */
  function sigmaCandidate(b, syn, attackId) {
    var m = taggedMatch(syn.matches);
    var n = distinctRules(syn.matches);
    if (m) {
      b.append(tagLine('ln-sigma', '[SIGMA]', 'candidate: ' + ruleWords(m) + ' — tagged with ' + (attackId || 'this technique')
        + '; matches this synthetic event; not deployed in this model' + (n > 1 ? ' (+' + (n - 1) + ' more in Telemetry)' : '')));
      return;
    }
    if (syn.status !== 'ok' || !syn.events.length) return;
    var u = untaggedMatch(syn.matches);
    if (!u) { b.append(tagLine('ln-note', '[i]', 'no rule in the pulled SigmaHQ set matches these synthetic events')); return; }
    b.append(tagLine('ln-note', '[i]', 'no pulled SigmaHQ rule tagged with ' + (attackId || 'this technique') + ' matches these synthetic events — no candidate to deploy for it'));
    untaggedLine(b, u, attackId);
  }

  function analystBlock(step, pb) {
    if (step.route) {
      var ab = el('div', { class: 'cs-tblock' }, [el('div', { class: 'ln ln-sep', text: routeSep(step) })]);
      var h = step.route.hop, v = (h && h.verdict) || {};
      // step 16: the concluding line — ONLY the modelled chance the actor succeeds at its objective (or why no route)
      if (step.outcomeStep) {
        ab.append(step.route.successLine ? tagLine('ln-out ln-success', '[=]', step.route.successLine)
          : tagLine('ln-out', '[=]', 'OUTCOME under ' + step.route.scenario + ': ' + step.route.outcomeText));
        return ab;
      }
      // step 16: at every step ONE line — the actor's chance of still succeeding (an origin / not-modelled step carries it
      // unchanged); the analyst screen shows no block rate and no "stopped" chance
      if (step.route.sigmaLine) ab.append(tagLine('ln-sum', '[Σ]', step.route.sigmaLine));
      if (!h || h.result === 'origin' || h.result === 'not-modelled') { ab.append(tagLine('ln-quiet', '[--]', 'nothing to detect at this step')); return ab; }
      var syn = step.synth || { status: 'unavailable', events: [], notes: [], matches: [] };
      // step 15: detection-driven, unchanged in meaning — and it never changes the modelled chance of success
      if (h.detectionInPlace) {
        ab.append(tagLine('ln-det', '[i]', 'a detection you marked is in place — an alert would plausibly be raised (' + ctlList(v.detections || [], false) + '); it does not change the modelled chance of success'));
        if (!sigmaAlert(ab, syn, ctlList(v.detections || [], false), step.attackId)) {
          curatedAlerts(pb, false).forEach(function (a) { ab.append(tagLine('ln-alert', '[ALERT]', a)); });
          ab.append(tagLine('ln-note', '[i]', 'illustrative example, not a real log — raised because ' + ctlList(v.detections || [], false) + ' is in place (marked by you)'));
          sigmaAlertAfter(ab, syn, step.attackId);
        }
      } else {
        var noneMapped = step.detectionsMapped === false || v.xTotal === 0;
        ab.append(tagLine('ln-quiet', '[--]', noneMapped ? 'no alert — no detection is mapped to this technique in the data'
          : step.preset === 'none' ? 'no alert — no detection in place under the None scenario (it sets aside the detections you marked)'
          : 'no alert — no detection ' + placeWords(step) + ' for this technique, so nothing here would raise an alert'));
        sigmaCandidate(ab, syn, step.attackId);
      }
      // the verdict + rule lines lead (the terminal is short); the synthetic log lines follow
      logLines(ab, syn);
      sigmaStatusLine(ab, syn);
      return ab;
    }
    var b = el('div', { class: 'cs-tblock' }, [el('div', { class: 'ln ln-sep', text: sepText(step, false, pb) })]);
    var st = pb.soc.state;
    // a drawn external party: its systems and logs are not yours — no alert, no candidate, no events (route mode never
    // evaluates one; the tour shows only the technique class's coverage)
    if (step.elemType === 'entity') {
      b.append(tagLine('ln-quiet', '[--]', 'an external party — its systems and logs are not yours, so nothing here would raise an alert on your estate; the coverage shown is for the technique class'));
      return b;
    }
    var tsyn = step.synth || { status: 'unavailable', events: [], notes: [], matches: [] };
    var quoted = false;
    if (st === 'detected') quoted = sigmaAlert(b, tsyn, '', step.attackId);
    if (quoted) {
      // the SigmaHQ rule (tagged with this technique) stands in for the curated example alert (its [i] line says what it is)
    } else if (st === 'detected') {
      var tAlerts = curatedAlerts(pb, !!(step.tourVerdict && /^blocked/.test(step.tourVerdict.result || '')));
      tAlerts.forEach(function (a) { b.append(tagLine('ln-alert', '[ALERT]', a)); });
      sigmaAlertAfter(b, tsyn, step.attackId, tAlerts.length > 0);
    } else if (st === 'unmapped') {
      b.append(tagLine('ln-quiet', '[--]', 'no alert — no detection is mapped to this technique in the data'));
    } else if (st === 'inert') {
      b.append(tagLine('ln-quiet', '[--]', 'nothing to detect — no in-scope technique on this element'));
    } else if (step.preset === 'none') {
      b.append(tagLine('ln-quiet', '[--]', 'no alert — no detection in place under the None scenario (it sets aside the detections you marked)'));
    } else {
      // about ALERTING only — whether the activity is logged on the user's systems is not something this view knows
      b.append(tagLine('ln-quiet', '[--]', 'no alert — no detection marked, so nothing here would raise an alert'));
    }
    // a SHORT reference note: the [--] line already says why it is quiet, and the Telemetry panel lists the real
    // ATT&CK log sources — so only the illustrative caveat / the typical source is repeated here
    if (st !== 'detected' && st !== 'inert') sigmaCandidate(b, tsyn, step.attackId);
    logLines(b, tsyn);
    sigmaStatusLine(b, tsyn);
    if (st === 'detected') { if (!quoted) b.append(tagLine('ln-note', '[i]', 'illustrative example, not a real log — surfaced because a detection you marked is in place')); }
    else if (st !== 'inert') {
      // prefer the REAL ATT&CK log sources (from the Telemetry panel) over the curated per-tactic hint
      var tsrc = step.telemetry && step.telemetry.sources && step.telemetry.sources[0];
      if (tsrc) b.append(tagLine('ln-note', '[i]', 'a detection here would draw on the Telemetry sources above — e.g. ' + tsrc.name + (tsrc.channel ? ' (' + tsrc.channel + ')' : '')));
      else if (pb.soc.dataSource && pb.soc.dataSource !== '—' && pb.soc.dataSource.indexOf('Relevant ATT&CK') !== 0) b.append(tagLine('ln-note', '[i]', 'a relevant detection would typically draw on ' + pb.soc.dataSource));
    }
    return b;
  }

  // ---------- the two panels above the terminals ----------
  var kevFullSeq = 0;
  var TARGET_SUB = { element: ' · KEV = CISA catalogue examples for this kind of product — not checked against your asset',
    step: ' · KEV = CISA catalogue examples for this step’s technique — not checked against your asset' };
  function renderTarget(step, pb) {
    // seqcons: a route / sequence step shows ITS technique's KEV examples (product-class match first, else not product-specific)
    if (refs.target.sub) refs.target.sub.textContent = step && step.kev && step.kev.hop ? TARGET_SUB.step : TARGET_SUB.element;
    if (step.outcomeStep) {
      refs.target.body.replaceChildren(
        el('div', { class: 'cs-pv-row' }, [span('cs-pv-k', 'Outcome'), span('cs-pv-v cs-pv-wrap', step.route.outcomeText)]),
        el('div', { class: 'cs-pv-row' }, [span('cs-pv-k', 'Cumulative'), span('cs-pv-v cs-pv-wrap', 'stops it somewhere ' + (global.CyberPath && global.CyberPath.fmtStop ? global.CyberPath.fmtStop(step.route.pReach) : pct(step.route.pStop)) + ' · reaches '
          + (isSeq(step) ? 'the end' : (step.route.objectiveLabel || 'the objective')) + ' ' + pct(step.route.pReach) + ' — the step chances combined; the model you set')]),
        el('div', { class: 'cs-pv-row' }, [span('cs-pv-k', 'Scenario'), span('cs-pv-v', step.route.scenario)]),
        isSeq(step)
          ? el('div', { class: 'cs-pv-row' }, [span('cs-pv-k', 'Sequence'), span('cs-pv-v cs-pv-wrap', 'tm-seq ' + step.route.tm.seqId + ' · ' + (step.route.hopsTotal || 0) + ' step' + (step.route.hopsTotal === 1 ? '' : 's') + ' — ' + step.route.tm.seqTitle)])
          : el('div', { class: 'cs-pv-row' }, [span('cs-pv-k', 'Hops'), span('cs-pv-v', (step.route.hopsTotal || 0) + ' evaluated hop' + (step.route.hopsTotal === 1 ? '' : 's') + ' (the starting point is not one)')]));
      return;
    }
    var rh = step.route && step.route.hop;
    var inert = step.coverage === 'inert' || (!step.attackId && !step.name);
    var seq = isSeq(step), stm = seq ? (step.route.tm || {}) : null;
    var seqNM = seq && rh && rh.result === 'not-modelled';
    var kids = [
      el('div', { class: 'cs-pv-row' }, [span('cs-pv-k', 'Element'), span('cs-pv-v', step.label || '—')]),
      el('div', { class: 'cs-pv-row' }, [span('cs-pv-k', 'Technique'), notEvaluated(rh)
        ? span('cs-pv-v cs-pv-dim', rh.transit ? '— carrier network crossed (external party, an assumption): not evaluated by the model'
          : rh.result === 'origin' ? '— starting point (external party): not evaluated by the model' : '— a person inside your boundary: not evaluated by the model')
        : seqNM
        ? span('cs-pv-v cs-pv-dim cs-pv-wrap', (step.attackId || 'no technique cited') + ' — not modelled: ' + (stm.reason || 'no technique to judge'))
        : inert
        ? span('cs-pv-v cs-pv-dim', '— no in-scope technique on this element')
        : span('cs-pv-v', pb.attacker.technique + (pb.attacker.tactic && pb.attacker.tactic !== '—' ? ' · ' + pb.attacker.tactic : '') + (seq && stm.outOfScope ? ' · not attributed to your profile in ATT&CK' : ''))]),
    ];
    // step 15 review: the rate and the mitigation share come right after the technique, so the fixed-height panel shows
    // them without scrolling; the TM step title and the KEV examples follow
    if (seq) {
      kids.push(el('div', { class: 'cs-pv-row' }, [span('cs-pv-k', 'Sequence'), span('cs-pv-v cs-pv-wrap', 'tm-seq ' + stm.seqId + ' · step ' + rh.hopNo + ' of ' + rh.hops + ' · '
        + (rh.transit ? 'carrier network crossed (external party) — no rate' : rh.result === 'origin' ? 'starting point (external party) — no rate' : rh.result === 'not-modelled' ? 'not modelled (block chance 0% — a gap, not protection)' : 'modelled block chance ' + pct(rh.p)))]));
    } else if (rh) kids.push(el('div', { class: 'cs-pv-row' }, [span('cs-pv-k', 'Route'), span('cs-pv-v', (rh.transit ? 'carrier network after hop ' + (rh.afterHop || 0) + ' of ' + rh.hops : rh.role === 'origin' ? 'start' : 'hop ' + rh.hopNo + ' of ' + rh.hops) + ' · '
      + (rh.transit ? 'carrier network crossed (external party) — no rate' : rh.result === 'origin' ? 'starting point (external party) — no rate' : rh.result === 'not-modelled' ? 'not modelled (block chance 0% — a gap, not protection)' : 'modelled block chance ' + pct(rh.p)))]));
    // step 15: the share of the step's relevant mitigations in place (route / sequence: the step's own; tour: the element's)
    var ms = rh ? (rh.result === 'attempt' ? rh : null) : (step.mitShare || null);
    if (ms) kids.push(el('div', { class: 'cs-pv-row' }, [span('cs-pv-k', 'Mitigations'), span('cs-pv-v cs-pv-wrap', ms.mRel
      ? 'relevant mitigations in place ' + ms.mIn + ' of ' + ms.mRel + ' (' + pct(ms.x) + ')'
      : 'no blocking mitigation mapped to this technique')]));
    var k = step.kev || { status: 'unsupported', cves: [] };
    var kv;
    var notOwned = rh && rh.result !== 'attempt';
    if (notOwned) {
      kv = span('cs-pv-v cs-pv-dim', rh.result === 'origin' ? '— an external party (none shown)'
        : '— not modelled at this step (none shown)');
    } else if (inert || k.status === 'no-technique') {
      kv = span('cs-pv-v cs-pv-dim', '— (no technique, so no KEV mapping)');
    } else if (k.cves && k.cves.length) {
      kv = el('span', { class: 'cs-pv-v cs-kevchips' });
      k.cves.slice(0, 3).forEach(function (c) { kv.append(el('span', { class: 'cs-kevchip', title: (c.name || c.id) + ' — ' + (c.why || 'CTID mapping') + '. ' + (k.notChecked || ''), text: c.id })); });
      if (k.cves.length > 3) kv.append(span('cs-kevmore', '+' + (k.cves.length - 3) + ' more'));
      // seqcons: a route / sequence step's own KEV examples — CTID-mapped to the step's technique (product-class match
      // first). A short tag stays on the chips' line (the fixed-height panel never clips it) and says only what matched: a
      // product CLASS (never the user's product), and in the tour whether CTID maps the CVEs to this element's technique
      // (tier 'technique+asset') or to other techniques (product-class examples). Click, tap or Enter on the tag shows the
      // full wording on a line under the chips; screen readers get it inline (.cs-sr)
      // (tour: from the tiers of the chips SHOWN — how many CTID maps to this element's technique)
      var shown = k.cves.slice(0, 3), onTech = shown.filter(function (c) { return c.tier === 'technique+asset'; }).length;
      var full = k.hop ? (k.tier === 1 ? 'known exploited in ' + (k.classLabel || 'this kind of element') + ' · CTID-mapped to this step’s technique'
          : 'not product-specific · CTID-mapped to this step’s technique')
        : k.techniqueOnly ? 'technique-mapped (a generated tile is a technique, not an asset)'
        : k.noClassMatch ? 'technique-mapped (no product-class KEV)'
        : k.classLabel ? 'known exploited in ' + k.classLabel + ' · ' + (onTech === shown.length ? 'CTID-mapped to this element’s technique'
          : onTech === 0 ? 'CTID maps them to other techniques — product-class examples only'
          : onTech + ' of the ' + shown.length + ' shown CTID-mapped to this element’s technique, the rest to other techniques')
        : '';
      var short = k.hop ? (k.tier === 1 ? 'product-class match' : 'not product-specific')
        : (k.techniqueOnly || k.noClassMatch) ? 'technique-mapped'
        : k.classLabel ? (onTech === shown.length ? 'product class + technique' : onTech === 0 ? 'product-class example' : 'product class · ' + onTech + ' of ' + shown.length + ' on technique') : '';
      if (short) {
        var fid = 'csKevFull' + (++kevFullSeq);
        // the line is exposed to assistive technology when open (aria-expanded reveals it); the button's description is
        // the same text (title, for mouse hover), so the screen-reader text below no longer repeats it
        var line = el('span', { class: 'cs-pv-dim cs-kevfull', id: fid, hidden: 'hidden', text: full });
        var tagBtn = el('button', { type: 'button', class: 'cs-kevclass', title: full, 'aria-expanded': 'false', 'aria-controls': fid, text: short });
        tagBtn.dataset.key = (step.id || step.label || '') + '|' + (step.index != null ? step.index : '') + '|' + short;
        var setOpen = function (open) {
          var pb = refs.target.body;
          if (open) line.removeAttribute('hidden'); else line.setAttribute('hidden', 'hidden');
          tagBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
          if (open) {
            // bring the opened line into view inside the fixed-height panel (never scrolls the page); closing it puts the
            // panel back where it was
            tagBtn._scrollBack = pb.scrollTop;
            var lb = line.getBoundingClientRect(), bb = pb.getBoundingClientRect();
            if (lb.bottom > bb.bottom) pb.scrollTop += Math.ceil(lb.bottom - bb.bottom) + 4;
          } else if (tagBtn._scrollBack != null) { pb.scrollTop = tagBtn._scrollBack; tagBtn._scrollBack = null; }
        };
        tagBtn.addEventListener('click', function () { setOpen(line.hasAttribute('hidden')); });
        tagBtn._setOpen = setOpen;
        kv.append(tagBtn, line);
      }
      kv.append(el('span', { class: 'cs-sr' }, [' — CISA KEV catalogue examples (CTID mapping), not checked against your asset']));
    } else {
      kv = span('cs-pv-v cs-pv-dim', k.status === 'ok' ? 'CTID maps no KEV CVE to this technique'
        : (k.status === 'not-pulled' ? 'KEV mapping not pulled — pull it on the Threat Library page' : 'KEV not mapped for this domain'));
    }
    kids.push(el('div', { class: 'cs-pv-row' }, [span('cs-pv-k', 'KEV (CTID)'), kv]));
    // (the threat-model step title comes after the KEV row, so the fixed-height panel always shows the CVE chips)
    if (seq) kids.push(el('div', { class: 'cs-pv-row' }, [span('cs-pv-k', 'TM step'), span('cs-pv-v cs-pv-wrap', 'Threat model step: ' + (stm.stepTitle || '(untitled in the run)'))]));
    // a re-render of the SAME step (e.g. the SigmaHQ rules finish loading) keeps the KEV tag's focus and open state
    var prevTag = refs.target.body.querySelector('.cs-kevclass');
    var keep = prevTag ? { key: prevTag.dataset.key, focus: doc.activeElement === prevTag, open: prevTag.getAttribute('aria-expanded') === 'true', back: prevTag._scrollBack } : null;
    refs.target.body.replaceChildren.apply(refs.target.body, kids);
    var newTag = refs.target.body.querySelector('.cs-kevclass');
    if (keep && newTag && newTag.dataset.key === keep.key) {
      if (keep.open && newTag._setOpen) { newTag._setOpen(true); if (keep.back != null) newTag._scrollBack = keep.back; }
      if (keep.focus) newTag.focus({ preventScroll: true });
    } else refs.target.body.scrollTop = 0;   // a new step starts at the top of the panel
  }

  /** The Telemetry panel subtitle for a SigmaHQ status (null = not known yet). */
  function teleSub(status) {
    var base = 'log sources from your threat profile · synthetic events';
    return base + ({ ok: ' checked against the pulled SigmaHQ rules', 'not-pulled': ' (SigmaHQ rules not pulled)', loading: ' (SigmaHQ rules loading)',
      error: ' (SigmaHQ rules could not be loaded)' }[status] || '');
  }
  function renderTelemetry(step) {
    if (refs.tele.sub) refs.tele.sub.textContent = ' · ' + teleSub(step.synth ? step.synth.status : (step.sigma && step.sigma.status));
    var t = step.telemetry || { strategies: 0, marked: 0, sources: [], dataComponents: [] };
    var body = refs.tele.body, kids = [];
    if (step.outcomeStep || (step.route && step.route.hop && (step.route.hop.result === 'origin' || step.route.hop.result === 'not-modelled'))) {
      kids.push(el('p', { class: 'cs-pv-dim' }, [step.outcomeStep ? (isSeq(step) ? 'Outcome step — see the sequence summary.' : 'Outcome step — see the route summary.') : 'Nothing to watch at this step — the model does not evaluate it.']));
    } else if (step.coverage === 'inert') {
      kids.push(el('p', { class: 'cs-pv-dim' }, ['No in-scope technique on this element, so there is no telemetry to watch.']));
    } else if (!t.sources.length) {
      kids.push(el('p', { class: 'cs-pv-dim' }, [t.strategies
        ? 'The ATT&CK detection strategies for this technique list no log sources in your data.'
        : 'No ATT&CK detection analytic maps log sources to this technique.']));
    } else {
      kids.push(el('p', { class: 'cs-tele-sum' }, [step.preset === 'none'
        ? 'None scenario: your marked detections are set aside — 0 of ' + t.strategies + ' detection' + (t.strategies === 1 ? '' : 's') + ' in place'
        : t.marked + ' of ' + t.strategies + ' detection' + (t.strategies === 1 ? '' : 's') + ' marked in place · ✓ = a marked detection uses this source']));
      var list = el('ul', { class: 'cs-tele-list' });
      t.sources.forEach(function (s) {
        list.append(el('li', { class: 'cs-tele-row' + (s.marked ? ' is-marked' : '') }, [
          el('span', { class: 'cs-tele-mark', 'aria-hidden': 'true', text: s.marked ? '✓' : '○' }),
          el('span', { class: 'cs-sr' }, [s.marked ? 'marked: ' : (step.preset === 'none' ? 'not in place (None scenario): ' : 'not marked: ')]),
          el('span', { class: 'cs-tele-src', title: s.name }, breakable(s.name)),
          el('span', { class: 'cs-tele-ch', title: s.channel || '' }, breakable(s.channel || '—')),
          el('span', { class: 'cs-tele-pl', title: (s.platforms || []).join(', '), text: (s.platforms || []).join(', ') }),
        ]));
      });
      kids.push(list);
      if (t.dataComponents.length) kids.push(el('p', { class: 'cs-tele-dc' }, ['Data components: ' + t.dataComponents.join(' · ')]));
    }
    body.replaceChildren.apply(body, kids);
  }

  // step 13: the Telemetry panel's "synthetic events → SigmaHQ rules" section (after the ATT&CK log sources)
  var SIGMA_REPO = 'https://github.com/SigmaHQ/sigma', DRL_URL = 'https://github.com/SigmaHQ/Detection-Rule-License';
  function safeUrl(u) { return /^https:\/\/github\.com\/SigmaHQ\/sigma\//.test(String(u || '')) ? String(u) : SIGMA_REPO; }
  /** A small, deterministic YAML-like rendering of the matched part of a rule's detection (shown verbatim-ish). */
  function yamlish(v, ind) {
    ind = ind || '';
    if (Array.isArray(v)) return v.map(function (x) { return x && typeof x === 'object' ? ind + '- ' + yamlish(x, ind + '  ').replace(/^\s+/, '') : ind + '- ' + scalar(x); }).join('\n');
    if (v && typeof v === 'object') return Object.keys(v).map(function (k) {
      var x = v[k];
      return x && typeof x === 'object' ? ind + k + ':\n' + yamlish(x, ind + '  ') : ind + k + ': ' + scalar(x);
    }).join('\n');
    return ind + scalar(v);
  }
  function scalar(x) { return x === null ? 'null' : (typeof x === 'string' ? "'" + x.replace(/'/g, "''") + "'" : String(x)); }
  function renderSigma(step) {
    var body = refs.tele.body, syn = step.synth;
    if (!syn || !attemptStep(step)) return;
    var sec = el('section', { class: 'cs-sig', 'aria-label': 'Synthetic events and SigmaHQ rules' });
    var head = 'Synthetic events: ' + syn.events.length;
    if (syn.status === 'ok') head += ' · SigmaHQ rules matching: ' + distinctRules(syn.matches) + (syn.meta ? ' (of ' + (syn.meta.ruleCount || '?') + ' pulled, ' + (syn.meta.version || '') + ')' : '');
    sec.append(el('p', { class: 'cs-sig-sum' }, [head]));
    // (only when the move composed events — with none there is nothing to check)
    if (syn.events.length) {
      if (syn.status === 'not-pulled') sec.append(el('p', { class: 'cs-pv-dim' }, ['SigmaHQ rules not pulled — pull them on the Threat Library page to check these events against real detection rules.']));
      else if (syn.status === 'loading') sec.append(el('p', { class: 'cs-pv-dim' }, ['SigmaHQ rules loading…']));
      else if (syn.status === 'error') sec.append(el('p', { class: 'cs-pv-dim' }, ['SigmaHQ rules could not be loaded: ' + syn.error]));
    }
    syn.events.forEach(function (ev, i) {
      var box = el('div', { class: 'cs-sig-ev' }, [
        el('div', { class: 'cs-sig-src' }, [span('cs-sig-tag', 'synthetic'), ' ' + ev.source + ' · ' + (ev.host || '')]),
        el('code', { class: 'cs-sig-line' }, breakable(ev.line)),
      ]);
      var mine = syn.matches.filter(function (m) { return m.eventIndex === i; });
      if (syn.status === 'ok') {
        if (!mine.length) box.append(el('p', { class: 'cs-pv-dim cs-sig-none' }, ['No pulled SigmaHQ rule matches this event.']));
        else {
          var ul = el('ul', { class: 'cs-sig-rules' });
          mine.forEach(function (m) {
            var r = m.rule || {};
            var lvl = String(r.level || 'unrated').toLowerCase();
            var tech = (r.attack && r.attack.techniques) || [];
            var det = el('details', { class: 'cs-sig-why' }, [
              el('summary', {}, ['Why it matched' + (m.selections && m.selections.length ? ' — ' + m.selections.join(', ') : '')]),
              el('pre', { class: 'cs-sig-yaml' }, [whyYaml(r.detection, m.selections)]),
              el('p', { class: 'cs-sig-lic' }, ['From the rule file (', el('a', { href: safeUrl(r.url), target: '_blank', rel: 'noopener' }, [r.path || 'SigmaHQ']),
                ') by ' + (r.author || 'an unnamed author') + ' — Detection Rule License 1.1.']),
            ]);
            ul.append(el('li', { class: 'cs-sig-rule' }, [
              el('span', { class: 'cs-sig-lvl lvl-' + (LEVELS[lvl] != null ? lvl : 'unrated'), text: lvl }),
              ' ', el('a', { href: safeUrl(r.url), target: '_blank', rel: 'noopener', class: 'cs-sig-title' }, [r.title || r.id || 'rule']),
              el('span', { class: 'cs-sig-meta' }, [' — by ' + (r.author || 'an unnamed author') + (r.status ? ' · ' + r.status : '') + (tech.length ? ' · ' + tech.join(', ') : '')
                + (m.tagged ? ' · tagged with this technique' : ' · not tagged with this technique')]),
              det,
            ]));
          });
          box.append(ul);
        }
      }
      sec.append(box);
    });
    syn.notes.forEach(function (n) { sec.append(el('p', { class: 'cs-pv-dim cs-sig-note' }, [n])); });
    sec.append(el('p', { class: 'cs-sig-foot' }, ['Events are synthetic — composed, never captured. A match means a public rule matches this composed event, not that it is deployed or that your logging records it. Sigma rules © their authors — ',
      el('a', { href: SIGMA_REPO, target: '_blank', rel: 'noopener' }, ['SigmaHQ']), ', ',
      el('a', { href: DRL_URL, target: '_blank', rel: 'noopener' }, ['Detection Rule License 1.1']), '.']));
    body.append(sec);
  }
  /** The detection identifiers that matched, plus the condition (what the user needs to see why it fired). */
  function pick(detection, names) {
    var out = {};
    if (!detection || typeof detection !== 'object') return out;
    (names && names.length ? names : Object.keys(detection)).forEach(function (k) { if (Object.prototype.hasOwnProperty.call(detection, k)) out[k] = detection[k]; });
    if (detection.condition != null) out.condition = detection.condition;
    return out;
  }
  /** The rule's detection block for "Why it matched": the matched identifiers first, then — labelled — every other
   *  identifier the rule defines (e.g. the filters its condition negates), then the condition, so a condition never
   *  names an identifier the box does not show. */
  function whyYaml(detection, names) {
    if (!detection || typeof detection !== 'object') return '';
    var matched = pick(detection, names), cond = matched.condition;
    delete matched.condition;
    var rest = {};
    Object.keys(detection).forEach(function (k) { if (k !== 'condition' && !Object.prototype.hasOwnProperty.call(matched, k)) rest[k] = detection[k]; });
    var parts = [];
    if (Object.keys(matched).length) parts.push('# matched by this synthetic event\n' + yamlish(matched));
    if (Object.keys(rest).length) parts.push('# the rule’s other identifiers — this match does not rest on them (e.g. a filter the condition negates; the rule as a whole still matched this event)\n' + yamlish(rest));
    if (cond != null) parts.push(yamlish({ condition: cond }));
    return parts.join('\n');
  }

  function showIdle() {
    if (!refs) return;
    // a stopped walk ends the same-move de-duplication: the next walk's first move is always logged (even after /clear)
    keys.atk = keys.soc = null;
    refs.section.classList.remove('cs-ops-live');
    doc.documentElement.style.setProperty('--cs-dock-h', '0px');
    refs.ctl.hidden = true;
    refs.status.textContent = '';
    // KEEP the terminal history after the walk stops so it can be reviewed; only a never-used console shows the idle hint
    var hasHistory = !!(refs.atk.log.querySelector('.cs-tblock') || refs.soc.log.querySelector('.cs-tblock'));
    refs.screens.hidden = !hasHistory;
    refs.idle.hidden = hasHistory;
    refs.atk.tag.textContent = hasHistory ? 'illustrative — not executed' : '';
    refs.soc.tag.textContent = '';
    refs.target.body.replaceChildren(el('p', { class: 'cs-pv-dim' }, ['Walk stopped — the history below is kept; start the walk to continue.']));
    refs.tele.body.replaceChildren(el('p', { class: 'cs-pv-dim' }, ['Start the walk to see the telemetry for each move.']));
    if (refs.tele.sub) refs.tele.sub.textContent = ' · ' + teleSub(null);   // no move shown, so no check is claimed
  }

  var SOC_STATES = {
    detected:     { tag: 'detection in place',  live: 'a detection you marked would plausibly surface this' },
    'not-marked': { tag: 'no detection marked', live: 'no detection marked, so nothing here would raise an alert' },
    unmapped:     { tag: 'no detection mapped', live: 'no detection is mapped to this technique in the data' },
    inert:        { tag: 'nothing to detect',   live: 'no in-scope technique on this element, nothing to detect' },
    noneScenario: { tag: 'none in place (None scenario)', live: 'no detection in place under the None scenario, which sets aside the detections you marked' },
  };

  function render(step) {
    if (!refs || !global.CyberPlaybook) return;
    var pb = global.CyberPlaybook.playbookFor(step);
    step = Object.assign({}, step);
    step.synth = synthFor(step, pb);
    refs.idle.hidden = true;
    refs.screens.hidden = false;
    refs.section.classList.add('cs-ops-live');   // the sticky console dock while the walk runs
    refs.ctl.hidden = false;
    refs.pos.textContent = step.route ? routePos(step) : 'Move ' + ((step.index || 0) + 1) + ' / ' + (step.total || 1);
    var hyp = step.scenarioForced != null ? step.scenarioForced : step.forced;
    refs.scen.textContent = 'Scenario: ' + (step.route ? step.route.scenario : ((step.presetLabel || step.preset || '') + (hyp ? ' (hypothetical)' : '')));
    refs.scen.className = 'cs-ops-scen' + (hyp ? ' is-hyp' : '') + (step.preset === 'none' ? ' is-none' : '');

    refs.atk.tag.textContent = 'illustrative — not executed';
    refs.atk.tag.className = 'cs-screen-tag cs-tag-illus';
    var det = !!pb.soc.detectionInPlace;
    var soc = SOC_STATES[pb.soc.state] || (det ? SOC_STATES.detected : SOC_STATES['not-marked']);
    if (pb.soc.state === 'not-marked' && step.preset === 'none') soc = SOC_STATES.noneScenario;
    var rh = step.route && step.route.hop;
    if (step.route && (step.outcomeStep || !rh || rh.result === 'origin' || rh.result === 'not-modelled')) soc = { tag: 'nothing to detect', live: 'nothing to detect at this step' };
    else if (rh && rh.detectionInPlace) { soc = SOC_STATES.detected; det = true; }
    else if (rh && (step.detectionsMapped === false || (rh.verdict && rh.verdict.xTotal === 0))) { soc = SOC_STATES.unmapped; det = false; }
    else if (rh && step.preset === 'none') { soc = SOC_STATES.noneScenario; det = false; }
    else if (rh) { soc = SOC_STATES['not-marked']; det = false; }
    refs.soc.tag.textContent = soc.tag;
    refs.soc.tag.className = 'cs-screen-tag ' + (det ? 'cs-tag-ok' : 'cs-tag-off');

    renderTarget(step, pb);
    renderTelemetry(step);
    renderSigma(step);

    // append one history block per move (a scenario flip on the same move is a new block — it shows the change)
    var ro = step.route && step.route.outcome;
    // (the key holds preset + objective + outcome, so a REAL change logs a new block; a no-op re-plan or a view toggle never does)
    // CTRLEFF: the rates are kept apart from the key — a new Control Effectiveness on the SAME move re-renders that move's
    // block in place (the newest block always shows the rates in use), never one block per slider frame
    var key = (step.route && step.route.tm ? 'tmseq:' + step.route.tm.seqId + ':' + (step.route.tm.runAt || '') + '|' : '') + (step.route ? 'route|' + step.index + '|' + ((step.route.hop && step.route.hop.result) || 'out') + '|'
      + (ro ? ro.objectiveId + ':' + ro.kind + ':' + ro.atId + '|' : '') : '')
      + step.id + '|' + (step.preset || '') + '|' + (step.coverage || '');
    var full = key + '|rates:' + (step.route ? ((step.route.hop && step.route.hop.p) != null ? step.route.hop.p : '') + ':' + (ro && ro.pStop != null ? ro.pStop : '') : '');
    if (keys.atk !== key) { append(refs.atk, attackerBlock(step, pb)); keys.atk = key; keys.atkFull = full; }
    else if (keys.atkFull !== full) {
      var lastA = refs.atk.log.querySelector('.cs-tblock:last-child');
      if (lastA) lastA.replaceWith(attackerBlock(step, pb));
      keys.atkFull = full;
    }
    // the analyst block also depends on the SigmaHQ rules (they load asynchronously): the same move re-rendered once
    // the rules arrive REPLACES its block instead of logging the move twice
    // (a re-pull in another tab changes the rule set without changing the status, so its version is in the key too)
    var sm = step.synth.meta;
    var sKey = full + '|sigma:' + step.synth.status + (sm ? ':' + (sm.version || '') + ':' + (sm.pulledAt || '') + ':' + (sm.ruleCount || '') : '');
    if (keys.soc !== key) { append(refs.soc, analystBlock(step, pb)); keys.soc = key; keys.socSigma = sKey; }
    else if (keys.socSigma !== sKey) {
      var last = refs.soc.log.querySelector('.cs-tblock:last-child');
      if (last) last.replaceWith(analystBlock(step, pb));
      keys.socSigma = sKey;
    }

    // one concise live line with ONLY what the walk line (#csWalkNow) doesn't already say
    refs.status.textContent = step.outcomeStep ? 'Outcome under ' + step.route.scenario + ': ' + step.route.outcomeText
      : 'Threat actor: ' + (step.route && step.route.hop ? (step.route.hop.result === 'origin' ? 'starting position' : step.route.hop.result === 'not-modelled' ? 'not modelled' : 'attempt — modelled block chance ' + pct(step.route.hop.p)) : pb.attacker.tactic + ' (illustrative, not executed)') + '. Analyst: ' + soc.live + '.';
    publishDock();   // synchronously, BEFORE the walk scrolls to the node (the ResizeObserver would be a frame late)
  }

  function onWalkStep(e) {
    var d = e && e.detail;
    if (d && d.active) render(d); else showIdle();
  }

  function init() {
    if (refs) return;   // idempotent: never duplicate the panels or double-bind the listener
    refs = build();
    if (!refs) return;
    showIdle();
    doc.addEventListener('cs:walkstep', onWalkStep);
  }

  if (doc.readyState === 'loading') doc.addEventListener('DOMContentLoaded', init);
  else init();

  global.CyberOps = { init: init, render: render, showIdle: showIdle, clear: clearTerm, _refs: function () { return refs; } };
})(typeof window !== 'undefined' ? window : this);
