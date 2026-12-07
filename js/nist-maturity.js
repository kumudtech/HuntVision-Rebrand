/*
 * nist-maturity.js — the NIST Maturity Assessment export of the Hunt Planning tab.
 *
 * Global `NistMaturity`. Writes one .xlsx with two sheets:
 *   Executive Summary         the profile, the data sources and their versions, key figures (live formulas over the
 *                             assessment sheet, with their values at export cached), the maturity by NIST CSF function
 *                             (Govern, Identify, Protect, Detect, Respond, Recover) as a table of live formulas and a
 *                             native, editable Excel radar chart of the average Current and Target State, and notes
 *   NIST Maturity Assessment  every NIST SP 800-53 Rev 5 control and control enhancement of NIST's OSCAL catalogue (not
 *                             withdrawn), in catalogue order: ID, name, statement; the profile's ATT&CK mitigations
 *                             related to the control (as the workpaper's NIST 800-53 sheet relates them, through CTID's
 *                             mapping) with their implementation level, the profile techniques behind them, a Priority,
 *                             and the assessment columns: Current Controls, Current State (from the levels set on the
 *                             Hunt Planning tab), Target State, Observations (a formula) and Recommendations
 *
 * Current State of a control = the lowest implementation level among its related mitigations (weakest link): level 0
 * is "Not Implemented", levels 1..4 are "Tier 1".."Tier 4" (the NIST CSF implementation tiers: Partial, Risk-Informed,
 * Repeatable, Adaptive). A control no mitigation of the profile relates to is left blank, to assess.
 *
 * The CSF functions of a control come from NIST's CSF 1.1 to SP 800-53 Rev 5 mapping (assets/nist/csf-to-800-53r5.json,
 * built by tools/csf-mapping.py); an enhancement takes its base control's functions. The chart parts are added to the
 * package as ExcelJS writes it, with the hooks js/sar-review.js uses for its own chart.
 */
(function (global) {
  'use strict';

  const W = () => global.Workpaper.kit;
  const S = () => global.SecurityReview.kit;
  const SHEET = { summary: 'Executive Summary', assessment: 'NIST Maturity Assessment' };
  const LEVEL_NAMES = ['Not Implemented', 'Partial', 'Risk-Informed', 'Repeatable', 'Adaptive'];
  const NOT_IMPLEMENTED = 'Not Implemented';
  const tierName = n => (n ? 'Tier ' + n : NOT_IMPLEMENTED);
  const CURRENT_LIST = [0, 1, 2, 3, 4].map(tierName);
  const TARGET_LIST = [1, 2, 3, 4].map(tierName);
  const TARGET_DEFAULT = 'Tier 3';
  const OBS = { gap: 'Gap', partial: 'Partial Gap', none: 'No Gap' };
  const OBS_LIST = [OBS.gap, OBS.partial, OBS.none];
  const PRIORITY = { high: 'High', low: 'Low' };
  const NONE = '—';
  const MAX_CELL = 32000;
  const FUNCTIONS = [['GV', 'Govern'], ['ID', 'Identify'], ['PR', 'Protect'], ['DE', 'Detect'], ['RS', 'Respond'], ['RC', 'Recover']];
  const CSF_URL = 'https://csrc.nist.gov/files/pubs/sp/800/53/r5/upd1/final/docs/csf-pf-to-sp800-53r5-mappings.xlsx';
  const CATALOG_URL = 'https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json';

  const COLS = [
    { key: 'id', header: 'Control ID', width: 11 },
    { key: 'name', header: 'Control Name', width: 30, wrap: true },
    { key: 'description', header: 'Control Description', width: 70, wrap: true },
    { key: 'mitigations', header: 'MITRE ATT&CK Mitigations', width: 40, wrap: true },
    { key: 'techniques', header: 'MITRE ATT&CK Techniques', width: 44, wrap: true },
    { key: 'priority', header: 'Priority', width: 10, center: true },
    { key: 'current', header: 'Current Controls', width: 32, inputSoft: true, wrap: true },
    { key: 'state', header: 'Current State', width: 17, input: true },
    { key: 'target', header: 'Target State', width: 13, input: true },
    { key: 'observation', header: 'Observations', width: 14, input: true },
    { key: 'recommendations', header: 'Recommendations', width: 32, inputSoft: true, wrap: true },
    // hidden helpers for the Executive Summary's formulas
    { key: 'functions', header: 'CSF functions (helper)', helper: true },
    { key: 'currentN', header: 'Current State 0-4 (helper)', helper: true },
    { key: 'targetN', header: 'Target State 1-4 (helper)', helper: true },
  ];

  // the summary: columns A..H hold the text and tables, the chart sits over CHART_COLS beside the CSF table
  const SUMMARY_WIDTHS = [34, 13, 13, 13, 13, 13, 13, 26];
  const TEXT_COLS = SUMMARY_WIDTHS.length;
  const CHART_COLS = [10, 18];   // J..R (1-based, the end column exclusive)
  const CHART_HEIGHT = 300;      // points
  // the chart's two series take their names from the table headers E and F: "Current State (average)", "Target State (average)"
  const CSF_HEADERS = ['CSF function', 'Controls mapped', 'High-priority controls', 'Controls assessed', 'Current State (average)',
    'Target State (average)', 'Gap (target − current)', 'Note'];
  const SERIES = [
    { key: 'current', name: CSF_HEADERS[4], col: 'E', color: 'D03B3B' },
    { key: 'target', name: CSF_HEADERS[5], col: 'F', color: '1D4ED8' },
  ];

  // ---------- rows (no ExcelJS) ----------

  /** A list cell: every line, unless the text would pass Excel's cap; then whole lines while they fit, and more(n). */
  function listCell(lines, more) {
    const all = lines.join('\n');
    if (all.length <= MAX_CELL) return all;
    let used = 0, n = 0;
    while (n < lines.length && used + lines[n].length + 1 + more(n + 1).length <= MAX_CELL) used += lines[n++].length + 1;
    return [...lines.slice(0, n), more(n)].join('\n');
  }

  /** The level of a mitigation (0..4): ctx.levels, or 3 for one marked in place when an older caller sends no levels. */
  function levelOf(ctx, key) {
    const lv = ctx.levels && ctx.levels.mitigations;
    if (lv instanceof Map) { const n = Number(lv.get(key)); return n >= 1 && n <= 4 ? Math.floor(n) : 0; }
    return ctx.inPlace && ctx.inPlace.mitigations.has(key) ? 3 : 0;
  }

  /** CSF function codes of a control ('GV;PR'): its own, or its base control's for an enhancement. */
  function functionsOf(csf, c) {
    const index = csf && csf.controls;
    if (!index) return [];
    const list = index[c.id] || (c.base ? index[c.base] : null) || [];
    return FUNCTIONS.map(f => f[0]).filter(f => list.includes(f));
  }

  /**
   * One row per catalogue control and enhancement that is not withdrawn, in catalogue order. Each row carries what it
   * lists as IDs (mitIds with levels, techIds) and the rule inputs, for tests.
   */
  function assessmentRows(ctx, P) {
    const k = W();
    const names = Array.isArray(ctx.levelNames) && ctx.levelNames.length === 5 ? ctx.levelNames : LEVEL_NAMES;
    const controls = ctx.catalog && Array.isArray(ctx.catalog.controls) ? ctx.catalog.controls : [];
    const titles = new Map(controls.map(c => [c.id, c.title]));
    // the workpaper's NIST 800-53 sheet: the controls CTID maps to a profile technique (Enterprise ATT&CK)
    const nist = new Map();
    for (const x of P.nist) if (!nist.has(x.id)) nist.set(x.id, x);
    const rows = [];
    for (const c of controls) {
      if (c.withdrawn) continue;
      const x = nist.get(c.id);
      let mits = [], techs = [];
      if (x) {
        const D = x.D, r = D.result, m = r.model;
        const cc = D.nist.controls.get(x.id);
        const techIds = [...cc.techniques].filter(id => r.techniques.has(id));
        const pos = id => S().wpPos(P, 'mit', r.domain, id);
        // the workpaper's related mitigations (sar-review.js's rule): the profile's ATT&CK mitigations sharing a
        // profile technique with the control, with a Mitigations row; lowest level first (the weakest link, which sets
        // Current State, leads), then the most shared techniques, then the Mitigations sheet's order
        mits = [...cc.mitigations].map(([id, n]) => ({ id, n, o: m.byId.get(id), level: levelOf(ctx, r.domain + '|' + id) }))
          .filter(e => e.o && r.mitigations.has(e.id))
          .sort((a, b) => a.level - b.level || b.n - a.n || pos(a.id) - pos(b.id) || k.byAttackId(a.o, b.o));
        // the profile techniques the control mitigates that those mitigations address, by ATT&CK ID
        const listed = new Set(mits.map(e => e.id));
        techs = techIds.map(id => r.techniques.get(id)).filter(t => t.mitigations.some(id => listed.has(id))).map(t => t.tech).sort(k.byAttackId)
          .map(tech => {
            const parent = tech.isSubtechnique && tech.parent ? m.byId.get(tech.parent) : null;
            return { id: tech.attackId, text: k.clean(tech.attackId + ' ' + (parent ? parent.name + ': ' : '') + tech.name) };
          });
      }
      const mitLines = mits.map(e => k.clean(`${e.o.attackId} ${e.o.name} (${names[e.level]})`));
      const level = mits.length ? Math.min(...mits.map(e => e.level)) : null;
      const state = level == null ? null : tierName(level);
      const functions = functionsOf(ctx.csf, c);
      const name = c.base && titles.has(c.base) ? titles.get(c.base) + ' | ' + c.title : c.title;
      rows.push({
        id: c.id,
        name: k.clean(name),
        description: k.clean(c.statement || ''),
        mitigations: mits.length ? listCell(mitLines, n => `+${mits.length - n} more: too many for one Excel cell; the workpaper's Mitigations sheet lists them all`) : NONE,
        techniques: techs.length ? listCell(techs.map(t => t.text), n => `+${techs.length - n} more: too many for one Excel cell; the workpaper's NIST 800-53 sheet lists them all`) : NONE,
        priority: x ? PRIORITY.high : PRIORITY.low,
        current: null,
        state,
        target: TARGET_DEFAULT,
        observation: null,
        recommendations: null,
        functions: functions.join(';') || null,
        // rule inputs, for tests and the summary's cached values
        level, targetLevel: 3, functionList: functions, base: c.base || null,
        mitIds: mits.map(e => e.o.attackId), mitLevels: mits.map(e => e.level), techIds: techs.map(t => t.id),
      });
    }
    for (const row of rows) row.obs = observation(row.level, row.targetLevel);
    return rows;
  }

  /** The Observations rule: blank when Current State is blank, No Gap when current >= target, Gap when Not Implemented, else Partial Gap. */
  function observation(current, target) {
    if (current == null) return '';
    if (current === 0) return OBS.gap;
    if (target == null) return '';
    return current >= target ? OBS.none : OBS.partial;
  }

  /** Figures at export (the cached values of the summary's formulas). */
  function figures(rows) {
    const count = f => rows.filter(f).length;
    const fig = {
      listed: rows.length, high: count(r => r.priority === PRIORITY.high), low: count(r => r.priority === PRIORITY.low),
      state: Object.fromEntries(CURRENT_LIST.map(s => [s, count(r => r.state === s)])), blank: count(r => !r.state),
      obs: Object.fromEntries(OBS_LIST.map(o => [o, count(r => r.obs === o)])),
      functions: FUNCTIONS.map(([code, name]) => {
        const all = rows.filter(r => r.functionList.includes(code));
        const assessed = all.filter(r => r.level != null);
        const avg = xs => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : 0);
        const current = assessed.length ? avg(assessed.map(r => r.level)) : 0;
        const target = assessed.length ? avg(assessed.map(r => r.targetLevel)) : 0;
        return { code, name, mapped: all.length, high: all.filter(r => r.priority === PRIORITY.high).length, assessed: assessed.length,
          current, target, gap: target - current };
      }),
    };
    return fig;
  }

  // ---------- assessment sheet ----------

  function writeAssessment(ws, P, rows, L, notes) {
    const k = W();
    const col = key => L.letter(key);
    const out = rows.map(row => Object.assign({}, row, {
      observation: rn => ({ formula: `IF(${col('state')}${rn}="","",IF(${col('state')}${rn}="${NOT_IMPLEMENTED}","${OBS.gap}",IF(${col('targetN')}${rn}="","",`
        + `IF(${col('currentN')}${rn}>=${col('targetN')}${rn},"${OBS.none}","${OBS.partial}"))))`, result: row.obs }),
      currentN: rn => ({ formula: `IF(${col('state')}${rn}="${NOT_IMPLEMENTED}",0,IFERROR(VALUE(SUBSTITUTE(${col('state')}${rn},"Tier ","")),""))`,
        result: row.level == null ? '' : row.level }),
      targetN: rn => ({ formula: `IF(${col('target')}${rn}="${NOT_IMPLEMENTED}",0,IFERROR(VALUE(SUBSTITUTE(${col('target')}${rn},"Tier ","")),""))`,
        result: row.targetLevel }),
    }));
    k.writeTable(ws, L, out, { freezeCols: 2, emptyNote: notes.empty, fitToWidth: 1 });
    ws.getRow(1).height = 30;
    ws.pageSetup.paperSize = 8;   // A3 landscape: eleven columns, three of long text
    if (!rows.length) return;
    S().fitRows(ws, COLS, rows);
    const last = rows.length + 1;
    const list = (key, values, title, prompt) => ws.dataValidations.add(`${col(key)}2:${col(key)}${last}`, {
      type: 'list', allowBlank: true, formulae: [k.lit(values.join(','))], showInputMessage: true, promptTitle: title, prompt,
      showErrorMessage: true, errorStyle: 'stop', errorTitle: 'Choose from the list', error: `Use ${values.join(', ')}.`,
    });
    list('state', CURRENT_LIST, 'Current State', 'Pre-filled from the Hunt Planning tab: the lowest level of the related mitigations. '
      + 'Not Implemented, or the NIST CSF tier the control is at. Blank: to assess.');
    list('target', TARGET_LIST, 'Target State', 'The tier this control should reach (default Tier 3).');
    list('observation', OBS_LIST, 'Observations', 'A formula fills this from Current and Target State; choosing a value here replaces it.');
    const prio = k.priorities();
    const rule = (key, value, fill, ink, bold = true) => ws.addConditionalFormatting({ ref: `${col(key)}2:${col(key)}${last}`,
      rules: [{ type: 'cellIs', operator: 'equal', formulae: [k.lit(value)], priority: prio(), style: { fill: k.solid(fill), font: { color: { argb: ink }, bold } } }] });
    rule('priority', PRIORITY.high, k.C.critTint, k.C.critInk);
    rule('observation', OBS.gap, k.C.critTint, k.C.critInk);
    rule('observation', OBS.partial, k.C.warnTint, k.C.warnInk);
    rule('observation', OBS.none, k.C.goodTint, k.C.goodInk);
    rule('state', NOT_IMPLEMENTED, k.C.critTint, k.C.critInk);
    rule('state', 'Tier 1', 'FFFDE2C4', 'FF8A3B00');
    rule('state', 'Tier 2', k.C.warnTint, k.C.warnInk);
    rule('state', 'Tier 3', 'FFE6F4E6', k.C.goodInk);
    rule('state', 'Tier 4', k.C.goodTint, k.C.goodInk);
    // a High-priority row the rule leaves blank says why on the cell (a Low-priority one is blank by rule: the summary says so)
    rows.forEach((row, i) => {
      if (row.state || row.priority !== PRIORITY.high) return;
      ws.getCell(i + 2, L.cols.findIndex(c => c.key === 'state') + 1).note = 'Blank: CTID maps this control to techniques of the threat profile, but no ATT&CK '
        + 'mitigation of the profile addresses them, so no level from the Hunt Planning tab applies. Assess it and choose a state.';
    });
  }

  // ---------- summary sheet ----------

  function writeSummary(ws, ctx, P, rows, L, fig, notes) {
    const k = W();
    const ref = key => `${k.quoteSheet(SHEET.assessment)}!$${L.letter(key)}$2:$${L.letter(key)}$${L.last}`;
    const live = rows.length > 0;   // with no rows the figures are plain zeros (a formula over the note row would count it)
    const F = (formula, result) => (live ? { formula, result } : result);
    SUMMARY_WIDTHS.forEach((w, i) => { ws.getColumn(i + 1).width = w; });
    ws.getColumn(TEXT_COLS + 1).width = 2;
    for (let c = CHART_COLS[0]; c < CHART_COLS[1]; c++) ws.getColumn(c).width = 11;
    const perLine = Math.floor(SUMMARY_WIDTHS.reduce((a, b) => a + b, 0) * 1.15);
    const center = { horizontal: 'center', vertical: 'top' };
    let row = 1;
    const put = (r, c, v, style) => k.put(ws, r, c, v, style);
    const para = (text, f = {}) => {
      const t = k.clean(text);
      ws.mergeCells(row, 1, row, TEXT_COLS);
      put(row, 1, t, { font: k.font(f), alignment: { wrapText: true, vertical: 'top' } });
      ws.getRow(row).height = 13 * k.wrapLines(t, perLine) + 4;
      row++;
    };
    const band = title => {
      for (let c = 1; c <= TEXT_COLS; c++) {
        put(row, c, c === 1 ? title : null, { fill: k.solid(k.C.band), font: k.font({ bold: true, size: 12, color: { argb: k.C.white } }), alignment: { vertical: 'middle' } });
      }
      ws.getRow(row).height = 22;
      row++;
    };
    const headerRow = labels => {
      labels.forEach((l, i) => put(row, i + 1, l, { font: k.font({ bold: true }), fill: k.solid(k.C.subband),
        alignment: { vertical: 'middle', wrapText: true, horizontal: i ? 'center' : undefined }, border: { bottom: k.thin(k.C.border) } }));
      ws.getRow(row).height = 44;
      row++;
    };
    const kv = (label, value, note, fmt = '#,##0') => {
      put(row, 1, label, { font: k.font({ bold: true }), alignment: { vertical: 'top', wrapText: true } });
      put(row, 2, value, Object.assign({ font: k.font({ bold: true }), numFmt: fmt, alignment: center }, value && value.formula ? { fill: k.solid(k.C.live) } : {}));
      if (note) {
        const t = k.clean(note);
        ws.mergeCells(row, 3, row, TEXT_COLS);
        put(row, 3, t, { font: k.font({ color: { argb: k.C.muted } }), alignment: { wrapText: true, vertical: 'top' } });
        const lines = Math.max(k.wrapLines(t, Math.floor(SUMMARY_WIDTHS.slice(2).reduce((a, b) => a + b, 0) * 1.15)), k.wrapLines(label, 38));
        ws.getRow(row).height = Math.max(15, 13 * lines + 4);
      } else ws.getRow(row).height = Math.max(15, 13 * k.wrapLines(label, 38) + 4);
      row++;
    };
    const source = (label, text) => {
      put(row, 1, label, { font: k.font({ bold: true }), alignment: { vertical: 'top', wrapText: true } });
      const t = k.clean(text);
      ws.mergeCells(row, 2, row, TEXT_COLS);
      put(row, 2, t, { font: k.font(), alignment: { wrapText: true, vertical: 'top' } });
      ws.getRow(row).height = Math.max(15, 13 * Math.max(k.wrapLines(t, Math.floor(SUMMARY_WIDTHS.slice(1).reduce((a, b) => a + b, 0) * 1.15)), k.wrapLines(label, 38)) + 4);
      row++;
    };

    // title block
    put(row, 1, 'NIST SP 800-53 Rev 5 maturity assessment', { font: k.font({ size: 18, bold: true }) });
    ws.getRow(row).height = 28;
    row++;
    const profile = k.clean('Threat profile: ' + k.profileNames(ctx));
    ws.mergeCells(row, 1, row, TEXT_COLS);
    put(row, 1, profile, { font: k.font({ size: 12, bold: true }), alignment: { wrapText: true, vertical: 'top' } });
    ws.getRow(row).height = 17 * k.wrapLines(profile, 120) + 2;
    row++;
    const when = P.generated.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
    put(row, 1, k.clean(`Generated ${when} with HuntVision · ` + (P.domains.map(D => `${D.title} v${D.version}`).join(' · ') || 'no ATT&CK data')),
      { font: k.font({ color: { argb: k.C.muted } }) });
    row += 2;

    band('How to use this assessment');
    para(`The ${SHEET.assessment} sheet lists every NIST SP 800-53 Rev 5 control and control enhancement (withdrawn ones left out), in the catalogue's order. `
      + 'Columns D and E give the threat profile\'s ATT&CK mitigations related to each control, with the implementation level set on the Hunt Planning tab, and the profile '
      + 'techniques behind them; Priority (F) is High when CTID maps the control to at least one technique of the profile. Record what is in place in Current Controls (G), '
      + 'review the Current State (H, pre-filled from the levels), set the Target State (I, Tier 3 by default) and write Recommendations (K). Observations (J) is a formula '
      + 'over H and I; choosing a value from its list replaces the formula. The figures marked (live) below and the CSF table and chart are formulas over that sheet, so they '
      + `follow your edits. Hidden helper columns ${L.letter('functions')}–${L.letter('targetN')} on that sheet hold each control's CSF function codes and its Current and Target `
      + 'State as numbers (Not Implemented = 0, Tier n = n) for these formulas: keep them when you sort or filter.');
    row++;

    band('Data sources');
    const cat = ctx.catalog && ctx.catalog.meta;
    source('NIST SP 800-53 Rev 5 control catalogue', cat
      ? `${cat.title}: version ${cat.version}, last modified ${String(cat.lastModified || '').slice(0, 10)} (OSCAL ${cat.oscalVersion}), pulled ${new Date(cat.pulledAt).toLocaleDateString(undefined, { dateStyle: 'medium' })} from NIST's OSCAL content (${CATALOG_URL}).`
      : notes.catalog);
    source('CTID NIST SP 800-53 Rev 5 mapping', P.mappings.nist
      ? `Center for Threat-Informed Defense Mappings Explorer, ${P.mappings.nist.label || k.versionLabel(P, 'nist')}, pulled ${new Date(P.mappings.nist.pulledAt).toLocaleDateString(undefined, { dateStyle: 'medium' })}.`
        + (notes.mapping ? ' ' + notes.mapping : '')
      : notes.mapping);
    source('ATT&CK', P.domains.length ? P.domains.map(D => `${D.title} v${D.version}`).join('; ') + '.' : 'No ATT&CK data in the profile.');
    source('NIST CSF mapping', ctx.csf
      ? `${ctx.csf.title} (NIST CSF ${ctx.csf.csfVersion}), published by NIST with SP 800-53 Rev 5 Update 1: ${ctx.csf.source && ctx.csf.source.url ? ctx.csf.source.url : CSF_URL} (sheet "${(ctx.csf.source && ctx.csf.source.sheet) || 'CSF to SP 800-53r5'}"), shipped with HuntVision as assets/nist/csf-to-800-53r5.json.`
      : notes.csf);
    row++;

    band('Key figures');
    kv('Controls and enhancements listed', F(`COUNTA(${ref('id')})`, fig.listed), cat ? `Every control and enhancement of the catalogue that is not withdrawn (${cat.counts ? cat.counts.withdrawn + ' withdrawn are left out' : 'withdrawn ones left out'}).` : notes.catalog);
    kv('Priority: High', F(`COUNTIF(${ref('priority')},"${PRIORITY.high}")`, fig.high), 'CTID maps the control to at least one technique of the threat profile.');
    kv('Priority: Low', F(`COUNTIF(${ref('priority')},"${PRIORITY.low}")`, fig.low), 'No technique of the profile maps to the control: assess it manually.');
    for (const s of CURRENT_LIST) kv(`Current State: ${s} (live)`, F(`COUNTIF(${ref('state')},"${s}")`, fig.state[s]));
    kv('Current State: blank, to assess (live)', F(`COUNTBLANK(${ref('state')})`, fig.blank), 'No related mitigation gives a level: Low-priority controls, and High-priority ones whose techniques have no ATT&CK mitigation in the profile.');
    for (const o of OBS_LIST) kv(`Observations: ${o} (live)`, F(`COUNTIF(${ref('observation')},"${o}")`, fig.obs[o]));
    const ent = P.domains.filter(D => D.domain === 'enterprise-attack');
    const scoped = ent.reduce((n, D) => n + D.total, 0);
    kv('Profile techniques in scope', scoped, ent.length ? `Enterprise ATT&CK techniques of the threat profile (CTID maps NIST SP 800-53 to Enterprise ATT&CK only); ${new Set(rows.flatMap(r => r.techIds)).size} of them are listed against a control.`
      : 'The threat profile has no Enterprise ATT&CK techniques, and CTID maps NIST SP 800-53 to Enterprise ATT&CK only.');
    kv('ATT&CK mitigations mapped', new Set(rows.flatMap(r => r.mitIds)).size, 'Distinct ATT&CK mitigations of the profile listed against at least one control.');
    row++;

    // maturity by CSF function: live formulas, and the radar chart beside them, on a page of their own with the notes
    ws.getRow(row - 1).addPageBreak(1, 16384);   // as the workpaper does (ExcelJS's default max is out of range)
    band('Maturity by CSF function');
    para('Per NIST CSF function: the controls mapped to it (an enhancement counts with its base control), how many are High priority and how many are assessed (Current State '
      + 'not blank), and over the assessed controls the average Current State (Not Implemented = 0, Tier n = n), the average Target State and the gap between them. '
      + 'A function with no assessed control plots at 0 on the chart; the Note column says so.');
    const head = row;
    headerRow(CSF_HEADERS);
    const first = row;
    for (const f of fig.functions) {
      const r = row;
      const crit = `${ref('functions')},"*${f.code}*"`;
      const why = !f.mapped ? 'No control of the assessment maps to this function.' : !f.assessed ? 'No control assessed: Current and Target State plotted at 0.' : '';
      put(r, 1, `${f.name} (${f.code})`, { font: k.font({ bold: true }), alignment: { vertical: 'top' } });
      const num = (c, v, fmt) => put(r, c, v, Object.assign({ font: k.font(), numFmt: fmt, alignment: center }, live ? { fill: k.solid(k.C.live) } : {}));
      num(2, F(`COUNTIF(${crit})`, f.mapped), '#,##0');
      num(3, F(`COUNTIFS(${crit},${ref('priority')},"${PRIORITY.high}")`, f.high), '#,##0');
      num(4, F(`COUNTIFS(${crit},${ref('currentN')},">=0")`, f.assessed), '#,##0');
      num(5, F(`IF(D${r}=0,0,AVERAGEIFS(${ref('currentN')},${crit},${ref('currentN')},">=0"))`, f.current), '0.0');
      num(6, F(`IF(D${r}=0,0,IFERROR(AVERAGEIFS(${ref('targetN')},${crit},${ref('currentN')},">=0",${ref('targetN')},">=1"),0))`, f.target), '0.0');
      num(7, F(`F${r}-E${r}`, f.gap), '0.0');
      put(r, 8, F(`IF(B${r}=0,"No control of the assessment maps to this function.",IF(D${r}=0,"No control assessed: Current and Target State plotted at 0.",""))`, why),
        { font: k.font({ italic: true, color: { argb: k.C.muted } }), alignment: { vertical: 'top', wrapText: true } });
      ws.getRow(r).height = 28;
      row++;
    }
    const last = row - 1;
    let h = 0;
    for (let r = head; r <= last; r++) h += ws.getRow(r).height || 15;
    if (h < CHART_HEIGHT) { ws.getRow(row).height = CHART_HEIGHT - h; row++; }
    const chart = { first, last, top: head, bottom: row, title: 'NIST CSF maturity: average Current and Target State by function',
      names: fig.functions.map(f => `${f.name} (${f.code})`), series: SERIES.map(s => ({ ...s, values: fig.functions.map(f => f[s.key]) })) };
    row++;

    band('Notes');
    const levels = (Array.isArray(ctx.levelNames) && ctx.levelNames.length === 5 ? ctx.levelNames : LEVEL_NAMES);
    para('Current State: the lowest implementation level among the control\'s related ATT&CK mitigations (column D), the weakest link. Level 0, '
      + `${levels[0]}, gives "${NOT_IMPLEMENTED}"; levels 1 to 4 give Tier 1 to Tier 4. A control with no related mitigation is left blank, to assess.`);
    para(`Implementation levels: the Hunt Planning tab's Mitigations and Detections tabs set each item on a five-step slider: 0 ${levels[0]}, 1 ${levels[1]} (Tier 1), `
      + `2 ${levels[2]} (Tier 2), 3 ${levels[3]} (Tier 3), 4 ${levels[4]} (Tier 4), the NIST CSF implementation tiers plus "${NOT_IMPLEMENTED}". A mitigation counts as in place `
      + `(a detection as deployed) for every other feature of HuntVision at level 1 (${levels[1]}) or above. The Current State list adds "${NOT_IMPLEMENTED}" before Tier 1–Tier 4 for that step.`);
    para(`Observations: blank when Current State is blank; "${OBS.none}" when the current tier is at or above the target; "${OBS.gap}" when Current State is ${NOT_IMPLEMENTED}; `
      + `otherwise "${OBS.partial}". Target State is ${TARGET_DEFAULT} on every row by default.`);
    para('Related mitigations (column D) are related as in the workpaper\'s NIST 800-53 sheet: the profile\'s ATT&CK mitigations that address a profile technique the control '
      + 'mitigates according to CTID\'s mapping, listed lowest level first (so the first line gives the Current State), then by the number of such techniques, then in the workpaper\'s Mitigations sheet order. Column E lists '
      + 'those techniques, by ATT&CK ID.');
    para('Priority: High when CTID maps the control to at least one technique of the threat profile (Enterprise ATT&CK); Low otherwise. Low-priority controls have no related '
      + 'mitigation and are assessed manually.');
    para('CSF functions: from NIST\'s mapping of the Cybersecurity Framework 1.1 to SP 800-53 Rev 5, which maps base controls (an enhancement takes its base control\'s '
      + 'functions). CSF 1.1 has no Govern function: CSF 2.0 created Govern from the 1.1 categories ID.BE (Business Environment), ID.GV (Governance), ID.RM (Risk Management '
      + 'Strategy) and ID.SC (Supply Chain Risk Management), so subcategories in those four count as Govern and the other Identify categories stay Identify. Where NIST wrote '
      + '"-1 controls from all security control families" (or "all -1 controls"), every XX-1 control is meant. A control can belong to several functions; a control in no '
      + 'subcategory has no function and is left out of the CSF table and chart.');
    for (const n of [notes.catalog, notes.mapping, notes.csf].filter(Boolean)) para(n, { color: { argb: k.C.critInk } });
    row++;

    band('Sources and licences');
    para('NIST SP 800-53 Rev 5 (Security and Privacy Controls for Information Systems and Organizations), its OSCAL catalogue (https://github.com/usnistgov/oscal-content) and the '
      + `CSF to SP 800-53 Rev 5 mapping (${CSF_URL}) are publications of the National Institute of Standards and Technology, works of the US government.`);
    para('Control mappings from the Center for Threat-Informed Defense\'s Mappings Explorer (https://ctid.mitre.org/mappings/), © The MITRE Corporation, Apache License 2.0. '
      + 'MITRE ATT&CK® © The MITRE Corporation, used under the ATT&CK Terms of Use.');

    ws.views = [{ state: 'normal', activeCell: 'A1', showGridLines: false }];
    ws.pageSetup = { orientation: 'landscape', paperSize: 9, fitToPage: true, fitToWidth: 1, fitToHeight: 0,
      printArea: `A$1:${k.colLetter(CHART_COLS[1] - 1)}$${row}`, margins: { left: 0.4, right: 0.4, top: 0.5, bottom: 0.6, header: 0.3, footer: 0.3 } };
    return chart;
  }

  /** Why parts of the export are empty, and what to pull ('' when nothing is missing). */
  function emptyNotes(ctx, P, rows) {
    const k = W();
    const catalog = ctx.catalog && ctx.catalog.controls && ctx.catalog.controls.length ? ''
      : 'The NIST SP 800-53 Rev 5 control catalogue (NIST OSCAL) is not pulled' + (ctx.catalogError ? ` (${k.clean(ctx.catalogError)})` : '')
        + ', so the assessment lists no controls. Pull it on HuntVision\'s Threat Library page (Control catalogue, NIST), then export again.';
    let mapping = '';
    if (!k.mappedDomains(P, 'nist').length) {
      mapping = 'The threat profile has no Enterprise ATT&CK techniques, and CTID maps NIST SP 800-53 to Enterprise ATT&CK only: every control is Low priority with no related '
        + 'mitigation, and Current State is blank. Add Enterprise ATT&CK groups, software or campaigns to the threat profile, then export again.';
    } else if (!P.mappings.nist || !P.domains.some(D => D.nist)) {
      mapping = (P.mappings.nist ? String(P.mappingNotes.nist || '') : 'The CTID NIST SP 800-53 Rev 5 mapping is not pulled.')
        + ' Without it every control is Low priority with no related mitigation, and Current State is blank. Pull the control and vulnerability mappings (CTID) on HuntVision\'s Threat Library page, then export again.';
    } else if (!P.nist.length) mapping = String(P.mappingNotes.nist || '') + ' Every control is Low priority.';
    const csf = ctx.csf && ctx.csf.controls ? '' : 'The NIST CSF to SP 800-53 Rev 5 mapping that ships with HuntVision (assets/nist/csf-to-800-53r5.json) could not be read'
      + (ctx.csfError ? ` (${k.clean(ctx.csfError)})` : '') + ', so no control has a CSF function and the CSF table and chart are empty.';
    return { catalog, mapping, csf, empty: catalog, rows: rows.length };
  }

  // ---------- the chart parts ----------

  /** A radar chart of the CSF table's two average columns, in ECMA-376 element order, with cached values. */
  function chartXml(ch) {
    const k = W(), s = S();
    const sheet = k.quoteSheet(SHEET.summary);
    const ref = col => `${sheet}!$${col}$${ch.first}:$${col}$${ch.last}`;
    const n = ch.names.length;
    const solid = hex => `<a:solidFill><a:srgbClr val="${hex}"/></a:solidFill>`;
    const line = (hex, w = 9525) => `<a:ln w="${w}">${solid(hex)}</a:ln>`;
    const txPr = (sz, hex, b = 0) => `<c:txPr><a:bodyPr/><a:lstStyle/><a:p><a:pPr><a:defRPr sz="${sz}" b="${b}">${solid(hex)}<a:latin typeface="Calibri"/></a:defRPr></a:pPr><a:endParaRPr lang="en-US"/></a:p></c:txPr>`;
    const cat = `<c:cat><c:strRef><c:f>${s.xmlEsc(ref('A'))}</c:f><c:strCache><c:ptCount val="${n}"/>`
      + ch.names.map((x, i) => `<c:pt idx="${i}"><c:v>${s.xmlEsc(x)}</c:v></c:pt>`).join('') + '</c:strCache></c:strRef></c:cat>';
    const ser = (x, i) => '<c:ser>'
      + `<c:idx val="${i}"/><c:order val="${i}"/>`
      + `<c:tx><c:strRef><c:f>${s.xmlEsc(`${sheet}!$${x.col}$${ch.first - 1}`)}</c:f><c:strCache><c:ptCount val="1"/><c:pt idx="0"><c:v>${s.xmlEsc(x.name)}</c:v></c:pt></c:strCache></c:strRef></c:tx>`
      + `<c:spPr><a:ln w="28575" cap="rnd">${solid(x.color)}${i ? '<a:prstDash val="dash"/>' : ''}<a:round/></a:ln></c:spPr>`
      + `<c:marker><c:symbol val="circle"/><c:size val="7"/><c:spPr>${solid(x.color)}${line('FFFFFF')}</c:spPr></c:marker>`
      + cat
      + `<c:val><c:numRef><c:f>${s.xmlEsc(ref(x.col))}</c:f><c:numCache><c:formatCode>0.0</c:formatCode><c:ptCount val="${n}"/>`
      + x.values.map((v, j) => `<c:pt idx="${j}"><c:v>${v}</c:v></c:pt>`).join('') + '</c:numCache></c:numRef></c:val>'
      + '</c:ser>';
    return s.XML_HEAD
      + `<c:chartSpace xmlns:c="${s.NS.c}" xmlns:a="${s.NS.a}" xmlns:r="${s.NS.r}">`
      + '<c:date1904 val="0"/><c:lang val="en-US"/><c:roundedCorners val="0"/>'
      + '<c:chart>'
      + `<c:title><c:tx><c:rich><a:bodyPr/><a:lstStyle/><a:p><a:pPr><a:defRPr sz="1200" b="1"/></a:pPr><a:r><a:rPr lang="en-US" sz="1200" b="1">${solid('111827')}<a:latin typeface="Calibri"/></a:rPr>`
      + `<a:t>${s.xmlEsc(ch.title)}</a:t></a:r></a:p></c:rich></c:tx><c:overlay val="0"/></c:title>`
      + '<c:autoTitleDeleted val="0"/>'
      + '<c:plotArea><c:layout><c:manualLayout><c:layoutTarget val="inner"/><c:xMode val="edge"/><c:yMode val="edge"/>'
      + '<c:x val="0.2"/><c:y val="0.19"/><c:w val="0.6"/><c:h val="0.62"/></c:manualLayout></c:layout>'
      + '<c:radarChart><c:radarStyle val="marker"/><c:varyColors val="0"/>'
      + ch.series.map(ser).join('')
      + '<c:axId val="520001"/><c:axId val="520002"/>'
      + '</c:radarChart>'
      + '<c:catAx><c:axId val="520001"/><c:scaling><c:orientation val="minMax"/></c:scaling><c:delete val="0"/><c:axPos val="b"/>'
      + `<c:majorGridlines><c:spPr>${line('D1D5DB')}</c:spPr></c:majorGridlines>`
      + '<c:numFmt formatCode="General" sourceLinked="1"/><c:majorTickMark val="none"/><c:minorTickMark val="none"/><c:tickLblPos val="nextTo"/>'
      + `<c:spPr>${line('D1D5DB')}</c:spPr>${txPr(900, '111827', 1)}`
      + '<c:crossAx val="520002"/><c:crosses val="autoZero"/><c:auto val="1"/><c:lblAlgn val="ctr"/><c:lblOffset val="100"/><c:noMultiLvlLbl val="0"/></c:catAx>'
      + '<c:valAx><c:axId val="520002"/><c:scaling><c:orientation val="minMax"/><c:max val="4"/><c:min val="0"/></c:scaling><c:delete val="0"/><c:axPos val="l"/>'
      + `<c:majorGridlines><c:spPr>${line('9CA3AF')}</c:spPr></c:majorGridlines>`
      + '<c:numFmt formatCode="0" sourceLinked="0"/><c:majorTickMark val="cross"/><c:minorTickMark val="none"/><c:tickLblPos val="nextTo"/>'
      + `<c:spPr>${line('D1D5DB')}</c:spPr>${txPr(800, '6B7280')}`
      + '<c:crossAx val="520001"/><c:crosses val="autoZero"/><c:crossBetween val="between"/><c:majorUnit val="1"/></c:valAx>'
      + '</c:plotArea>'
      + `<c:legend><c:legendPos val="b"/><c:overlay val="0"/>${txPr(900, '111827')}</c:legend>`
      + '<c:plotVisOnly val="1"/><c:dispBlanksAs val="gap"/>'
      + '</c:chart>'
      + `<c:spPr>${solid('FFFFFF')}<a:ln><a:noFill/></a:ln></c:spPr>`
      + txPr(900, '111827')
      + '</c:chartSpace>';
  }

  /** The drawing that places the chart over CHART_COLS beside the CSF table, from its header row down. */
  function drawingXml(ch, chartRelId) {
    const s = S();
    return s.XML_HEAD
      + `<xdr:wsDr xmlns:xdr="${s.NS.xdr}" xmlns:a="${s.NS.a}">`
      + '<xdr:twoCellAnchor editAs="oneCell">'
      + `<xdr:from><xdr:col>${CHART_COLS[0] - 1}</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>${ch.top - 1}</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:from>`
      + `<xdr:to><xdr:col>${CHART_COLS[1] - 1}</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>${ch.bottom - 1}</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:to>`
      + '<xdr:graphicFrame macro="">'
      + `<xdr:nvGraphicFramePr><xdr:cNvPr id="2" name="NIST CSF maturity chart" descr="${s.xmlEsc(ch.title + ': radar chart of the CSF table beside it')}"/><xdr:cNvGraphicFramePr/></xdr:nvGraphicFramePr>`
      + '<xdr:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/></xdr:xfrm>'
      + `<a:graphic><a:graphicData uri="${s.NS.c}"><c:chart xmlns:c="${s.NS.c}" xmlns:r="${s.NS.r}" r:id="${chartRelId}"/></a:graphicData></a:graphic>`
      + '</xdr:graphicFrame><xdr:clientData/></xdr:twoCellAnchor>'
      + '</xdr:wsDr>';
  }

  // ---------- workbook ----------

  function build(ExcelJS, ctx) {
    const k = W(), s = S();
    const P = k.prepare(ctx);
    const rows = assessmentRows(ctx, P);
    const fig = figures(rows);
    const notes = emptyNotes(ctx, P, rows);
    const wb = new ExcelJS.Workbook();
    wb.creator = 'HuntVision';
    wb.lastModifiedBy = 'HuntVision';
    wb.created = P.generated;
    wb.modified = P.generated;
    wb.title = 'NIST Maturity Assessment';
    wb.subject = k.clean('Threat profile: ' + k.profileNames(ctx));

    const summary = wb.addWorksheet(SHEET.summary, { properties: { tabColor: { argb: k.C.header } } });
    const sheet = wb.addWorksheet(SHEET.assessment, { properties: { tabColor: { argb: k.C.inputTab } } });
    const L = k.layout(SHEET.assessment, COLS, rows.length);
    const chart = writeSummary(summary, ctx, P, rows, L, fig, notes);
    writeAssessment(sheet, P, rows, L, notes);

    const stamp = k.profileNames(ctx) + ' · generated ' + P.generated.toLocaleDateString(undefined, { dateStyle: 'medium' });
    for (const ws of wb.worksheets) k.footer(ws, stamp);

    // LibreOffice imports an autoFilter only with the sheet-local, hidden _xlnm._FilterDatabase name (see workpaper.js)
    const filterName = `<definedName name="_xlnm._FilterDatabase" localSheetId="${wb.worksheets.indexOf(sheet)}" hidden="1">`
      + s.xmlEsc(`${k.quoteSheet(sheet.name)}!$A$1:$${k.colLetter(L.cols.length)}$${L.last}`).replace(/&quot;/g, '"') + '</definedName>';
    const patches = new Map([['xl/workbook.xml', xml => (xml.includes('</definedNames>')
      ? xml.replace('</definedNames>', () => filterName + '</definedNames>')
      : xml.replace('<calcPr', () => '<definedNames>' + filterName + '</definedNames><calcPr'))]]);
    const extra = [], rels = new Map();
    const sheetPart = `xl/worksheets/sheet${summary.id}.xml`, sheetRels = `xl/worksheets/_rels/sheet${summary.id}.xml.rels`;
    const drawingRel = 'rIdNmaDrawing1', chartRel = 'rId1';
    patches.set(sheetPart, xml => s.addDrawingElement(xml, drawingRel));
    const relList = [[drawingRel, s.NS.relDrawing, '../drawings/drawing1.xml']];
    rels.set(sheetRels, relList);
    patches.set(sheetRels, xml => xml.replace('</Relationships>', () => relList.map(([id, type, target]) => `<Relationship Id="${id}" Type="${type}" Target="${target}"/>`).join('') + '</Relationships>'));
    patches.set('[Content_Types].xml', xml => xml.replace('</Types>', () => `<Override PartName="/xl/drawings/drawing1.xml" ContentType="${s.NS.ctDrawing}"/>`
      + `<Override PartName="/xl/charts/chart1.xml" ContentType="${s.NS.ctChart}"/></Types>`));
    extra.push(['xl/drawings/drawing1.xml', drawingXml(chart, chartRel)]);
    extra.push(['xl/drawings/_rels/drawing1.xml.rels', s.relsXml([[chartRel, s.NS.relChart, '../charts/chart1.xml']])]);
    extra.push(['xl/charts/chart1.xml', chartXml(chart)]);
    s.hookWriter(wb, patches, extra, rels);
    return { wb, P, rows, chart, figures: fig, notes };
  }

  /** Builds the workbook and returns { blob, name, rows, chart, figures, notes }. */
  async function create(ctx) {
    if (!ctx.results || !ctx.results.length) throw new Error('Build a threat profile first.');
    const k = W();
    const ExcelJS = await k.loadExcelJS();
    const c = Object.assign({}, ctx, { generatedAt: ctx.generatedAt || new Date() });
    const { wb, rows, chart, figures: fig, notes } = build(ExcelJS, c);
    const buf = await wb.xlsx.writeBuffer();
    return { blob: new Blob([buf], { type: k.XLSX_MIME }), name: k.fileName(c, c.generatedAt, 'nist-maturity-assessment'), rows, chart, figures: fig, notes };
  }

  async function download(ctx) {
    const { blob, name } = await create(ctx);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    return name;
  }

  global.NistMaturity = { create, download, build, assessmentRows, observation, SHEET, COLS, CURRENT_LIST, TARGET_LIST, OBS_LIST, TARGET_DEFAULT, FUNCTIONS };
})(window);
