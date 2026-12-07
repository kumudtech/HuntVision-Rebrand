/*
 * sar-review.js — the Security Architecture Review export of the Hunt Planning tab.
 *
 * Global `SecurityReview`. Writes one .xlsx with two sheets:
 *   Summary                       the workpaper's Executive Summary (written by Workpaper's own code from the same
 *                                 data, so every figure matches), its figures as values at export, plus the War
 *                                 Room tab's spider chart: a data table and a native, editable Excel radar chart
 *   Security Architecture Review  one row per NIST SP 800-53 Rev 5 control the workpaper's NIST 800-53 sheet lists
 *                                 (CTID's mapping, Enterprise ATT&CK), with its description, the profile's ATT&CK
 *                                 mitigations and detection strategies for the techniques it mitigates, the CISA KEV
 *                                 CVEs CTID maps to those techniques, a Control Status from the mitigations marked in
 *                                 place, and blank Current Controls and Recommendations columns to complete. Every related
 *                                 mitigation and detection strategy is listed in full, in place or deployed first
 *
 * ExcelJS cannot write charts: the chart parts (xl/charts/chart1.xml, xl/drawings/drawing1.xml and their
 * relationships, the sheet's <drawing> element and the content types) are added to the package as ExcelJS writes it,
 * the way workpaper.js adds the parts ExcelJS leaves out.
 */
(function (global) {
  'use strict';

  const W = () => global.Workpaper.kit;
  const SHEET = { summary: 'Summary', review: 'Security Architecture Review' };
  const STATUS = { all: 'Implemented', some: 'Partially Implemented', none: 'Not Implemented' };
  const STATUS_LIST = [STATUS.all, STATUS.some, STATUS.none];
  const CVE_CAP = 10;          // CVEs listed per control before '+N more'
  const NONE = '—';            // a cell with nothing to list
  // Rows get explicit heights of LINE_PT a wrapped line (estimated at CHARS_PER_UNIT characters a unit of column width,
  // so the estimate errs tall): LibreOffice's own fit of wrapped 10pt rows comes out about a tenth short and would cut
  // the last lines off. Excel caps a row at 409 points; a longer cell still holds its full text.
  const CHARS_PER_UNIT = 1.1;
  const LINE_PT = 12.75;
  const CHART_HEIGHT = 300;    // points: the chart sits beside its table (no shorter), a block the summary keeps on one page
  const CHART_COLS = [10, 49];   // columns J..AW (1-based), the summary's bar columns
  const LEVEL_COLOR = { 1: 'D03B3B', 2: 'FAB219', 3: '0CA30C' };   // the page's dot colours: no coverage, partial, both

  const REVIEW_COLS = [
    { key: 'sn', header: 'S/N', width: 6, fmt: '0', center: true },
    { key: 'control', header: 'Security Control', width: 26, wrap: true },
    { key: 'description', header: 'Control Description', width: 72, wrap: true },
    { key: 'mitigations', header: 'Relevant Mitigations', width: 38, wrap: true },
    { key: 'detections', header: 'Relevant Detections', width: 50, wrap: true },
    { key: 'cves', header: 'Relevant CVEs Mitigated', width: 44, wrap: true },
    { key: 'status', header: 'Control Status', width: 19, input: true },
    { key: 'current', header: 'Current Controls', width: 36, inputSoft: true, wrap: true },
    { key: 'recommendations', header: 'Recommendations', width: 36, inputSoft: true, wrap: true },
  ];
  const xmlEsc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  /** 'CVE-2024-3400' -> [2024, 3400], for newest first. */
  const cveParts = id => { const m = /^CVE-(\d{4})-(\d+)$/i.exec(id) || []; return [Number(m[1]) || 0, Number(m[2]) || 0]; };
  const newestFirst = (a, b) => { const [ya, na] = cveParts(a), [yb, nb] = cveParts(b); return yb - ya || nb - na || (a < b ? 1 : a > b ? -1 : 0); };

  // ---------- row heights ----------

  const perLine = (key, cols = REVIEW_COLS) => Math.floor(cols.find(c => c.key === key).width * CHARS_PER_UNIT);
  /** Wrapped lines of a cell's text (each paragraph wraps on its own). */
  const cellLines = (text, per) => String(text).split('\n').reduce((n, ln) => n + W().wrapLines(ln, per), 0);

  /** Sets each table row's height to its tallest wrapped cell (estimated, so it errs tall), within Excel's 409pt. */
  function fitRows(ws, cols, rows) {
    const wraps = cols.filter(c => c.wrap);
    rows.forEach((row, i) => {
      const lines = Math.max(1, ...wraps.map(c => (row[c.key] == null || row[c.key] === '' ? 1 : cellLines(row[c.key], perLine(c.key, cols)))));
      ws.getRow(i + 2).height = Math.min(409, Math.ceil(lines * LINE_PT + 4));
    });
  }

  // ---------- the review rows (no ExcelJS) ----------

  const positions = new WeakMap();
  /** A control's position on the workpaper's Mitigations ('mit') or Detections ('det') sheet: in place first, then priority. */
  function wpPos(P, kind, domain, id) {
    if (!positions.has(P)) {
      const index = list => new Map(list.map((x, i) => [x.D.result.domain + '|' + x.e.obj.id, i]));
      positions.set(P, { mit: index(P.mitigations), det: index(P.detections) });
    }
    const at = positions.get(P)[kind].get(domain + '|' + id);
    return at === undefined ? Infinity : at;
  }

  /**
   * One row per control of P.nist (the workpaper's NIST 800-53 sheet, same order). Each row carries the IDs it lists
   * (mitIds, detIds, cveIds), the mitigations marked in place (mitOnIds) and the status rule's inputs, for tests.
   */
  function reviewRows(ctx, P) {
    const k = W();
    const rows = [];
    const details = ctx.nistDetails instanceof Map ? ctx.nistDetails : null;
    const noDetails = !details || !details.size;
    const kevMeta = P.mappings.kev;
    for (const x of P.nist) {
      const D = x.D, r = D.result, m = r.model;
      const c = D.nist.controls.get(x.id);
      if (!c) continue;
      const mitOn = id => ctx.inPlace.mitigations.has(r.domain + '|' + id);
      const detOn = id => ctx.inPlace.detections.has(r.domain + '|' + id);
      const techIds = [...c.techniques].filter(id => r.techniques.has(id));
      // The order of both lists: in place (deployed) first, so the lines behind the status are always named, then the
      // most of the control's techniques shared, then the workpaper's Mitigations / Detections sheet order (priority at
      // export, reach, ID).
      const name = o => k.clean([o.attackId, o.name].filter(Boolean).join(' '));
      const order = (on, pos) => (a, b) => on(b.id) - on(a.id) || b.n - a.n || pos(a) - pos(b) || k.byAttackId(a.o, b.o);
      // the workpaper's related mitigations: the profile's ATT&CK mitigations sharing a technique with the control
      // (only those with a Mitigations row)
      const mits = [...c.mitigations].map(([id, n]) => ({ id, n, o: m.byId.get(id) })).filter(e => e.o && r.mitigations.has(e.id))
        .sort(order(mitOn, e => wpPos(P, 'mit', r.domain, e.id)));
      // the same for the profile's detection strategies (the workpaper's Detections sheet)
      const detN = new Map();
      for (const tid of techIds) for (const id of new Set(r.techniques.get(tid).detections)) if (r.detections.has(id)) detN.set(id, (detN.get(id) || 0) + 1);
      const dets = [...detN].map(([id, n]) => ({ id, n, o: m.byId.get(id) })).filter(e => e.o)
        .sort(order(detOn, e => wpPos(P, 'det', r.domain, e.id)));
      const sn = rows.length + 1, control = k.clean(x.id + ' ' + c.obj.name);
      const mitLines = mits.map(e => name(e.o) + (mitOn(e.id) ? ' (in place)' : ''));
      const detLines = dets.map(e => name(e.o) + (detOn(e.id) ? ' (deployed)' : ''));
      // CISA KEV CVEs CTID maps to those techniques (any role), newest first
      const cveIds = D.kev ? k.uniq(techIds.flatMap(tid => r.techniques.get(tid).cves || [])).filter(id => D.kev.cves.has(id)).sort(newestFirst) : [];

      const on = mits.filter(e => mitOn(e.id));
      const status = !mits.length || !on.length ? STATUS.none : on.length === mits.length ? STATUS.all : STATUS.some;

      let description;
      const text = details && details.get(x.id);
      if (text) description = k.clean(String(text).replace(/\n\s*\n/g, '\n').trim()); else if (noDetails) {
        description = 'Not available: the NIST SP 800-53 Rev 5 control descriptions were not pulled with the NIST mapping'
          + (ctx.nistDetailsError ? ` (${k.clean(ctx.nistDetailsError)})` : '') + '. Pull the NIST 800-53 mapping again on HuntVision\'s Threat Library page, then export again.';
      } else description = `Not available: CTID's NIST SP 800-53 Rev 5 descriptions file has no text for ${x.id}.`;

      let cves;
      if (!D.kev) {
        cves = !kevMeta ? 'Not available: the CISA KEV mapping was not pulled. Pull it on HuntVision\'s Threat Library page, then export again.'
          : `Not available: the pulled CISA KEV mapping (${k.versionLabel(P, 'kev')}) has no entries for ${D.title}.`;
      } else if (!cveIds.length) cves = NONE;
      else {
        const label = id => { const v = D.kev.cves.get(id); return k.clean(id + (v && v.obj.name ? ' ' + v.obj.name : '')); };
        cves = cveIds.slice(0, CVE_CAP).map(label)
          .concat(cveIds.length > CVE_CAP ? [`+${cveIds.length - CVE_CAP} more — see the workpaper's Known Exploited CVEs sheet`] : []).join('\n');
      }

      rows.push({
        sn,
        id: x.id,
        control,
        description,
        mitigations: mits.length ? mitLines.join('\n')
          : 'None: no ATT&CK mitigation in this threat profile addresses the techniques this control mitigates.',
        detections: detLines.length ? detLines.join('\n') : NONE,
        cves,
        status,
        current: null,
        recommendations: null,
        noMitigation: !mits.length,
        techIds: techIds.map(id => m.byId.get(id).attackId),
        mitIds: mits.map(e => e.o.attackId), mitOnIds: on.map(e => e.o.attackId),
        detIds: dets.map(e => e.o.attackId), cveIds,
      });
    }
    return rows;
  }

  /** Why the review sheet has no rows, and how to fill it (the workpaper's note for its NIST 800-53 sheet). */
  function emptyNote(P) {
    const k = W();
    const why = String(P.mappingNotes.nist || 'No NIST SP 800-53 Rev 5 control in CTID\'s mapping applies to this threat profile.').replace(/this workpaper/g, 'this review');
    const noEnterprise = !k.mappedDomains(P, 'nist').length;
    return why + ' This review lists the NIST SP 800-53 Rev 5 controls CTID maps to the threat profile\'s Enterprise ATT&CK techniques'
      + (noEnterprise ? ': add Enterprise ATT&CK groups, software or campaigns to the threat profile (with Enterprise ATT&CK switched on), then export again.' : '.');
  }

  // ---------- sheets ----------

  function writeReview(ws, P, rows, L) {
    const k = W();
    k.writeTable(ws, L, rows, { freezeCols: 2, emptyNote: emptyNote(P), fitToWidth: 1 });
    ws.getRow(1).height = 30;
    ws.pageSetup.paperSize = 8;   // A3 landscape: nine columns of long text
    if (!rows.length) return;
    fitRows(ws, REVIEW_COLS, rows);
    const st = L.letter('status');
    const ref = `${st}2:${st}${L.last}`;
    ws.dataValidations.add(`${st}2:${st}${rows.length + 1}`, {
      type: 'list', allowBlank: true, formulae: [k.lit(STATUS_LIST.join(','))],
      showInputMessage: true, promptTitle: 'Control status',
      prompt: `${STATUS.all}: every related mitigation is in place. ${STATUS.some}: some are. ${STATUS.none}: none are. Change it after review.`,
      showErrorMessage: true, errorStyle: 'stop', errorTitle: 'Choose from the list', error: `Use ${STATUS_LIST.join(', ')}.`,
    });
    const prio = k.priorities();
    const rule = (value, fill, ink) => ({ type: 'cellIs', operator: 'equal', formulae: [k.lit(value)], priority: prio(),
      style: { fill: k.solid(fill), font: { color: { argb: ink }, bold: true } } });
    ws.addConditionalFormatting({ ref, rules: [rule(STATUS.all, k.C.goodTint, k.C.goodInk), rule(STATUS.some, k.C.warnTint, k.C.warnInk),
      rule(STATUS.none, k.C.critTint, k.C.critInk)] });
    // a control no mitigation of the profile relates to is Not Implemented by rule: the status cell says why
    rows.forEach((row, i) => {
      if (!row.noMitigation) return;
      ws.getCell(i + 2, L.cols.findIndex(c => c.key === 'status') + 1).note = 'Not Implemented by rule: no ATT&CK mitigation in this threat profile '
        + 'addresses the techniques this control mitigates, so no mitigation marked in place on the Hunt Planning tab can show it implemented. '
        + 'Review it and change the status if it is in place.';
    });
  }

  /**
   * The spider section of the Summary (after "Coverage by tactic"): the page's chart numbers as a table, then the row
   * the chart sits on. Returns where the chart goes ({ first, last, row } in sheet rows), or null when there is none.
   */
  function spiderSection(api, sp) {
    const k = W();
    const { ws } = api;
    const muted = { font: k.font({ italic: true, color: { argb: k.C.muted } }), alignment: { wrapText: true, vertical: 'top' } };
    const note = text => { api.merged(api.row, 1, 8, k.clean(text), muted, 13 * k.wrapLines(text, 112) + 4); api.row++; };
    api.band('Mitigation & Detection implementation by tactic');
    if (!sp || !sp.axes.length) {
      note(!sp ? 'There is no threat profile to chart.' : sp.techniques ? `None of the profile's ${sp.label} techniques is under a tactic of the ${sp.title} matrix, so there is nothing to chart.`
        : `There are no ${sp.label} techniques to chart.`);
      api.row++;
      return null;
    }
    const c = sp.statusCounts;
    const counts = `${sp.label} · ${k.plural(sp.techniques, 'technique', 'techniques')}: ` + (sp.atlas
      ? `${c.mitigated} mitigated, ${c.gap} no coverage.`
      : `${c.covered} mitigated + detected, ${c.mitigated + c.detected} partial (M ${c.mitigated} · D ${c.detected}), ${c.gap} no coverage.`);
    note(`The Hunt Planning tab's spider chart for ${sp.title} at export: average coverage by tactic. A technique scores 3 when it is mitigated `
      + 'and detected, 2 when only one of the two is in place (partial) and 1 when neither is; a tactic\'s point sits at the average score of its '
      + 'techniques, rounded down to one decimal as on the page (a technique under several tactics counts in each). The last two columns give the '
      + 'share of each tactic\'s techniques with at least one mitigation in place and with at least one detection strategy deployed. ' + counts);
    api.blockStarts.push([api.row, 1]);
    const head = api.row;
    api.headerRow(['Tactic', 'Average (1–3)', 'Techniques', k.COVERAGE.covered, 'Partial', k.COVERAGE.gap, 'Mitigation in place (%)', 'Detection deployed (%)']);
    const first = api.row;
    const center = { horizontal: 'center', vertical: 'top' };
    for (const a of sp.axes) {
      const r = api.row;
      k.put(ws, r, 1, k.clean(a.name), { font: k.font({ bold: true }), alignment: { vertical: 'top' } });
      k.put(ws, r, 2, a.average, { font: k.font({ bold: true, color: { argb: 'FF' + LEVEL_COLOR[a.level] } }), numFmt: '0.0', alignment: center });
      [a.n, a.covered, a.partial, a.gap].forEach((v, i) => k.put(ws, r, 3 + i, v, { font: k.font(), numFmt: '#,##0', alignment: center }));
      k.put(ws, r, 7, a.n ? a.mitigated / a.n : null, { font: k.font(), numFmt: '0%', alignment: center });
      k.put(ws, r, 8, sp.atlas ? 'n/a' : a.n ? a.detected / a.n : null, { font: k.font(), numFmt: '0%', alignment: center });
      ws.getRow(r).height = 15;
      api.row++;
    }
    const last = api.row - 1;
    // the chart goes beside the table (columns J..AW); a short table gets a spacer row so the chart keeps its height
    const chart = sp.axes.length >= 3;
    if (chart) {
      let h = 0;
      for (let r = head; r <= last; r++) h += ws.getRow(r).height || 15;
      if (h < CHART_HEIGHT) { ws.getRow(api.row).height = CHART_HEIGHT - h; api.row++; }
    }
    const chartEnd = api.row;   // first row below the chart
    if (sp.unplaced) note(`${k.plural(sp.unplaced, 'technique is', 'techniques are')} under no tactic of the ${sp.title} matrix and ${sp.unplaced === 1 ? 'is' : 'are'} left out of the chart.`);
    if (sp.atlas) note('ATLAS has no detection strategies, so its techniques are only ever mitigated (2) or not covered (1): ATLAS tactics top out at 2, inside the outer ring.');
    if (!chart) {
      note(`The profile's ${sp.label} techniques fall under only ${k.plural(sp.axes.length, 'tactic', 'tactics')}. A spider chart needs at least three, so the table above gives `
        + (sp.axes.length === 1 ? 'its average' : 'each tactic\'s average') + ' and there is no chart.');
      api.row++;
      return null;
    }
    api.row++;
    return { first, last, top: head, bottom: chartEnd, title: `Average coverage by tactic, ${sp.title}`, names: sp.axes.map(a => k.clean(a.name)),
      values: sp.axes.map(a => a.average), levels: sp.axes.map(a => a.level), seriesName: 'Average (1–3)' };
  }

  // ---------- the chart parts ----------

  const NS = {
    c: 'http://schemas.openxmlformats.org/drawingml/2006/chart',
    a: 'http://schemas.openxmlformats.org/drawingml/2006/main',
    r: 'http://schemas.openxmlformats.org/officeDocument/2006/relationships',
    xdr: 'http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing',
    rel: 'http://schemas.openxmlformats.org/package/2006/relationships',
    relDrawing: 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/drawing',
    relChart: 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart',
    ctChart: 'application/vnd.openxmlformats-officedocument.drawingml.chart+xml',
    ctDrawing: 'application/vnd.openxmlformats-officedocument.drawing+xml',
  };
  const XML_HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n';

  /** A radar chart of one series, in ECMA-376 element order; caches hold the values for apps that do not recalculate. */
  function chartXml(ch) {
    const k = W();
    const sheet = k.quoteSheet(SHEET.summary);
    const ref = col => `${sheet}!$${col}$${ch.first}:$${col}$${ch.last}`;
    const n = ch.names.length;
    const solid = hex => `<a:solidFill><a:srgbClr val="${hex}"/></a:solidFill>`;
    const line = (hex, w = 9525) => `<a:ln w="${w}">${solid(hex)}</a:ln>`;
    const txPr = (sz, hex, b = 0) => `<c:txPr><a:bodyPr/><a:lstStyle/><a:p><a:pPr><a:defRPr sz="${sz}" b="${b}">${solid(hex)}<a:latin typeface="Calibri"/></a:defRPr></a:pPr><a:endParaRPr lang="en-US"/></a:p></c:txPr>`;
    const marker = (hex, size = 7) => `<c:marker><c:symbol val="circle"/><c:size val="${size}"/><c:spPr>${solid(hex)}${line('FFFFFF')}</c:spPr></c:marker>`;
    return XML_HEAD
      + `<c:chartSpace xmlns:c="${NS.c}" xmlns:a="${NS.a}" xmlns:r="${NS.r}">`
      + '<c:date1904 val="0"/><c:lang val="en-US"/><c:roundedCorners val="0"/>'
      + '<c:chart>'
      + `<c:title><c:tx><c:rich><a:bodyPr/><a:lstStyle/><a:p><a:pPr><a:defRPr sz="1200" b="1"/></a:pPr><a:r><a:rPr lang="en-US" sz="1200" b="1">${solid('111827')}<a:latin typeface="Calibri"/></a:rPr>`
      + `<a:t>${xmlEsc(ch.title)}</a:t></a:r></a:p></c:rich></c:tx><c:overlay val="0"/></c:title>`
      + '<c:autoTitleDeleted val="0"/>'
      // the rings take most of the frame, with room for the tactic names around them
      + '<c:plotArea><c:layout><c:manualLayout><c:layoutTarget val="inner"/><c:xMode val="edge"/><c:yMode val="edge"/>'
      + '<c:x val="0.22"/><c:y val="0.17"/><c:w val="0.56"/><c:h val="0.76"/></c:manualLayout></c:layout>'
      + '<c:radarChart><c:radarStyle val="marker"/><c:varyColors val="0"/>'
      + '<c:ser><c:idx val="0"/><c:order val="0"/>'
      + `<c:tx><c:strRef><c:f>${xmlEsc(`${sheet}!$B$${ch.first - 1}`)}</c:f><c:strCache><c:ptCount val="1"/><c:pt idx="0"><c:v>${xmlEsc(ch.seriesName)}</c:v></c:pt></c:strCache></c:strRef></c:tx>`
      + `<c:spPr><a:ln w="28575" cap="rnd">${solid('1D4ED8')}<a:round/></a:ln></c:spPr>`
      + marker('1D4ED8')
      // each dot in the colour of the highest level its average reaches, as on the page
      + ch.levels.map((lv, i) => `<c:dPt><c:idx val="${i}"/>${marker(LEVEL_COLOR[lv], 8)}</c:dPt>`).join('')
      + `<c:cat><c:strRef><c:f>${xmlEsc(ref('A'))}</c:f><c:strCache><c:ptCount val="${n}"/>`
      + ch.names.map((s, i) => `<c:pt idx="${i}"><c:v>${xmlEsc(s)}</c:v></c:pt>`).join('') + '</c:strCache></c:strRef></c:cat>'
      + `<c:val><c:numRef><c:f>${xmlEsc(ref('B'))}</c:f><c:numCache><c:formatCode>0.0</c:formatCode><c:ptCount val="${n}"/>`
      + ch.values.map((v, i) => `<c:pt idx="${i}"><c:v>${v}</c:v></c:pt>`).join('') + '</c:numCache></c:numRef></c:val>'
      + '</c:ser>'
      + '<c:axId val="510001"/><c:axId val="510002"/>'
      + '</c:radarChart>'
      + '<c:catAx><c:axId val="510001"/><c:scaling><c:orientation val="minMax"/></c:scaling><c:delete val="0"/><c:axPos val="b"/>'
      + `<c:majorGridlines><c:spPr>${line('D1D5DB')}</c:spPr></c:majorGridlines>`
      + '<c:numFmt formatCode="General" sourceLinked="1"/><c:majorTickMark val="none"/><c:minorTickMark val="none"/><c:tickLblPos val="nextTo"/>'
      + `<c:spPr>${line('D1D5DB')}</c:spPr>${txPr(900, '111827')}`
      + '<c:crossAx val="510002"/><c:crosses val="autoZero"/><c:auto val="1"/><c:lblAlgn val="ctr"/><c:lblOffset val="100"/><c:noMultiLvlLbl val="0"/></c:catAx>'
      + '<c:valAx><c:axId val="510002"/><c:scaling><c:orientation val="minMax"/><c:max val="3"/><c:min val="0"/></c:scaling><c:delete val="0"/><c:axPos val="l"/>'
      + `<c:majorGridlines><c:spPr>${line('9CA3AF')}</c:spPr></c:majorGridlines>`
      + '<c:numFmt formatCode="0" sourceLinked="0"/><c:majorTickMark val="cross"/><c:minorTickMark val="none"/><c:tickLblPos val="nextTo"/>'
      + `<c:spPr>${line('D1D5DB')}</c:spPr>${txPr(800, '6B7280')}`
      + '<c:crossAx val="510001"/><c:crosses val="autoZero"/><c:crossBetween val="between"/><c:majorUnit val="1"/></c:valAx>'
      + '</c:plotArea>'
      + '<c:plotVisOnly val="1"/><c:dispBlanksAs val="gap"/>'
      + '</c:chart>'
      + `<c:spPr>${solid('FFFFFF')}<a:ln><a:noFill/></a:ln></c:spPr>`
      + txPr(900, '111827')
      + '</c:chartSpace>';
  }

  /** The drawing that places the chart over columns J..AW beside its table, from the header row to the table's end. */
  function drawingXml(ch, chartRelId) {
    // anchors are zero-based: from the top of the header row to the top of the first row below the chart
    return XML_HEAD
      + `<xdr:wsDr xmlns:xdr="${NS.xdr}" xmlns:a="${NS.a}">`
      + '<xdr:twoCellAnchor editAs="oneCell">'
      + `<xdr:from><xdr:col>${CHART_COLS[0] - 1}</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>${ch.top - 1}</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:from>`
      + `<xdr:to><xdr:col>${CHART_COLS[1]}</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>${ch.bottom - 1}</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:to>`
      + '<xdr:graphicFrame macro="">'
      + `<xdr:nvGraphicFramePr><xdr:cNvPr id="2" name="Spider chart" descr="${xmlEsc(ch.title + ': radar chart of the table above it')}"/><xdr:cNvGraphicFramePr/></xdr:nvGraphicFramePr>`
      + '<xdr:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/></xdr:xfrm>'
      + `<a:graphic><a:graphicData uri="${NS.c}"><c:chart xmlns:c="${NS.c}" xmlns:r="${NS.r}" r:id="${chartRelId}"/></a:graphicData></a:graphic>`
      + '</xdr:graphicFrame><xdr:clientData/></xdr:twoCellAnchor>'
      + '</xdr:wsDr>';
  }

  const relsXml = rels => XML_HEAD + `<Relationships xmlns="${NS.rel}">`
    + rels.map(([id, type, target]) => `<Relationship Id="${id}" Type="${type}" Target="${target}"/>`).join('') + '</Relationships>';

  /**
   * Hook ExcelJS's writer: patch the parts named in `patches` (name -> xml => xml) as they are written, and after
   * addWorksheets append `extra` parts ([name, xml]) and any rels part that `rels` (name -> [[id, type, target]])
   * needed but ExcelJS did not write.
   */
  function hookWriter(wb, patches, extra, rels) {
    const xlsx = wb.xlsx;
    const seen = new Set();
    for (const method of ['addContentTypes', 'addWorksheets', 'addWorkbook']) {
      const original = xlsx[method].bind(xlsx);
      xlsx[method] = async (zip, model) => {
        const append = zip.append;
        zip.append = function (data, options) {
          const name = options && options.name;
          if (name) seen.add(name);
          const patch = name && patches.get(name);
          return append.call(this, patch && typeof data === 'string' ? patch(data) : data, options);
        };
        try {
          const out = await original(zip, model);
          if (method === 'addWorksheets') {
            // parts written here are complete already: append them unpatched (a patch for a rels part adds the same
            // relationships, so running it on a part made from `rels` would repeat each Id)
            for (const [name, list] of rels) if (!seen.has(name)) append.call(zip, relsXml(list), { name });
            for (const [name, xml] of extra) append.call(zip, xml, { name });
          }
          return out;
        } finally { zip.append = append; }
      };
    }
  }

  /** The sheet's <drawing> element goes after the page setup parts and before legacyDrawing, tableParts and extLst. */
  function addDrawingElement(xml, relId) {
    const el = `<drawing r:id="${relId}"/>`;
    const at = ['<legacyDrawing', '<drawingHF', '<picture', '<oleObjects', '<controls', '<webPublishItems', '<tableParts', '<extLst', '</worksheet>']
      .map(t => xml.indexOf(t)).filter(i => i >= 0).sort((a, b) => a - b)[0];
    let out = xml.slice(0, at) + el + xml.slice(at);
    // the element's prefix needs the relationships namespace on the root
    if (!/<worksheet[^>]*xmlns:r=/.test(out)) out = out.replace('<worksheet', `<worksheet xmlns:r="${NS.r}"`);
    return out;
  }

  // ---------- workbook ----------

  function build(ExcelJS, ctx) {
    const k = W();
    const P = k.prepare(ctx);
    const rows = reviewRows(ctx, P);
    const wb = new ExcelJS.Workbook();
    wb.creator = 'HuntVision';
    wb.lastModifiedBy = 'HuntVision';
    wb.created = P.generated;
    wb.modified = P.generated;
    wb.title = 'Security Architecture Review';
    wb.subject = k.clean('Threat profile: ' + k.profileNames(ctx));

    const summary = wb.addWorksheet(SHEET.summary, { properties: { tabColor: { argb: k.C.header } } });
    const review = wb.addWorksheet(SHEET.review, { properties: { tabColor: { argb: k.C.inputTab } } });

    // the workpaper's summary reads the workpaper's tables; their layouts give the same ranges (unused in a snapshot)
    const Ls = {
      T: k.layout(k.SHEET.techniques, k.TECH_COLS, P.techniques.length),
      M: k.layout(k.SHEET.mitigations, k.MIT_COLS, P.mitigations.length),
      D: k.layout(k.SHEET.detections, k.DET_COLS, P.detections.length),
    };
    const howTo = 'This is the Executive Summary of HuntVision\'s workpaper for this threat profile, as it stood at export: its figures are values here, '
      + 'not formulas, and figures marked (live) and references to other sheets (Mitigations, Detections, Techniques, NIST 800-53, Known Exploited CVEs and others) '
      + 'are to the workpaper, which Export workpaper writes. The Security Architecture Review sheet lists the NIST SP 800-53 Rev 5 controls in scope, '
      + 'with a Control Status from the mitigations marked in place on the Hunt Planning tab, and Current Controls and Recommendations to complete.';
    let chart = null;
    k.writeSummary(summary, ctx, P, Ls, { snapshot: true, howTo, afterTactics: api => { chart = spiderSection(api, ctx.spider); } });

    const L = k.layout(SHEET.review, REVIEW_COLS, rows.length);
    writeReview(review, P, rows, L);

    const stamp = k.profileNames(ctx) + ' · generated ' + P.generated.toLocaleDateString(undefined, { dateStyle: 'medium' });
    for (const ws of wb.worksheets) k.footer(ws, stamp);

    // LibreOffice imports an autoFilter only with the sheet-local, hidden _xlnm._FilterDatabase name (see workpaper.js)
    const filterName = [[review, L]].map(([ws, Lx]) => `<definedName name="_xlnm._FilterDatabase" localSheetId="${wb.worksheets.indexOf(ws)}" hidden="1">`
      + xmlEsc(`${k.quoteSheet(ws.name)}!$A$1:$${k.colLetter(Lx.cols.length)}$${Lx.last}`).replace(/&quot;/g, '"') + '</definedName>').join('');
    const patches = new Map([['xl/workbook.xml', xml => (xml.includes('</definedNames>')
      ? xml.replace('</definedNames>', () => filterName + '</definedNames>')
      : xml.replace('<calcPr', () => '<definedNames>' + filterName + '</definedNames><calcPr'))]]);
    const extra = [], rels = new Map();
    if (chart) {
      const sheetPart = `xl/worksheets/sheet${summary.id}.xml`, sheetRels = `xl/worksheets/_rels/sheet${summary.id}.xml.rels`;
      const drawingRel = 'rIdSarDrawing1', chartRel = 'rId1';
      patches.set(sheetPart, xml => addDrawingElement(xml, drawingRel));
      const relList = [[drawingRel, NS.relDrawing, '../drawings/drawing1.xml']];
      rels.set(sheetRels, relList);
      // ExcelJS writes the sheet's rels when it has hyperlinks: add the drawing to them
      patches.set(sheetRels, xml => xml.replace('</Relationships>', () => relList.map(([id, type, target]) => `<Relationship Id="${id}" Type="${type}" Target="${target}"/>`).join('') + '</Relationships>'));
      patches.set('[Content_Types].xml', xml => xml.replace('</Types>', () => `<Override PartName="/xl/drawings/drawing1.xml" ContentType="${NS.ctDrawing}"/>`
        + `<Override PartName="/xl/charts/chart1.xml" ContentType="${NS.ctChart}"/></Types>`));
      extra.push(['xl/drawings/drawing1.xml', drawingXml(chart, chartRel)]);
      extra.push(['xl/drawings/_rels/drawing1.xml.rels', relsXml([[chartRel, NS.relChart, '../charts/chart1.xml']])]);
      extra.push(['xl/charts/chart1.xml', chartXml(chart)]);
    }
    hookWriter(wb, patches, extra, rels);
    return { wb, P, rows, chart };
  }

  /** Builds the workbook and returns { blob, name, rows, chart }. */
  async function create(ctx) {
    if (!ctx.results || !ctx.results.length) throw new Error('Build a threat profile first.');
    const k = W();
    const ExcelJS = await k.loadExcelJS();
    const c = Object.assign({}, ctx, { generatedAt: ctx.generatedAt || new Date() });
    const { wb, rows, chart } = build(ExcelJS, c);
    const buf = await wb.xlsx.writeBuffer();
    return { blob: new Blob([buf], { type: k.XLSX_MIME }), name: k.fileName(c, c.generatedAt, 'security-architecture-review'), rows, chart };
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

  // What the NIST Maturity Assessment (js/nist-maturity.js) shares with this export: row heights, the workpaper's sheet
  // order, and the OOXML chart injection.
  const kit = { NS, XML_HEAD, xmlEsc, relsXml, hookWriter, addDrawingElement, fitRows, cellLines, wpPos, CHARS_PER_UNIT, LINE_PT };
  global.SecurityReview = { create, download, build, reviewRows, SHEET, STATUS, REVIEW_COLS, CVE_CAP, CHARS_PER_UNIT, kit };
})(window);
