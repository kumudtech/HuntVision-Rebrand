#!/usr/bin/env python3
"""Build assets/nist/csf-to-800-53r5.json from NIST's own CSF-to-SP 800-53 Rev 5 mapping workbook.

    python3 tools/csf-mapping.py <csf-pf-to-sp800-53r5-mappings.xlsx> [out.json]

The workbook is NIST's "Cybersecurity Framework and Privacy Framework to SP 800-53 Rev 5" crosswalk, published with
SP 800-53 Rev 5 Update 1:
    https://csrc.nist.gov/files/pubs/sp/800/53/r5/upd1/final/docs/csf-pf-to-sp800-53r5-mappings.xlsx
Only its sheet "CSF to SP 800-53r5" is read: NIST Cybersecurity Framework v1.1 (Identify, Protect, Detect, Respond,
Recover) to SP 800-53 Rev 5 base controls. CSF 1.1 has no Govern function. CSF 2.0 created Govern (GV) from the 1.1
categories ID.BE, ID.GV, ID.RM and ID.SC, so their subcategories count as Govern here; the other ID categories stay
Identify. Where NIST wrote "-1 controls from all security control families" (or "all -1 controls"), every XX-1
control of the twenty SP 800-53 Rev 5 families is meant (AC-1, AT-1, ... SR-1).

The JSON keeps each subcategory with its text and the control IDs exactly as NIST wrote them, the expanded list, and
the derived index control ID -> functions (in the order GV, ID, PR, DE, RS, RC). NIST publications are works of the
US government. Needs openpyxl. Fails loudly on any control token it does not understand, so nothing is guessed.
"""
import json
import os
import re
import sys

import openpyxl

SOURCE_URL = 'https://csrc.nist.gov/files/pubs/sp/800/53/r5/upd1/final/docs/csf-pf-to-sp800-53r5-mappings.xlsx'
SHEET = 'CSF to SP 800-53r5'
# the twenty SP 800-53 Rev 5 control families, in the catalogue's order
FAMILIES = ['AC', 'AT', 'AU', 'CA', 'CM', 'CP', 'IA', 'IR', 'MA', 'MP', 'PE', 'PL', 'PM', 'PS', 'PT', 'RA', 'SA', 'SC', 'SI', 'SR']
FUNCTIONS = [('GV', 'Govern'), ('ID', 'Identify'), ('PR', 'Protect'), ('DE', 'Detect'), ('RS', 'Respond'), ('RC', 'Recover')]
GOVERN_FROM = ['ID.BE', 'ID.GV', 'ID.RM', 'ID.SC']
ALL_DASH_ONE = re.compile(r'^(?:-1 controls from all security control families|all -1 controls)$', re.I)
CONTROL = re.compile(r'^([A-Z]{2})-0*(\d{1,3})(?:\s*\(0*(\d{1,3})\))?$')


def norm(s):
    return re.sub(r'\s+', ' ', str(s or '')).strip()


def control_id(tok):
    m = CONTROL.match(tok)
    if not m or m.group(1) not in FAMILIES:
        return None
    return f'{m.group(1)}-{int(m.group(2))}' + (f'({int(m.group(3))})' if m.group(3) else '')


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    src = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'assets', 'nist', 'csf-to-800-53r5.json')
    wb = openpyxl.load_workbook(src, read_only=False)
    ws = wb[SHEET]
    title = norm(ws.cell(1, 1).value)
    head = [norm(ws.cell(2, c).value) for c in range(1, 5)]
    if head != ['Function', 'Category', 'Subcategory', 'NIST SP 800-53, Revision 5 Control']:
        sys.exit(f'unexpected header row: {head}')

    fn = cat = None
    subs = []
    for r in range(3, ws.max_row + 1):
        a, b, c, d = (ws.cell(r, i).value for i in range(1, 5))
        if a:
            m = re.match(r'^(\w+) \(([A-Z]{2})\)$', norm(a))
            if not m:
                sys.exit(f'row {r}: function {a!r}')
            fn = {'name': m.group(1), 'code': m.group(2)}
        if b:
            m = re.match(r'^(.+?) \(([A-Z]{2}\.[A-Z]{2})\):\s*(.*)$', norm(b))
            if not m:
                sys.exit(f'row {r}: category {b!r}')
            cat = {'id': m.group(2), 'name': m.group(1), 'text': m.group(3)}
        if not c:
            if d:
                sys.exit(f'row {r}: controls without a subcategory')
            continue
        m = re.match(r'^([A-Z]{2}\.[A-Z]{2}-\d+):\s*(.*)$', norm(c))
        if not m:
            sys.exit(f'row {r}: subcategory {c!r}')
        sid, stext = m.group(1), m.group(2)
        if not sid.startswith(cat['id'] + '-') or not cat['id'].startswith(fn['code'] + '.'):
            sys.exit(f'row {r}: {sid} outside {cat["id"]} / {fn["code"]}')
        written = norm(d)
        controls, all_dash_one = [], False
        for tok in [t.strip() for t in written.split(',') if t.strip()]:
            cid = control_id(tok)
            if cid:
                controls.append(cid)
            elif ALL_DASH_ONE.match(tok):
                all_dash_one = True
                controls.extend(f + '-1' for f in FAMILIES)
            else:
                sys.exit(f'row {r} ({sid}): control token {tok!r} not understood')
        controls = list(dict.fromkeys(controls))
        function = 'GV' if cat['id'] in GOVERN_FROM else fn['code']
        subs.append({'id': sid, 'text': stext, 'function': function, 'csf11Function': fn['code'], 'category': cat['id'],
                     'categoryName': cat['name'], 'categoryText': cat['text'], 'controlsAsWritten': written,
                     'allFamiliesDashOne': all_dash_one, 'controls': controls})

    order = [code for code, _ in FUNCTIONS]
    index = {}
    for s in subs:
        for cid in s['controls']:
            index.setdefault(cid, set()).add(s['function'])

    def ckey(cid):
        m = CONTROL.match(cid)
        return (FAMILIES.index(m.group(1)), int(m.group(2)), int(m.group(3) or 0))

    doc = {
        'title': title,
        'source': {
            'publisher': 'National Institute of Standards and Technology (NIST)',
            'url': SOURCE_URL,
            'file': os.path.basename(SOURCE_URL),
            'sheet': SHEET,
            'publishedWith': 'NIST SP 800-53 Rev 5 Update 1',
            'workbookModified': wb.properties.modified.date().isoformat() if wb.properties.modified else None,
            'licence': 'NIST publications are works of the US government and not subject to copyright in the United States.',
        },
        'csfVersion': '1.1',
        'functions': [{'code': code, 'name': name} for code, name in FUNCTIONS],
        'govern': {
            'categories': GOVERN_FROM,
            'derivation': 'The mapping is to NIST CSF 1.1, which has no Govern function. CSF 2.0 created Govern (GV) from the CSF 1.1 '
                          'categories ID.BE (Business Environment), ID.GV (Governance), ID.RM (Risk Management Strategy) and ID.SC '
                          '(Supply Chain Risk Management), so subcategories in those four categories count as Govern; the other '
                          'Identify categories stay Identify.',
        },
        'allFamiliesDashOne': {
            'families': FAMILIES,
            'note': 'Where NIST wrote "-1 controls from all security control families" (ID.GV-1, ID.GV-3) or "all -1 controls" '
                    '(DE.DP-2), every XX-1 control (policy and procedures) of the twenty SP 800-53 Rev 5 families is meant.',
        },
        'enhancements': 'The workbook maps base controls only: a control enhancement takes the functions of its base control.',
        'subcategories': subs,
        'controls': {cid: [f for f in order if f in index[cid]] for cid in sorted(index, key=ckey)},
    }
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, 'w', encoding='utf-8') as f:
        json.dump(doc, f, ensure_ascii=False, indent=1)
        f.write('\n')
    print(f'{out}: {len(subs)} subcategories, {len(index)} controls')


if __name__ == '__main__':
    main()
