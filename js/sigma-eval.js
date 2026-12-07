/*
 * sigma-eval.js — an in-browser Sigma rule evaluator (step 13, option 3). Global `SigmaEval`. Pure: no DOM, no
 * network, no randomness, no dependencies. Loads in the browser (window.SigmaEval) and in Node (module.exports).
 *
 * It evaluates the DETECTION section of a parsed Sigma rule (as js-yaml returns it) against ONE flat event
 * (field name → string | number | boolean | null). It does what the Sigma specification says a rule means; it is
 * not a SIEM back-end: no field-mapping pipelines, no correlation / aggregation, no placeholders.
 *
 *   SigmaEval.compile(rule) → { ok: true, match(event) → null | { selections: [name…] }, identifiers: [name…] }
 *                           | { ok: false, reason }
 *   SigmaEval.logsourceMatches(ruleLogsource, eventLogsource) → boolean
 *   SigmaEval.SUPPORTED_MODIFIERS
 *
 * Semantics (Sigma specification v2 — https://sigmahq.io/docs/basics/rules.html):
 *   • detection identifiers = every key of `detection` except condition / timeframe / fields;
 *     a map → AND of its field conditions; a list of maps → OR; a list of plain values (or a scalar) → keywords
 *     (any field value of the event contains the keyword, case-insensitive, wildcards allowed); a map key with no
 *     field name ('|all', '|re' …) is a keyword with modifiers;
 *   • `Field|mod…: value | [values]` → OR over the list (AND with `all`); case-insensitive unless `cased`;
 *     `*` / `?` wildcards with `\*` `\?` `\\` escapes (any other backslash is literal); numbers / booleans compare as
 *     their string form; `null` = field absent, null or empty string; '' = the empty string;
 *   • conditions: and / or / not / ( ) / identifiers / `1 of X`, `N of X`, `any of X`, `all of X` (X = identifier
 *     pattern with `*`, or `them`, which leaves out identifiers starting with `_`); not > and > or; a list of
 *     conditions is OR.
 * Field lookup: exact name first, then a case-insensitive fallback. A field holding an array matches when any
 * element matches (with `all`, one element must satisfy every value). Events may be mutated between match() calls:
 * the only thing cached across calls is the case-folded form of each primitive value, which cannot go stale.
 * Wildcard values are matched by a linear-time segment matcher (never a backtracking RegExp), so a long hostile
 * command line cannot stall the page.
 * match() → { selections } lists the identifiers that are true AND positively support the match (an identifier that
 * is only negated — a filter — is never listed, nor is a true identifier inside a branch that did not hold).
 */
(function (global) {
  'use strict';

  const SUPPORTED_MODIFIERS = [
    'contains', 'startswith', 'endswith', 'all', 'cased',
    're', 'i', 'm', 's',
    'cidr', 'windash',
    'base64', 'base64offset', 'utf16le', 'utf16be', 'utf16', 'wide',
    'exists', 'gt', 'gte', 'lt', 'lte', 'fieldref',
  ];
  const SUPPORTED = new Set(SUPPORTED_MODIFIERS);
  const NEEDS_PIPELINE = new Set(['expand']);
  const RESERVED_KEYS = new Set(['condition', 'timeframe', 'fields']);

  class Unsupported extends Error {}
  const fail = (reason) => { throw new Unsupported(reason); };

  // ── value tokens ──────────────────────────────────────────────────────────────────────────────────────────────
  // A Sigma string is parsed into an array of tokens: a one-character string (literal), or one of these symbols.
  const ANY = { k: '*' };          // unescaped `*`
  const ONE = { k: '?' };          // unescaped `?`
  const DASH = { k: 'windash' };   // a windash position: - / – — ―
  const WINDASH_CHARS = '-/\u2013\u2014\u2015';

  function parseSigmaString(s) {
    const out = [];
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (c === '\\') {
        const n = s[i + 1];
        if (n === '*' || n === '?' || n === '\\') { out.push(n); i++; } else out.push('\\');
      } else if (c === '*') out.push(ANY);
      else if (c === '?') out.push(ONE);
      else out.push(c);
    }
    return out;
  }
  const isLit = (t) => typeof t === 'string';
  const tokensToPlain = (toks) => toks.every(isLit) ? toks.join('') : null;

  // windash (pySigma: replace `\B[-/]\b`): a - or / that is not preceded by a word character and is followed by one.
  // Python's `\w` is Unicode-aware (letters, digits, numbers, `_`), so the test is too; a surrogate pair is read as
  // the one code point it encodes.
  const WORD_RE = (() => { try { return new RegExp('^[\\p{L}\\p{N}_]$', 'u'); } catch (e) { return /^\w$/; } })();   // old engines: ASCII
  function wordAt(toks, i, dir) {   // is the code point that ends (dir -1) / starts (dir +1) at token i a word char?
    const t = toks[i];
    if (!isLit(t)) return false;
    let ch = t;
    const c = t.charCodeAt(0);
    if (dir < 0 && c >= 0xdc00 && c <= 0xdfff && isLit(toks[i - 1])) ch = toks[i - 1] + t;
    if (dir > 0 && c >= 0xd800 && c <= 0xdbff && isLit(toks[i + 1])) ch = t + toks[i + 1];
    return WORD_RE.test(ch);
  }
  function applyWindash(toks) {
    return toks.map((t, i) => {
      if (t !== '-' && t !== '/') return t;
      const prevWord = i > 0 && wordAt(toks, i - 1, -1);
      const nextWord = i + 1 < toks.length && wordAt(toks, i + 1, 1);
      return !prevWord && nextWord ? DASH : t;
    });
  }
  // windash positions → every literal variant (pySigma expands windash into all combinations before encoding).
  // Returns plain strings, or null when the tokens hold a real wildcard (`*` / `?`), which cannot be encoded.
  const MAX_DASH_VARIANTS = 625;   // 4 windash positions
  function expandToPlain(toks) {
    let outs = [''];
    for (const t of toks) {
      if (t === ANY || t === ONE) return null;
      if (t === DASH) {
        if (outs.length * WINDASH_CHARS.length > MAX_DASH_VARIANTS) fail('windash: too many dash positions to expand before encoding');
        const next = [];
        for (const o of outs) for (const d of WINDASH_CHARS) next.push(o + d);
        outs = next;
      } else outs = outs.map((o) => o + t);
    }
    return outs;
  }

  // ── encodings (base64 / utf16) ────────────────────────────────────────────────────────────────────────────────
  function utf8Bytes(str) {
    const out = [];
    for (let i = 0; i < str.length; i++) {
      let cp = str.codePointAt(i);
      if (cp > 0xffff) i++;
      if (cp < 0x80) out.push(cp);
      else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 63));
      else if (cp < 0x10000) out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
      else out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
    }
    return out;
  }
  function utf16Bytes(str, bigEndian, bom) {
    const out = bom ? (bigEndian ? [0xfe, 0xff] : [0xff, 0xfe]) : [];
    for (let i = 0; i < str.length; i++) {
      const u = str.charCodeAt(i);
      if (bigEndian) out.push(u >> 8, u & 255); else out.push(u & 255, u >> 8);
    }
    return out;
  }
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function base64(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i += 3) {
      const a = bytes[i], b = bytes[i + 1], c = bytes[i + 2];
      s += B64[a >> 2] + B64[((a & 3) << 4) | ((b || 0) >> 4)];
      s += b === undefined ? '=' : B64[((b & 15) << 2) | ((c || 0) >> 6)];
      s += c === undefined ? '=' : B64[c & 63];
    }
    return s;
  }
  // pySigma SigmaBase64OffsetModifier: the three alignments of the value inside a longer base64 stream.
  function base64offset(bytes) {
    const start = [0, 2, 3], end = [undefined, -3, -2];
    const out = [];
    for (let i = 0; i < 3; i++) {
      const enc = base64(new Array(i).fill(0x20).concat(bytes));
      const e = end[(bytes.length + i) % 3];
      out.push(enc.slice(start[i], e === undefined ? enc.length : enc.length + e));
    }
    return out;
  }
  function encodeBytes(str, enc) {
    switch (enc) {
      case 'utf16le': case 'wide': return utf16Bytes(str, false, false);
      case 'utf16be': return utf16Bytes(str, true, false);
      case 'utf16': return utf16Bytes(str, false, true);
      default: return utf8Bytes(str);
    }
  }

  // ── string matchers ───────────────────────────────────────────────────────────────────────────────────────────
  const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');

  // Case folding for case-insensitive compares. It is length-preserving (one UTF-16 unit → one unit), so `?` still
  // means one character and the folded value lines up with the folded pattern: ASCII via toLowerCase, anything else
  // per unit through upper → lower (so σ / ς / Σ fold together), keeping a unit whose mapping would change length.
  const FOLD_CACHE = new Map();
  function foldChar(c) {
    let f = FOLD_CACHE.get(c);
    if (f === undefined) {
      const u = c.toUpperCase();
      const l = (u.length === 1 ? u : c).toLowerCase();
      f = l.length === 1 ? l : c;
      FOLD_CACHE.set(c, f);
    }
    return f;
  }
  function fold(s) {
    if (!/[^\x00-\x7f]/.test(s)) return s.toLowerCase();
    let out = '';
    for (let i = 0; i < s.length; i++) out += foldChar(s[i]);
    return out;
  }

  // tokens → predicate over a { s, l } value (l = the folded string, used unless `cased`).
  // Glob semantics, anchored at both ends: `*` = any run (including newlines), `?` = exactly one character, a windash
  // position = one of WINDASH_CHARS, anything else = that literal character. Never a backtracking RegExp: the pattern
  // is split at `*` into fixed-length segments; the first is anchored at 0 (unless the value starts with `*`), the last
  // at the end (unless it ends with `*`), and each middle segment is taken at its leftmost position after the previous
  // one. For fixed-length segments separated by `*` the leftmost choice never loses a match, so this is exact, and it
  // runs in O(n·m) for an n-character value and an m-character pattern.
  function tokenMatcher(toks, cased) {
    // collapse runs of `*` (`**` ≡ `*`)
    toks = toks.filter((t, i) => !(t === ANY && toks[i - 1] === ANY));
    const n = toks.length;
    const lead = n > 0 && toks[0] === ANY, trail = n > 1 && toks[n - 1] === ANY;
    const mid = toks.slice(lead ? 1 : 0, trail ? n - 1 : n);
    const pick = cased ? (v) => v.s : (v) => v.l;
    const plain = tokensToPlain(mid);
    if (plain !== null) {   // fast paths: no inner wildcard
      const needle = cased ? plain : fold(plain);
      if (lead && trail) return (v) => pick(v).indexOf(needle) !== -1;
      if (lead) return (v) => pick(v).endsWith(needle);
      if (trail) return (v) => pick(v).startsWith(needle);
      return (v) => pick(v) === needle;
    }
    // segments: arrays of units (a one-character string, ONE or DASH); `lit` is the plain string when all literal
    const segs = [];
    let cur = [];
    for (const t of toks) {
      if (t === ANY) { segs.push(cur); cur = []; } else cur.push(isLit(t) && !cased ? foldChar(t) : t);
    }
    segs.push(cur);
    const S = segs.map((u) => ({ u, len: u.length, lit: u.every(isLit) ? u.join('') : null }));
    const first = S[0], last = S[S.length - 1], middle = S.slice(1, -1);
    return (v) => {
      const str = pick(v), len = str.length;
      if (S.length === 1) return len === first.len && segAt(str, 0, first);
      const end = len - last.len;
      if (end < first.len) return false;
      if (!segAt(str, 0, first) || !segAt(str, end, last)) return false;
      let p = first.len;
      for (const sg of middle) {
        const q = segFind(str, p, end, sg);
        if (q < 0) return false;
        p = q + sg.len;
      }
      return true;
    };
  }
  function segAt(str, p, sg) {
    const u = sg.u;
    for (let j = 0; j < u.length; j++) {
      const t = u[j];
      if (t === ONE) continue;
      const c = str[p + j];
      if (t === DASH) { if (c === undefined || WINDASH_CHARS.indexOf(c) === -1) return false; } else if (t !== c) return false;
    }
    return true;
  }
  // leftmost p in [from, limit - sg.len] where the segment matches, or -1
  function segFind(str, from, limit, sg) {
    const last = limit - sg.len;
    if (sg.lit !== null) { const p = str.indexOf(sg.lit, from); return p !== -1 && p <= last ? p : -1; }
    for (let p = from; p <= last; p++) if (segAt(str, p, sg)) return p;
    return -1;
  }

  // ── regular expressions (`re`) ────────────────────────────────────────────────────────────────────────────────
  // Sigma regexes are PCRE-flavoured. Translate what has an exact JavaScript equivalent; refuse what does not
  // (rather than let JavaScript silently read `\h` as `h`, or `[[:alpha:]]` as a character set).
  // Translated so the JavaScript meaning equals the PCRE one: `\v` (vertical whitespace class), `.` (PCRE: anything
  // but \n; JavaScript also excludes \r \u2028 \u2029), `$` (PCRE: end or before a final \n; with `m`: end or before
  // any \n) and, with `m`, `^` (start or after \n only).
  const JS_ESCAPE_LETTERS = new Set('dDwWsSbBnrtfv0cxuk'.split(''));
  const PCRE_VSPACE = '\\n\\x0B\\f\\r\\x85\\u2028\\u2029';   // PCRE \v
  const POSIX_CLASS = {
    alpha: 'a-zA-Z', digit: '0-9', alnum: 'a-zA-Z0-9', upper: 'A-Z', lower: 'a-z', space: '\\s', xdigit: '0-9A-Fa-f',
    word: '\\w', punct: '!-\\/:-@\\[-`{-~', blank: ' \\t', cntrl: '\\x00-\\x1f\\x7f', print: '\\x20-\\x7e', graph: '\\x21-\\x7e',
  };
  function translateRegex(pattern, flagMods) {
    let flags = '';
    if (flagMods.i) flags += 'i';
    if (flagMods.m) flags += 'm';
    if (flagMods.s) flags += 's';
    let p = String(pattern);
    // leading global inline flags (?i) (?is) … → JavaScript flags
    const lead = /^\(\?([imsx]+)\)/.exec(p);
    if (lead) {
      if (lead[1].includes('x')) fail('regex: PCRE extended mode (?x) is not supported');
      for (const f of lead[1]) if (!flags.includes(f)) flags += f;
      p = p.slice(lead[0].length);
    }
    const dotAll = flags.includes('s'), multi = flags.includes('m');
    let out = '';
    let inClass = false;
    for (let i = 0; i < p.length; i++) {
      const c = p[i];
      if (c === '\\') {
        const n = p[i + 1];
        if (n === undefined) fail('regex: trailing backslash');
        if (/[A-Za-z]/.test(n)) {
          if (n === 'x' && p[i + 2] === '{') fail('regex: PCRE \\x{…} escape is not supported');
          if (n === 'u' && !/^[0-9A-Fa-f]{4}$/.test(p.slice(i + 2, i + 6))) fail('regex: \\u without four hex digits');
          if (n === 'k' && p[i + 2] !== '<') fail('regex: PCRE \\k form not supported');
          if (n === 'c' && !/[A-Za-z]/.test(p[i + 2] || '')) fail('regex: bad \\c escape');
          if (!JS_ESCAPE_LETTERS.has(n)) fail('regex: PCRE escape \\' + n + ' has no JavaScript equivalent');
          if (n === 'v') { out += inClass ? PCRE_VSPACE : '[' + PCRE_VSPACE + ']'; i++; continue; }
        }
        out += c + n; i++;
        continue;
      }
      if (inClass) {
        if (c === '[' && p[i + 1] === ':') {
          const m = /^\[:(\^?)([a-z]+):\]/.exec(p.slice(i));
          if (!m || !POSIX_CLASS[m[2]] || m[1]) fail('regex: POSIX class ' + (m ? m[0] : '[:') + ' not supported');
          out += POSIX_CLASS[m[2]]; i += m[0].length - 1;
          continue;
        }
        if (c === '[') { out += '\\['; continue; }   // PCRE: literal [ inside a class
        if (c === ']') inClass = false;
        out += c;
        continue;
      }
      if (c === '[') {
        inClass = true; out += c;
        if (p[i + 1] === '^') { out += '^'; i++; }
        if (p[i + 1] === ']') { out += '\\]'; i++; }   // PCRE: ] first in a class is literal
        continue;
      }
      if (c === '(' && p[i + 1] === '?') {
        const rest = p.slice(i + 2);
        if (/^P</.test(rest)) { out += '(?<'; i += 3; continue; }
        if (/^P=(\w+)\)/.test(rest)) { const m = /^P=(\w+)\)/.exec(rest); out += '\\k<' + m[1] + '>'; i += 2 + m[0].length - 1; continue; }
        if (/^[:=!]|^<[=!]|^<\w/.test(rest)) { out += c; continue; }
        if (rest[0] === '>') fail('regex: atomic groups (?>…) are not supported');
        if (rest[0] === '#') fail('regex: (?#…) comments are not supported');
        if (rest[0] === '(') fail('regex: conditional groups are not supported');
        if (/^[imsx-]+[:)]/.test(rest)) fail('regex: inline flag groups inside the pattern are not supported');
        fail('regex: unsupported group (?' + rest.slice(0, 2) + '…');
      }
      if ((c === '+') && i > 0 && /[*+?}]/.test(p[i - 1]) && p[i - 2] !== '\\') fail('regex: possessive quantifiers are not supported');
      if (c === '.' && !dotAll) { out += '[^\\n]'; continue; }
      if (c === '$') { out += multi ? '(?![^\\n])' : '(?=\\n?$)'; continue; }
      if (c === '^' && multi) { out += '(?<![^\\n])'; continue; }
      out += c;
    }
    if (inClass) fail('regex: unterminated character class');
    let re;
    try { re = new RegExp(out, flags); } catch (e) { fail('regex: ' + e.message); }
    // Speed-up with the same yes/no answer: an unanchored search for a pattern that starts with `C+` or `C*` (C one
    // character or class) re-scans every position of a long run of C — quadratic on a 32k-character command line
    // (`\w+…` against a long word). If a match starts inside such a run, one also starts where the run starts (C+
    // just takes the extra characters), so only run starts need trying: prefix `(?<!C)`. Not applied when the atom is
    // inside a group (a backreference could see the difference). Kept only if this engine supports lookbehind.
    const m = LEADING_RUN.exec(out);
    if (m) { try { re = new RegExp('(?<!' + m[1] + ')' + out, flags); } catch (e) { /* keep the plain pattern */ } }
    return re;
  }
  const LEADING_RUN = /^(\\[dDwWsSnrtf]|\\[^A-Za-z0-9]|\[(?:\\[^]|[^\]\\])*\]|[^\\[\](){}|.*+?^$])[*+]\??(?![*+?{])/;

  // ── CIDR ──────────────────────────────────────────────────────────────────────────────────────────────────────
  function parseIPv4(s) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
    if (!m) return null;
    if (m.slice(1).some((x) => x.length > 1 && x[0] === '0')) return null;   // Python ipaddress: no leading zeros
    const b = m.slice(1).map(Number);
    if (b.some((x) => x > 255)) return null;
    return b;
  }
  function parseIPv6(s) {
    s = String(s).replace(/^\[|\]$/g, '').replace(/%.*$/, '');
    if (!/^[0-9A-Fa-f:.]+$/.test(s) || !s.includes(':')) return null;
    let tail = [];
    const v4 = /(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(s);
    if (v4) {
      const b = parseIPv4(v4[1]); if (!b) return null;
      tail = [(b[0] << 8) | b[1], (b[2] << 8) | b[3]];
      s = s.slice(0, -v4[1].length);
      if (s.endsWith(':') && !s.endsWith('::')) s = s.slice(0, -1);
    }
    const parts = s.split('::');
    if (parts.length > 2) return null;
    const grp = (x) => (x === '' ? [] : x.split(':'));
    const head = grp(parts[0]), back = parts.length === 2 ? grp(parts[1]) : [];
    if (head.concat(back).some((g) => !/^[0-9A-Fa-f]{1,4}$/.test(g))) return null;
    const total = head.length + back.length + tail.length;
    if (parts.length === 1 && total !== 8) return null;
    if (parts.length === 2 && total > 7) return null;
    const words = head.map((g) => parseInt(g, 16))
      .concat(new Array(8 - total).fill(0))
      .concat(back.map((g) => parseInt(g, 16)), tail);
    const bytes = [];
    for (const w of words) bytes.push(w >> 8, w & 255);
    return bytes;
  }
  function parseCidr(spec) {
    const [addr, lenS] = String(spec).trim().split('/');
    let bytes = parseIPv4(addr), v6 = false;
    if (!bytes) { bytes = parseIPv6(addr); v6 = true; }
    if (!bytes) fail('cidr: cannot parse ' + spec);
    const max = v6 ? 128 : 32;
    const len = lenS === undefined ? max : Number(lenS);
    if (lenS !== undefined && !/^\d+$/.test(lenS)) fail('cidr: bad prefix length in ' + spec);
    if (!Number.isInteger(len) || len < 0 || len > max) fail('cidr: bad prefix length in ' + spec);
    // an IPv4 event value is compared with an IPv6 network only when the network lies inside ::ffff:0:0/96
    // (IPv4-mapped space); Python's ipaddress never matches across versions otherwise
    const mapped = v6 && len >= 96 && bytes.slice(0, 10).every((x) => x === 0) && bytes[10] === 255 && bytes[11] === 255;
    return { v6, bytes, len, mapped };
  }
  function inCidr(c, value) {
    const s = String(value).trim();
    let bytes = c.v6 ? parseIPv6(s) : parseIPv4(s);
    if (!bytes && c.v6 && c.mapped) { const b4 = parseIPv4(s); if (b4) bytes = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255].concat(b4); }
    if (!bytes && !c.v6) { const b6 = parseIPv6(s); if (b6 && b6.slice(0, 10).every((x) => x === 0) && b6[10] === 255 && b6[11] === 255) bytes = b6.slice(12); }
    if (!bytes) return false;
    let bits = c.len;
    for (let i = 0; bits > 0; i++, bits -= 8) {
      const mask = bits >= 8 ? 255 : (0xff << (8 - bits)) & 255;
      if ((bytes[i] & mask) !== (c.bytes[i] & mask)) return false;
    }
    return true;
  }

  // ── event access ──────────────────────────────────────────────────────────────────────────────────────────────
  // A context lives for ONE match() call, so an event mutated between calls is always seen as it is now:
  //  • the keyword value list is rebuilt on every call that needs it;
  //  • `vals` (primitive value → { s, l }) is shared across calls per event object — a pure function of the
  //    primitive, it cannot go stale whatever happens to the event;
  //  • the case-insensitive key index (lowercase name → actual name) is reused across calls only after checking that
  //    the event still has exactly the same own keys in the same order; values are always read live from the event.
  const SHARED = typeof WeakMap === 'function' ? new WeakMap() : null;
  function ctxFor(event) {
    let sh = SHARED && SHARED.get(event);
    if (!sh) { sh = { vals: new Map(), keyList: null, keyIndex: null }; if (SHARED) SHARED.set(event, sh); }
    return { keys: null, vals: sh.vals, all: null, sh };
  }
  function keyIndex(event, ctx) {
    if (ctx.keys) return ctx.keys;
    const list = Object.keys(event), sh = ctx.sh;
    let same = sh.keyList !== null && sh.keyList.length === list.length;
    for (let i = 0; same && i < list.length; i++) if (sh.keyList[i] !== list[i]) same = false;
    if (!same) {
      const idx = new Map();
      for (const k of list) { const l = fold(k); if (!idx.has(l)) idx.set(l, k); }
      sh.keyList = list; sh.keyIndex = idx;
    }
    return (ctx.keys = sh.keyIndex);
  }
  const hasOwn = Object.prototype.hasOwnProperty;
  const NAME_FOLD = new Map();   // rule field name → folded (rule field names are a small, fixed set)
  function lookup(event, ctx, name) {
    if (hasOwn.call(event, name)) return event[name];
    let f = NAME_FOLD.get(name);
    if (f === undefined) { f = fold(String(name)); if (NAME_FOLD.size < 100000) NAME_FOLD.set(name, f); }
    const k = keyIndex(event, ctx).get(f);
    return k === undefined ? undefined : event[k];
  }
  // a field value as { s, l } (string and lowercase), or null when the field is absent or null
  function strVal(ctx, raw) {
    if (raw === undefined || raw === null) return null;
    if (typeof raw === 'object') return null;
    let v = ctx.vals.get(raw);
    if (!v) { const s = String(raw); v = { s, l: fold(s) }; ctx.vals.set(raw, v); }
    return v;
  }
  function allValues(event, ctx) {
    if (!ctx.all) {
      ctx.all = [];
      for (const k of Object.keys(event)) {
        const r = event[k];
        if (Array.isArray(r)) { for (const x of r) { const v = strVal(ctx, x); if (v) ctx.all.push(v); } } else {
          const v = strVal(ctx, r); if (v) ctx.all.push(v);
        }
      }
    }
    return ctx.all;
  }
  // apply a predicate over a raw field value (arrays: any element)
  function anyOf(ctx, raw, pred) {
    if (Array.isArray(raw)) { for (const x of raw) { const v = strVal(ctx, x); if (v && pred(v)) return true; } return false; }
    const v = strVal(ctx, raw);
    return v ? pred(v) : false;
  }
  const isEmpty = (raw) => raw === undefined || raw === null || raw === '' || (Array.isArray(raw) && raw.length === 0);

  // ── one field condition ───────────────────────────────────────────────────────────────────────────────────────
  // returns fn(event, ctx) → boolean. field === null means keyword search across every field value.
  function compileFieldCondition(key) {
    const parts = String(key).split('|');
    const field = parts[0] === '' ? null : parts[0];
    const mods = parts.slice(1);
    for (const m of mods) {
      if (NEEDS_PIPELINE.has(m)) fail("modifier '" + m + "' (placeholder) needs a pipeline");
      if (!SUPPORTED.has(m)) fail("unsupported modifier '" + m + "'");
    }
    checkCombination(mods);
    return { field, mods };
  }

  // The non-string modifiers decide the whole comparison, so anything else next to them would be silently ignored.
  // Refuse such rules (pySigma rejects these combinations) instead of matching something the author did not write.
  const CMP_MODS = ['gt', 'gte', 'lt', 'lte'];
  function checkCombination(mods) {
    const has = (m) => mods.includes(m);
    const only = (what, allowed) => {
      const extra = mods.filter((m) => !allowed.includes(m));
      if (extra.length) fail(what + ' cannot be combined with ' + extra.join('|'));
    };
    const cmp = CMP_MODS.filter(has);
    if (has('re')) only("modifier 're'", ['re', 'i', 'm', 's', 'all']);
    else if (has('i') || has('m') || has('s')) fail("regex flag modifier without 're'");
    else if (has('cidr')) only("modifier 'cidr'", ['cidr', 'all']);
    else if (cmp.length > 1) fail('more than one numeric comparison modifier');
    else if (cmp.length) only("modifier '" + cmp[0] + "'", [cmp[0], 'all']);
    else if (has('exists')) only("modifier 'exists'", ['exists']);
    else if (has('fieldref')) only("modifier 'fieldref'", ['fieldref', 'contains', 'startswith', 'endswith', 'all', 'cased']);
  }

  function valueList(v) { return Array.isArray(v) ? v : [v]; }

  // numeric comparisons accept decimal numbers only (an event value such as '0x20' is text, not 32)
  const DECIMAL = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;
  const asDecimal = (s) => { s = String(s).trim(); return DECIMAL.test(s) ? Number(s) : NaN; };

  // Build predicate(s) over a { s, l } value for ONE rule value, following the modifier chain in order.
  // Returns an array of alternatives (OR) — more than one for base64offset and for windash expanded before encoding.
  function compileValue(value, mods, keyword) {
    const has = (m) => mods.includes(m);
    const cased = has('cased');
    if (has('re')) {
      if (typeof value !== 'string') value = String(value);
      const re = translateRegex(value, { i: has('i'), m: has('m'), s: has('s') });
      return [(v) => re.test(v.s)];
    }
    if (has('cidr')) { const c = parseCidr(value); return [(v) => inCidr(c, v.s)]; }
    const cmp = CMP_MODS.filter(has);
    if (cmp.length) {
      const n = typeof value === 'number' ? value : typeof value === 'string' ? asDecimal(value) : NaN;
      if (!Number.isFinite(n)) fail(cmp[0] + ': value is not a decimal number');
      const op = cmp[0];
      return [(v) => {
        const x = asDecimal(v.s);
        if (Number.isNaN(x)) return false;
        return op === 'gt' ? x > n : op === 'gte' ? x >= n : op === 'lt' ? x < n : x <= n;
      }];
    }
    // string pipeline
    let variants = [typeof value === 'string' ? parseSigmaString(value) : String(value).split('')];
    let enc = null;
    let encoded = false;
    // the literal strings to encode: windash positions expand into every dash variant; a real wildcard is refused
    const plainsFor = (t, what) => {
      const p = expandToPlain(t);
      if (p === null) fail(what + ': value contains wildcards, which cannot be encoded');
      return p;
    };
    for (const m of mods) {
      switch (m) {
        case 'contains':
          variants = variants.map((t) => [].concat(t[0] === ANY ? [] : [ANY], t, t[t.length - 1] === ANY && t.length ? [] : [ANY]));
          break;
        case 'startswith':
          variants = variants.map((t) => t[t.length - 1] === ANY && t.length ? t : t.concat([ANY]));
          break;
        case 'endswith':
          variants = variants.map((t) => t[0] === ANY ? t : [ANY].concat(t));
          break;
        case 'windash':
          variants = variants.map(applyWindash);
          break;
        case 'utf16le': case 'utf16be': case 'utf16': case 'wide':
          if (enc) fail('two text encodings on one value');
          enc = m;
          break;
        case 'base64': case 'base64offset': {
          if (encoded) fail('base64 applied twice');
          const next = [];
          for (const t of variants) {
            for (const plain of plainsFor(t, m)) {
              const bytes = encodeBytes(plain, enc);
              if (m === 'base64') next.push(base64(bytes).split(''));
              else for (const s of base64offset(bytes)) next.push(s.split(''));
            }
          }
          variants = next; encoded = true; enc = null;
          break;
        }
        default: break;   // all / cased handled elsewhere
      }
    }
    if (enc) {   // an encoding without base64: the value is compared as its raw byte string
      const next = [];
      for (const t of variants) for (const plain of plainsFor(t, enc)) next.push(encodeBytes(plain, enc).map((b) => String.fromCharCode(b)));
      variants = next;
    }
    if (keyword) {   // keywords are a full-text search: contained anywhere unless anchored by a modifier
      if (!has('startswith') && !has('endswith') && !has('contains')) {
        variants = variants.map((t) => [].concat(t[0] === ANY ? [] : [ANY], t, t[t.length - 1] === ANY && t.length ? [] : [ANY]));
      }
    }
    return variants.map((t) => tokenMatcher(t, cased));
  }

  function compileCondition(field, mods, values) {
    const has = (m) => mods.includes(m);
    const list = valueList(values);
    if (list.length === 0) fail('empty value list for ' + (field || 'keyword'));
    if (list.some((x) => x !== null && typeof x === 'object')) fail('nested map/list as a value of ' + (field || 'keyword'));

    if (has('exists')) {
      if (field === null) fail('exists needs a field name');
      if (list.length !== 1) fail('exists takes one boolean');
      let want = list[0];
      if (typeof want === 'string' && /^(true|false)$/i.test(want)) want = want.toLowerCase() === 'true';
      if (typeof want !== 'boolean') fail('exists takes a boolean');
      return (ev, ctx) => { const r = lookup(ev, ctx, field); return (r !== undefined && r !== null) === want; };
    }

    if (has('fieldref')) {
      if (field === null) fail('fieldref needs a field name');
      const cased = has('cased');
      const how = has('contains') ? 'c' : has('startswith') ? 's' : has('endswith') ? 'e' : '=';
      const cmpAB = (a, b) => {
        const x = cased ? a.s : a.l, y = cased ? b.s : b.l;
        return how === '=' ? x === y : how === 'c' ? x.includes(y) : how === 's' ? x.startsWith(y) : x.endsWith(y);
      };
      const preds = list.map((ref) => {
        if (ref === null) fail('fieldref needs a field name');
        const refName = String(ref);
        // arrays on either side: any element against any element, like every other comparison
        return (ev, ctx) => {
          const rb = lookup(ev, ctx, refName);
          return anyOf(ctx, lookup(ev, ctx, field), (a) => anyOf(ctx, rb, (b) => cmpAB(a, b)));
        };
      });
      return combine(preds, has('all'));
    }

    const valuePreds = list.map((val) => {
      if (val === null) {
        if (field === null) fail('null keyword');
        return null;
      }
      const alts = compileValue(val, mods, field === null);
      return alts.length === 1 ? alts[0] : (v) => { for (const a of alts) if (a(v)) return true; return false; };
    });
    // `all` over a field: ONE value (one array element, for an array field) must satisfy every rule value
    if (field !== null && has('all') && valuePreds.length > 1 && valuePreds.every((p) => p !== null)) {
      return (ev, ctx) => anyOf(ctx, lookup(ev, ctx, field), (v) => { for (const p of valuePreds) if (!p(v)) return false; return true; });
    }
    const preds = valuePreds.map((p) => {
      if (p === null) return (ev, ctx) => isEmpty(lookup(ev, ctx, field));
      if (field === null) return (ev, ctx) => { for (const v of allValues(ev, ctx)) if (p(v)) return true; return false; };
      return (ev, ctx) => anyOf(ctx, lookup(ev, ctx, field), p);
    });
    return combine(preds, has('all'));
  }

  function combine(preds, all) {
    if (preds.length === 1) return preds[0];
    if (all) return (ev, ctx) => { for (const p of preds) if (!p(ev, ctx)) return false; return true; };
    return (ev, ctx) => { for (const p of preds) if (p(ev, ctx)) return true; return false; };
  }

  // a map → AND of its field conditions
  function compileMap(map) {
    const keys = Object.keys(map);
    if (keys.length === 0) fail('empty detection map');
    const preds = keys.map((k) => {
      const { field, mods } = compileFieldCondition(k);
      return compileCondition(field, mods, map[k]);
    });
    return combine(preds, true);
  }

  function compileIdentifier(name, def) {
    if (def === null || def === undefined) fail("detection identifier '" + name + "' is empty");
    if (Array.isArray(def)) {
      if (def.length === 0) fail("detection identifier '" + name + "' is an empty list");
      const preds = def.map((item) => {
        if (item !== null && typeof item === 'object' && !Array.isArray(item)) return compileMap(item);
        if (item === null || Array.isArray(item)) fail("detection identifier '" + name + "': unsupported list item");
        return compileCondition(null, [], item);   // keyword
      });
      return combine(preds, false);
    }
    if (typeof def === 'object') return compileMap(def);
    return compileCondition(null, [], def);        // a single keyword
  }

  // ── condition ─────────────────────────────────────────────────────────────────────────────────────────────────
  function tokenizeCondition(s) {
    const out = [];
    const re = /\s*(\(|\)|[^\s()]+)/g;
    let m;
    while ((m = re.exec(s))) out.push(m[1]);
    if (s.trim() && out.length === 0) fail('empty condition');
    return out;
  }
  function wildcardToRe(p) { return new RegExp('^' + p.split('*').map(escRe).join('.*') + '$'); }

  function parseCondition(str, names) {
    if (/\|/.test(str)) fail('aggregation / correlation conditions (|) are not supported');
    const toks = tokenizeCondition(str);
    let i = 0;
    const peek = () => toks[i];
    const low = (t) => (t === undefined ? undefined : t.toLowerCase());
    const next = () => toks[i++];
    function orExpr() {
      const items = [andExpr()];
      while (low(peek()) === 'or') { next(); items.push(andExpr()); }
      return items.length === 1 ? items[0] : { t: 'or', items };
    }
    function andExpr() {
      const items = [notExpr()];
      while (low(peek()) === 'and') { next(); items.push(notExpr()); }
      return items.length === 1 ? items[0] : { t: 'and', items };
    }
    function notExpr() {
      if (low(peek()) === 'not') { next(); return { t: 'not', item: notExpr() }; }
      return primary();
    }
    function primary() {
      const t = next();
      if (t === undefined) fail('condition ends unexpectedly');
      if (t === '(') {
        const e = orExpr();
        if (next() !== ')') fail('unbalanced parentheses in condition');
        return e;
      }
      if (t === ')') fail('unexpected ) in condition');
      const lt = t.toLowerCase();
      if (low(peek()) === 'of' && (lt === 'all' || lt === 'any' || /^\d+$/.test(t))) {
        next();
        const target = next();
        if (target === undefined || target === '(' || target === ')') fail("'of' without a target");
        let members;
        if (target.toLowerCase() === 'them') members = names.filter((n) => !n.startsWith('_'));
        else { const re = wildcardToRe(target); members = names.filter((n) => re.test(n)); }
        if (members.length === 0) fail("'" + t + ' of ' + target + "' matches no detection identifier");
        const need = lt === 'all' ? members.length : lt === 'any' ? 1 : Number(t);
        if (need < 1) fail("'0 of' is not valid");
        return { t: 'of', members: members.map((n) => names.indexOf(n)), need };
      }
      if (['and', 'or', 'not', 'of'].includes(lt)) fail("unexpected '" + t + "' in condition");
      if (t.includes('*')) fail("wildcard identifier '" + t + "' outside 'of'");
      const idx = names.indexOf(t);
      if (idx === -1) fail("condition references unknown identifier '" + t + "'");
      return { t: 'id', idx };
    }
    const ast = orExpr();
    if (i < toks.length) fail("unexpected '" + toks[i] + "' in condition");
    return ast;
  }

  function evalAst(node, get) {
    switch (node.t) {
      case 'id': return get(node.idx);
      case 'not': return !evalAst(node.item, get);
      case 'and': for (const x of node.items) if (!evalAst(x, get)) return false; return true;
      case 'or': for (const x of node.items) if (evalAst(x, get)) return true; return false;
      case 'of': {
        let n = 0, left = node.members.length;
        for (const m of node.members) {
          if (get(m)) n++;
          left--;
          if (n >= node.need) return true;
          if (n + left < node.need) return false;
        }
        return n >= node.need;
      }
      default: return false;
    }
  }

  // The identifiers that positively support the result. explain(node, want) is called only for a node whose value
  // is `want`; an identifier is collected when it is explained as TRUE. So `not f` never lists f (f is explained as
  // false or not at all), `a or not f` with a and f true lists only a, and in `(a and b) or c` with b false only c
  // is listed. A double negation (`not not a`) lists a.
  function explain(node, want, get, out) {
    switch (node.t) {
      case 'id': if (want) out[node.idx] = true; return;
      case 'not': explain(node.item, !want, get, out); return;
      case 'and': case 'or': {
        // and=true / or=false: every item has the value; and=false / or=true: the items that have it
        const every = (node.t === 'and') === want;
        for (const x of node.items) if (every || evalAst(x, get) === want) explain(x, want, get, out);
        return;
      }
      case 'of': if (want) for (const m of node.members) if (get(m)) out[m] = true; return;
      default:
    }
  }

  // ── public API ────────────────────────────────────────────────────────────────────────────────────────────────
  function compile(rule) {
    try {
      if (!rule || typeof rule !== 'object') fail('rule is not an object');
      if (rule.correlation) fail('correlation rules are not supported');
      const det = rule.detection;
      if (!det || typeof det !== 'object' || Array.isArray(det)) fail('rule has no detection map');
      if (det.condition === undefined || det.condition === null) fail('detection has no condition');
      const conds = Array.isArray(det.condition) ? det.condition : [det.condition];
      if (conds.some((c) => typeof c !== 'string')) fail('condition is not a string');
      if (det.timeframe !== undefined && conds.some((c) => /\|\s*count|\bnear\b/i.test(c))) fail('aggregation with timeframe is not supported');
      const names = Object.keys(det).filter((k) => !RESERVED_KEYS.has(k));
      if (names.length === 0) fail('detection has no identifiers');
      const preds = names.map((n) => compileIdentifier(n, det[n]));
      const asts = conds.map((c) => parseCondition(c, names));
      const ast = asts.length === 1 ? asts[0] : { t: 'or', items: asts };
      const n = names.length;
      const memo = new Array(n);
      const gen = new Uint32Array(n);
      let g = 0;
      function match(event) {
        if (!event || typeof event !== 'object') return null;
        const ctx = ctxFor(event);
        g = (g + 1) >>> 0;
        if (g === 0) { gen.fill(0); g = 1; }   // wrapped after 2^32 calls: clear so no stale generation can match
        const get = (idx) => {
          if (gen[idx] !== g) { memo[idx] = !!preds[idx](event, ctx); gen[idx] = g; }
          return memo[idx];
        };
        if (!evalAst(ast, get)) return null;
        const pos = new Array(n).fill(false);
        explain(ast, true, get, pos);
        const selections = [];
        for (let k = 0; k < n; k++) if (pos[k]) selections.push(names[k]);
        return { selections };
      }
      const api = { ok: true, match, identifiers: names.slice() };
      // test hook: set the generation counter (to exercise the 2^32 wrap)
      Object.defineProperty(api, '_setGeneration', { value: (x) => { g = x >>> 0; }, enumerable: false });
      return api;
    } catch (e) {
      if (e instanceof Unsupported) return { ok: false, reason: e.message };
      return { ok: false, reason: 'compile error: ' + (e && e.message ? e.message : String(e)) };
    }
  }

  function logsourceMatches(ruleLs, eventLs) {
    const r = ruleLs || {}, e = eventLs || {};
    for (const k of ['product', 'category', 'service']) {
      const want = r[k];
      if (want === undefined || want === null || want === '') continue;
      const have = e[k];
      if (have === undefined || have === null || have === '') return false;
      if (String(want).toLowerCase() !== String(have).toLowerCase()) return false;
    }
    return true;
  }

  const api = { compile, logsourceMatches, SUPPORTED_MODIFIERS: SUPPORTED_MODIFIERS.slice() };
  // exposed for unit tests only
  api._internal = { parseSigmaString, base64, base64offset, utf16Bytes, utf8Bytes, translateRegex, parseCidr, inCidr, tokenMatcher, applyWindash, fold, TOKENS: { ANY, ONE, DASH } };
  api.SigmaEval = api;   // so both require(…) and require(…).SigmaEval work in Node
  global.SigmaEval = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : this);
