/*
 * cybersim-telemetry.js — SYNTHETIC log events for one Cyber Simulation move, and matching them against the public
 * SigmaHQ rule set (step 13, option 3). Global `CyberTelemetry`. Pure: no DOM, no network, no clock, no randomness.
 * Loads in the browser (window.CyberTelemetry, needs window.SigmaEval for indexRules) and in Node (module.exports).
 *
 *   CyberTelemetry.eventsFor(input, opts) → { events: [Event], notes: [string] }
 *   CyberTelemetry.indexRules(rules, opts?) → compiled   (compile every rule once with SigmaEval, bucket by logsource)
 *   CyberTelemetry.matchRules(events, compiled, opts) → [ { eventIndex, rule, selections, tagged } ]
 *   CyberTelemetry.distinctRules(matches) → the first hit of each distinct rule, in matchRules' order
 *   CyberTelemetry.FRAMING   — the one-sentence honesty note
 *
 * HONESTY / SAFETY (load-bearing — see STEP13-OPTION3-SPEC.md):
 *  - Nothing is executed and nothing is captured. Every event is COMPOSED from the illustrative command text or the
 *    behaviour prose of js/cybersim-playbook.js, in the documented field layout of a real log source (Sysmon, Windows
 *    Security / System, Sysmon for Linux, Zeek, W3C web access log). Each event carries `synthetic: true` and each
 *    `line` starts with "[synthetic]".
 *  - Where no honest event exists (the activity runs off the estate, or its log source is outside the pulled rule
 *    set, or the technique class has no SigmaHQ telemetry) NO event is made and a note says why.
 *  - Non-weaponised: events describe telemetry of behaviour (an lsass handle open, an RC4 service-ticket request, a
 *    log-cleared record). No payloads, exploit strings, credentials or hashes. Placeholders (<user>, <target> …)
 *    stay as they are.
 *  - Documentation-reserved values only: external parties 203.0.113.0/24 (attacker) and 198.51.100.0/24 (C2 / exfil
 *    destination, RFC 5737), internal elements 10.0.0.0/8, names under corp.example / example.net (RFC 2606).
 *  - Deterministic: timestamps = opts.baseTime + a fixed per-step and per-event offset; ids / ports / IPs come from
 *    a hash of the element label. Same input → byte-identical output.
 *  - A BLOCKED move (input.result 'blocked…') is composed in its failed / refused form, chosen by what the blocking
 *    controls (input.blockers) really do (BLOCK_MECH): a 403 only for a WAF / IPS, a 4625 only for an account control,
 *    no process-creation event only for execution prevention, an RC4 refusal only for AES-only Kerberos, an lsass
 *    refusal only for a credential-protection control, NXDOMAIN only for DNS filtering, an S0 drop only for an egress
 *    filter. Any other control gets the 'other' form: nothing is composed for the blocked action and a note says the
 *    control logs the block in its own format. Never a success form for the blocked action; the blocked note comes
 *    first (notes are ordered by importance; the analyst console shows only the first two).
 *  - When the element's type / label names its OS, only that OS's events are composed; otherwise a note says the
 *    Windows events assume a Windows host, or that one element gets both Windows and Linux events.
 *  - A rule match means "this public rule matches this synthetic event" — never that the user has the rule deployed,
 *    that their logging captures the event, or that a real attack would look like this.
 */
(function (global) {
  'use strict';

  var FRAMING = 'Synthetic telemetry: these events are composed from the illustrative commands and behaviour for this '
    + 'move, never captured from any system, and a Sigma match only means a public SigmaHQ rule matches this synthetic '
    + 'event — not that you have that rule deployed, that your logging records it, or that a real attack would look like this.';

  var DEFAULT_BASE = Date.UTC(2026, 0, 1, 9, 0, 0);
  var STEP_MS = 60000;          // fixed offset per walk step
  var EVENT_MS = 5000;          // fixed offset per event within a step
  var DOMAIN_NB = 'CORP';       // NetBIOS domain of the synthetic estate
  var DOMAIN_DNS = 'corp.example';
  var ATTACKER_IP = '203.0.113.10';   // RFC 5737 TEST-NET-3
  var C2_NAME = 'c2.example.net';     // RFC 2606
  var C2_IP = '198.51.100.23';        // RFC 5737 TEST-NET-2
  var EXFIL_IP = '198.51.100.77';     // RFC 5737 TEST-NET-2
  var SYS32 = 'C:\\Windows\\System32\\';
  var TEMP_TOOL = 'C:\\Users\\<user>\\AppData\\Local\\Temp\\<tool>.exe';   // an unnamed tool — no real tool name
  var MS_COMPANY = 'Microsoft Corporation';
  var MS_PRODUCT = 'Microsoft\u00ae Windows\u00ae Operating System';

  var ENTERPRISE_TACTICS = ['reconnaissance', 'resource-development', 'initial-access', 'execution', 'persistence',
    'privilege-escalation', 'defense-evasion', 'credential-access', 'discovery', 'lateral-movement', 'collection',
    'command-and-control', 'exfiltration', 'impact'];
  var NON_ENTERPRISE_DOMAINS = { 'ics-attack': 'ICS', 'mobile-attack': 'mobile', 'atlas': 'AI systems' };
  var MAX_MS = 8.64e15;                 // the ECMAScript Date range (±100,000,000 days)
  var SAFE_MS = MAX_MS - 1e10;          // headroom for the per-event offsets of one move

  // Note priority: the console shows only the first two notes, so they are ordered by how much they change what the
  // events mean. Equal priorities keep their composition order.
  var P_BLOCKED = 0;   // the move was blocked — the events show the refused attempt
  var P_OS = 1;        // which operating system the events assume / skip
  var P_WHY = 2;       // why an entry produced no event
  var P_WHERE = 3;     // which host writes which event
  var P_DETAIL = 4;    // representative records, audit-policy conditions, omitted sensors
  var P_SYNTH = 5;     // the generic "all events are synthetic" reminder (the console shows its own)

  // An element's operating system, only when its type or label clearly names one.
  var WIN_OS = /\bwindows\b|\bwin(?:7|8|10|11|xp|nt|20\d\d)\b|\bwin[ -](?:server|10|11)\b/i;
  // distribution names that are also ordinary words (rocky, alpine, fedora, suse) only count with "linux" after them
  var LINUX_OS = /\b(?:linux|ubuntu|debian|rhel|red ?hat(?: enterprise)?|centos|sles|almalinux|unix|(?:rocky|alpine|fedora|open ?suse|suse) linux)\b/i;
  function osOf(elemType, label) {
    var s = (typeof elemType === 'string' ? elemType : '') + ' ' + (typeof label === 'string' ? label : '');
    var w = WIN_OS.test(s), l = LINUX_OS.test(s);
    return w && !l ? 'windows' : l && !w ? 'linux' : null;
  }

  // ── Windows binaries (first token → image + OriginalFileName as Sysmon reports them) ─────────────────────────────
  var WIN = {
    whoami: { image: SYS32 + 'whoami.exe', ofn: 'whoami.exe' },
    net: { image: SYS32 + 'net.exe', ofn: 'net.exe' },
    net1: { image: SYS32 + 'net1.exe', ofn: 'net1.exe' },
    systeminfo: { image: SYS32 + 'systeminfo.exe', ofn: 'sysinfo.exe' },
    schtasks: { image: SYS32 + 'schtasks.exe', ofn: 'schtasks.exe' },
    powershell: { image: SYS32 + 'WindowsPowerShell\\v1.0\\powershell.exe', ofn: 'PowerShell.EXE' },
    pwsh: { image: 'C:\\Program Files\\PowerShell\\7\\pwsh.exe', ofn: 'pwsh.dll', company: MS_COMPANY, product: 'PowerShell' },
    cmd: { image: SYS32 + 'cmd.exe', ofn: 'Cmd.Exe' },
    // Company omitted for PsExec: its real version-info string names a public web host, which the events never carry
    psexec: { image: 'C:\\Tools\\PsExec.exe', ofn: 'psexec.c', company: null, product: 'Sysinternals PsExec' },
    ipconfig: { image: SYS32 + 'ipconfig.exe', ofn: 'ipconfig.exe' },
    nltest: { image: SYS32 + 'nltest.exe', ofn: 'nltestrk.exe' },
    tasklist: { image: SYS32 + 'tasklist.exe', ofn: 'tasklist.exe' },
    netstat: { image: SYS32 + 'NETSTAT.EXE', ofn: 'netstat.exe' },
    reg: { image: SYS32 + 'reg.exe', ofn: 'reg.exe' },
    sc: { image: SYS32 + 'sc.exe', ofn: 'sc.exe' },
    wmic: { image: SYS32 + 'wbem\\WMIC.exe', ofn: 'wmic.exe' },
  };
  // ── Unix commands (first token → image) ───────────────────────────────────────────────────────────────────────────
  var UNIX = {
    bash: '/usr/bin/bash', sh: '/usr/bin/sh', zsh: '/usr/bin/zsh', python3: '/usr/bin/python3', python: '/usr/bin/python3',
    perl: '/usr/bin/perl', sudo: '/usr/bin/sudo', crontab: '/usr/bin/crontab', curl: '/usr/bin/curl', wget: '/usr/bin/wget',
    id: '/usr/bin/id', uname: '/usr/bin/uname', cat: '/usr/bin/cat', ls: '/usr/bin/ls', ps: '/usr/bin/ps',
    hostname: '/usr/bin/hostname', ss: '/usr/bin/ss',
  };
  // commands that run on the ATTACKER's own machine — nothing on the estate logs them
  var OFF_ESTATE = { theharvester: 1, whois: 1, amass: 1, dig: 1, shodan: 1, recon_ng: 1 };

  // ── deterministic helpers ─────────────────────────────────────────────────────────────────────────────────────────
  function fnv(str) {
    var h = 0x811c9dc5;
    str = String(str);
    for (var i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
    return h >>> 0;
  }
  // NetBIOS-style name (≤ 15 chars). When the label does not fit, or the normalisation drops characters other than
  // single spaces, 11 chars + '-' + 3 hex digits of the label's hash keep distinct labels distinct
  // ("Domain Controller 01" / "… 02" → DOMAIN-CONT-xxx / DOMAIN-CONT-yyy).
  function hostName(label) {
    label = typeof label === 'string' ? label : '';
    var h = label.toUpperCase().replace(/[^A-Z0-9]+/g, '-').replace(/^-+|-+$/g, '');
    if (!h) return 'HOST';
    var lossless = label.trim().toUpperCase().replace(/ /g, '-') === h;
    if (h.length <= 15 && lossless) return h;
    var tag = ('00' + (fnv('host:' + label) & 0xfff).toString(16).toUpperCase()).slice(-3);
    return h.slice(0, 11).replace(/-+$/, '') + '-' + tag;
  }
  function internalIp(seed) {
    var h = fnv('ip:' + seed);
    return '10.' + ((h >>> 16) & 255) + '.' + ((h >>> 8) & 255) + '.' + (1 + ((h & 255) % 254));
  }
  function port(seed) { return 49152 + (fnv('port:' + seed) % 16000); }          // ephemeral range
  function pid(seed) { return 4 * (250 + (fnv('pid:' + seed) % 4000)); }           // Windows PIDs are multiples of 4
  function hex(n, w) { var s = (n >>> 0).toString(16); while (s.length < w) s = '0' + s; return s; }
  function guid(seed) {
    var a = fnv('g1:' + seed), b = fnv('g2:' + seed), c = fnv('g3:' + seed), d = fnv('g4:' + seed);
    return '{' + hex(a, 8) + '-' + hex(b >>> 16, 4) + '-' + hex(b & 0xffff, 4) + '-' + hex(c >>> 16, 4) + '-'
      + hex(c & 0xffff, 4) + hex(d, 8) + '}';
  }
  var B62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
  function zeekUid(seed) {
    var s = 'C';
    for (var i = 0; s.length < 18; i++) {
      var h = fnv('uid:' + i + ':' + seed);
      for (var k = 0; k < 4 && s.length < 18; k++) { s += B62[h % 62]; h = Math.floor(h / 62); }
    }
    return s;
  }
  function iso(ms) { return new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z'); }
  function utcTime(ms) { return new Date(ms).toISOString().replace('T', ' ').replace('Z', ''); }   // Sysmon UtcTime
  function zeekTs(ms) { return (ms / 1000).toFixed(6); }
  function xmlEsc(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
  // Quote a value the way a Windows command line does: backslashes are literal except in a run that ends at a quote or
  // at the end of the value, which is doubled — so `HKLM\Software\` renders "HKLM\Software\\" and paths stay readable.
  function q(v) {
    return '"' + String(v).replace(/(\\*)("|$)/g, function (_, bs, qt) { return bs + bs + (qt ? '\\"' : ''); }) + '"';
  }
  function kv(fields, keys) {
    return keys.filter(function (k) { return fields[k] !== undefined && fields[k] !== null; })
      .map(function (k) { return k + '=' + (typeof fields[k] === 'number' ? String(fields[k]) : q(fields[k])); }).join(' ');
  }
  function firstToken(cmd) {
    var t = String(cmd).trim().split(/\s+/)[0] || '';
    return t.replace(/^.*[\\/]/, '').toLowerCase().replace(/\.exe$/, '');
  }
  // a shell comment is not part of the process's argv: `crontab -e  # add <command>` runs as `crontab -e`
  function stripShellComment(cmd) { return String(cmd).replace(/\s+#.*$/, '').trim(); }

  // ── the per-move composer ─────────────────────────────────────────────────────────────────────────────────────────
  // How a blocking ATT&CK mitigation shows in logs depends on WHAT it does (step 13). Each id lists the block MECHANISMS
  // it really has; a composer claims a mechanism (a WAF 403, execution prevention, an RC4 refusal, an lsass refusal, a
  // DNS refusal, an egress drop …) only when a blocker with that mechanism is present. Otherwise — and for ids not in
  // this table — the 'other' form applies: the attempt is shown only as far as it is logged before the block, nothing
  // is composed for the blocked action itself, and a note says the control logs the block in its own format.
  //   exec        stops a binary before it runs (application control, AV / EDR, code signing, exploit protection)
  //   lsass       refuses a process handle on lsass (LSA protection, credential access protection, an EDR)
  //   waf         refuses a web request at the edge (a WAF / IPS in front of the web server)
  //   drop        filters / drops the connection (firewall, IPS, segmentation)
  //   dns         refuses to resolve the name (protective DNS / web-content filtering)
  //   inspect     inspects the session and stops it (network DLP, SSL/TLS inspection)
  //   unreachable the remote service is not reachable on the element (disabled / access-limited)
  //   feature     the feature the command needs is disabled or removed
  //   auth        refuses the logon, ticket or privileged action; rc4: AES-only Kerberos refuses an RC4 ticket;
  //   pwpolicy    password policy: the ticket is still issued, only offline cracking fails
  //   patched     the software is patched / configured, so the weakness the attempt needs is not there
  var BLOCK_MECH = {
    M1038: ['exec'], M1045: ['exec'], M1049: ['exec'],
    M1040: ['exec', 'lsass'],                 // Behavior Prevention on Endpoint (an EDR)
    M1050: ['exec', 'waf'],                   // Exploit Protection — ATT&CK names web application firewalls under it (T1190)
    M1043: ['lsass'], M1025: ['lsass'],       // Credential Access Protection, Privileged Process Integrity
    M1037: ['drop', 'waf'], M1031: ['drop', 'waf'], M1030: ['drop'],
    M1021: ['dns'],                           // Restrict Web-Based Content — blocks the domain
    M1057: ['inspect'], M1020: ['inspect'],   // Data Loss Prevention (network egress), SSL/TLS Inspection
    M1035: ['unreachable'], M1042: ['unreachable', 'feature'],
    M1026: ['auth'], M1032: ['auth'], M1018: ['auth'], M1036: ['auth'], M1015: ['auth'], M1022: ['auth'],
    M1024: ['auth'], M1028: ['auth'], M1052: ['auth'],
    M1027: ['auth', 'pwpolicy'], M1041: ['auth', 'rc4'],
    M1051: ['patched'], M1054: ['patched'],
  };
  var NET_MECHS = ['waf', 'drop', 'dns', 'inspect', 'unreachable'];
  // how the named control logs the lsass refusal it makes
  var LSASS_BY = { M1025: 'LSA protection / RunAsPPL', M1043: 'credential access protection, e.g. Credential Guard',
    M1040: 'endpoint behaviour prevention, an EDR' };
  function Composer(input, opts) {
    this.input = input;
    // a finite baseTime outside the Date range falls back to the default; a huge step is clamped into the range
    var base = opts && typeof opts.baseTime === 'number' && isFinite(opts.baseTime) && Math.abs(opts.baseTime) <= SAFE_MS
      ? opts.baseTime : DEFAULT_BASE;
    var step = Number.isSafeInteger(input.step) && input.step >= 0 ? input.step : 0;
    this.step = step;
    this.t0 = Math.max(-SAFE_MS, Math.min(SAFE_MS, base + step * STEP_MS));
    this.seq = 0;
    this.label = typeof input.label === 'string' ? input.label : (typeof input.label === 'number' && isFinite(input.label) ? String(input.label) : '');
    this.host = hostName(this.label);
    this.fqdn = this.host + '.' + DOMAIN_DNS;
    this.ip = internalIp(this.label || this.host);
    this.srcIp = internalIp(this.label + '|src-host');   // the one <src-host> of a lateral move
    this.os = osOf(input.elemType, this.label);          // 'windows' | 'linux' | null (not named)
    this.blocked = typeof input.result === 'string' && /^blocked/.test(input.result);
    // the blocking controls (ATT&CK M-ids). None given → every blocked form applies (the caller did not say which).
    this.blockers = Array.isArray(input.blockers) ? input.blockers.filter(function (x) { return typeof x === 'string' && /^M\d{4}$/.test(x); }) : [];
    this.blockKinds = {};        // mechanism → [the blocker ids that have it]
    var kinds = this.blockKinds;
    this.blockers.forEach(function (m) {
      (Object.prototype.hasOwnProperty.call(BLOCK_MECH, m) ? BLOCK_MECH[m] : ['other']).forEach(function (k) {
        (kinds[k] = kinds[k] || []).push(m);
      });
    });
    this.blockedFeature = [];    // commands not run because the feature they need is removed
    this.proseOnly = [];         // prose entries with nothing composable (worded once the whole move is composed)
    this.ranAnyway = [];         // commands that still run (and are logged) because the block is not an execution control
    this.blockedParts = [];      // what the blocked form shows, for the first note
    this.blockedProc = {};       // { windows: [cmd], linux: [cmd] } — process executions prevented
    this.events = [];
    this.notes = [];
    this.otherParts = [];        // what the 'other' form leaves out (one shared note tail)
    this.webFormat = null;       // 'iis-assumed' | 'combined' — which access-log format was used
  }
  Composer.prototype.time = function () { this.seq++; return this.t0 + this.seq * EVENT_MS; };
  Composer.prototype.note = function (s, prio) {
    for (var i = 0; i < this.notes.length; i++) if (this.notes[i].t === s) return;
    this.notes.push({ t: s, p: typeof prio === 'number' ? prio : P_DETAIL, i: this.notes.length });
  };
  /** blocked by a control with this mechanism (or by unspecified controls, when the caller gave none) */
  Composer.prototype.blockedAs = function (kind) {
    return this.blocked && (!this.blockers.length || !!this.blockKinds[kind]);
  };
  /** ' (M1037, M1031)' — the blockers with this mechanism, for the note; '' when the caller named none */
  Composer.prototype.by = function (kind) {
    var ids = this.blockKinds[kind] || [];
    if (ids.length) (this.blockedPartsUsed = this.blockedPartsUsed || {})[kind] = true;
    return ids.length ? ' (' + ids.join(', ') + ')' : '';
  };
  /** the 'other' form: no mechanism this composer can show — the blocked action itself is not composed */
  Composer.prototype.otherBlock = function (what) {
    if (this.otherParts.indexOf(what) === -1) this.otherParts.push(what);
  };
  Composer.prototype.blockedShows = function (s) { if (this.blockedParts.indexOf(s) === -1) this.blockedParts.push(s); };
  Composer.prototype.sortedNotes = function () {
    return this.notes.slice().sort(function (a, b) { return a.p - b.p || a.i - b.i; }).map(function (n) { return n.t; });
  };
  Composer.prototype.push = function (ev) { ev.synthetic = true; this.events.push(ev); return ev; };
  Composer.prototype.seed = function (s) { return this.label + '|' + this.step + '|' + this.seq + '|' + s; };

  function winBase(provider, channel, eventId, computer, ms, recordSeed) {
    return { EventID: eventId, Provider_Name: provider, Channel: channel, Computer: computer,
      EventRecordID: 10000 + (fnv('rec:' + recordSeed) % 900000), TimeCreated: new Date(ms).toISOString() };
  }

  // Sysmon EID 1 (process creation) on a Windows element
  // parent: { image, cmd, guid?, pid? } — a parent composed in this move passes its own ProcessGuid / ProcessId so the
  // tree links; otherwise the parent is the element's one interactive shell for this step (same guid / pid each time).
  // The logon session (LogonGuid / LogonId) is one per host.
  // elevated: the command needs an elevated (High-integrity) session — its split-token logon session differs too.
  Composer.prototype.sysmon1 = function (cmd, bin, parent, from, onHost, elevated) {
    var ms = this.time(), host = onHost || this.host, fqdn = onHost ? onHost + '.' + DOMAIN_DNS : this.fqdn;
    var hostSeed = onHost || this.label, shellSeed = hostSeed + '|' + this.step + '|parent|' + parent.image;
    var f = winBase('Microsoft-Windows-Sysmon', 'Microsoft-Windows-Sysmon/Operational', 1, fqdn, ms, this.seed(cmd));
    f.RuleName = '-';
    f.UtcTime = utcTime(ms);
    f.ProcessGuid = guid(this.seed('p:' + cmd));
    f.ProcessId = pid(this.seed('p:' + cmd));
    f.Image = bin.image;
    if (bin.company !== null) f.Company = bin.company || MS_COMPANY;
    f.Product = bin.product || MS_PRODUCT;
    f.OriginalFileName = bin.ofn;
    f.CommandLine = cmd;
    f.CurrentDirectory = 'C:\\Users\\<user>\\';
    f.User = DOMAIN_NB + '\\<user>';
    f.LogonGuid = guid(hostSeed + (elevated ? '|logon-elevated' : '|logon'));
    f.LogonId = '0x' + hex(fnv(hostSeed + (elevated ? '|logon-elevated' : '|logon')) & 0xffffff, 6);
    f.TerminalSessionId = 1;
    f.IntegrityLevel = elevated ? 'High' : 'Medium';
    f.ParentProcessGuid = parent.guid || guid(shellSeed);
    f.ParentProcessId = parent.pid || pid(shellSeed);
    f.ParentImage = parent.image;
    f.ParentCommandLine = parent.cmd;
    f.ParentUser = DOMAIN_NB + '\\<user>';
    return this.push({
      kind: 'sysmon-1', source: 'Sysmon \u00b7 Event ID 1 (process creation)',
      logsource: { product: 'windows', category: 'process_creation', service: 'sysmon' }, os: 'windows', host: host,
      fields: f, from: from,
      line: '[synthetic] ' + iso(ms) + ' ' + host + ' Sysmon EID=1 ' + kv(f, ['Image', 'CommandLine', 'ParentImage', 'User', 'IntegrityLevel']),
    });
  };

  Composer.prototype.security = function (eventId, provider, title, extra, keys, from, onHost) {
    var ms = this.time(), host = onHost || this.host, fqdn = onHost ? onHost + '.' + DOMAIN_DNS : this.fqdn;
    var f = winBase(provider, 'Security', eventId, fqdn, ms, this.seed('sec' + eventId));
    Object.keys(extra).forEach(function (k) { f[k] = extra[k]; });
    return this.push({
      kind: 'security-' + eventId, source: 'Windows Security \u00b7 Event ID ' + eventId + ' (' + title + ')',
      logsource: { product: 'windows', service: 'security' }, os: 'windows', host: host, fields: f, from: from,
      line: '[synthetic] ' + iso(ms) + ' ' + host + ' ' + provider + ' EID=' + eventId + ' ' + kv(f, keys),
    });
  };

  // A network logon on this element from the move's one source host (<src-host>, one IP per move). When an account
  // control blocked the move the logon is REFUSED: Security 4625 instead of 4624, shown as "logon type not granted"
  // (0xC000015B) — the failure a deny-logon policy writes. A refused RDP logon is also type 3 (NLA runs first).
  /** a network / perimeter control filters the connection before any logon reaches this element */
  Composer.prototype.filtered = function () {
    this.blockedShows('the connection is filtered before it reaches this element, so no logon event is written here; the '
      + 'filtering control' + (this.by('drop') || ' (firewall / IPS / segmentation)') + ' logs the drop in its own format, which is not composed');
  };
  /** the remote service is disabled or limited on this element: the connection never gets to a logon */
  Composer.prototype.unreachable = function (what) {
    // said once per move; a second unreachable part only adds what it means for that part
    if (this.unreachableSaid) { this.blockedShows(what); return; }
    this.unreachableSaid = true;
    this.blockedShows('the remote service is not reachable on this element — disabled or access-limited by the blocking '
      + 'control' + this.by('unreachable') + ' — so ' + what);
  };
  Composer.prototype.logon4625 = function (logonType, from) {
    this.blockedShows('the logon is refused — Security 4625 (Status 0xC000015B, logon type not granted) instead of a 4624 success');
    return this.security(4625, 'Microsoft-Windows-Security-Auditing', 'an account failed to log on', {
      SubjectUserSid: 'S-1-0-0', SubjectUserName: '-', SubjectDomainName: '-', SubjectLogonId: '0x0',
      TargetUserSid: 'S-1-0-0', TargetUserName: '<user>', TargetDomainName: DOMAIN_NB,
      Status: '0xc000015b', FailureReason: '%%2308', SubStatus: '0x0',
      LogonType: logonType, LogonProcessName: 'NtLmSsp ', AuthenticationPackageName: 'NTLM',
      WorkstationName: '<src-host>', TransmittedServices: '-', LmPackageName: '-', KeyLength: 0,
      ProcessId: '0x0', ProcessName: '-', IpAddress: this.srcIp, IpPort: port(this.seed('peer')),
    }, ['LogonType', 'TargetUserName', 'TargetDomainName', 'Status', 'FailureReason', 'WorkstationName', 'IpAddress'], from);
  };
  Composer.prototype.logon4624 = function (logonType, from) {
    var rdp = logonType === 10;
    var peerIp = this.srcIp;
    // a RemoteInteractive (type 10) logon is reported by the local system (winlogon / termsrv), not the null subject
    return this.security(4624, 'Microsoft-Windows-Security-Auditing', 'an account was successfully logged on', {
      SubjectUserSid: rdp ? 'S-1-5-18' : 'S-1-0-0', SubjectUserName: rdp ? this.host + '$' : '-',
      SubjectDomainName: rdp ? DOMAIN_NB : '-', SubjectLogonId: rdp ? '0x3e7' : '0x0',
      TargetUserName: '<user>', TargetDomainName: DOMAIN_NB,
      TargetLogonId: '0x' + hex(fnv(this.seed('tl' + logonType)) & 0xffffff, 6),
      LogonType: logonType,
      LogonProcessName: rdp ? 'User32 ' : 'NtLmSsp ',
      AuthenticationPackageName: rdp ? 'Negotiate' : 'NTLM',
      WorkstationName: '<src-host>',
      LmPackageName: rdp ? '-' : 'NTLM V2',
      KeyLength: rdp ? 0 : 128,
      ProcessId: rdp ? '0x' + hex(pid(this.seed('winlogon')), 3) : '0x0',
      ProcessName: rdp ? SYS32 + 'svchost.exe' : '-',
      IpAddress: peerIp, IpPort: rdp ? 0 : port(this.seed('peer')),
      ImpersonationLevel: '%%1833',
    }, ['LogonType', 'TargetUserName', 'TargetDomainName', 'AuthenticationPackageName', 'WorkstationName', 'IpAddress'], from);
  };

  Composer.prototype.service7045 = function (from) {
    var ms = this.time();
    var f = winBase('Service Control Manager', 'System', 7045, this.fqdn, ms, this.seed('7045'));
    f.ServiceName = 'PSEXESVC';
    f.ImagePath = '%SystemRoot%\\PSEXESVC.exe';
    f.ServiceType = 'user mode service';
    f.StartType = 'demand start';
    f.AccountName = 'LocalSystem';
    return this.push({
      kind: 'system-7045', source: 'Windows System \u00b7 Event ID 7045 (service installed)',
      logsource: { product: 'windows', service: 'system' }, os: 'windows', host: this.host, fields: f, from: from,
      line: '[synthetic] ' + iso(ms) + ' ' + this.host + ' Service Control Manager EID=7045 ' + kv(f, ['ServiceName', 'ImagePath', 'ServiceType', 'StartType', 'AccountName']),
    });
  };

  Composer.prototype.linuxProc = function (cmdline, image, from) {
    var ms = this.time();
    var f = {
      EventID: 1, Provider_Name: 'Linux-Sysmon', Channel: 'Linux-Sysmon/Operational', Computer: this.host,
      RuleName: '-', UtcTime: utcTime(ms),
      ProcessGuid: guid(this.seed('lp:' + cmdline)), ProcessId: 1000 + (fnv(this.seed('lpid:' + cmdline)) % 60000),
      Image: image, FileVersion: '-', Description: '-', Product: '-', Company: '-', OriginalFileName: '-',
      CommandLine: cmdline, CurrentDirectory: '/home/<user>', User: '<user>',
      LogonGuid: guid(this.label + '|llogon'), LogonId: 1000 + (fnv(this.label + '|uid') % 9000), TerminalSessionId: 3,
      IntegrityLevel: 'no level', Hashes: '-',
      // the element's one interactive bash for this step
      ParentProcessGuid: guid(this.label + '|' + this.step + '|bash'), ParentProcessId: 1000 + (fnv(this.label + '|' + this.step + '|bash') % 60000),
      ParentImage: UNIX.bash, ParentCommandLine: '-bash', ParentUser: '<user>',
    };
    return this.push({
      kind: 'linux-process', source: 'Sysmon for Linux \u00b7 Event ID 1 (process creation)',
      logsource: { product: 'linux', category: 'process_creation' }, os: 'linux', host: this.host, fields: f, from: from,
      line: '[synthetic] ' + iso(ms) + ' ' + this.host + ' Linux-Sysmon EID=1 ' + kv(f, ['Image', 'CommandLine', 'ParentImage', 'User', 'CurrentDirectory']),
    });
  };

  // Zeek conn.log — tab-separated in conn.log's field order
  var CONN_FIELDS = ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'proto', 'service', 'duration',
    'orig_bytes', 'resp_bytes', 'conn_state', 'local_orig', 'local_resp', 'missed_bytes', 'history', 'orig_pkts',
    'orig_ip_bytes', 'resp_pkts', 'resp_ip_bytes', 'tunnel_parents'];
  var DNS_FIELDS = ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'proto', 'trans_id', 'rtt', 'query',
    'qclass', 'qclass_name', 'qtype', 'qtype_name', 'rcode', 'rcode_name', 'AA', 'TC', 'RD', 'RA', 'Z', 'answers',
    'TTLs', 'rejected'];
  function zeekLine(f, order) {
    return order.map(function (k) { var v = f[k]; return v === undefined || v === null || v === '' ? '-' : String(v); }).join('\t');
  }
  // atMs: a record of the same exchange as the previous event (a fixed few ms later), not a new step in the move
  Composer.prototype.zeek = function (svc, title, f, order, from, extraLs, atMs) {
    var ms = typeof atMs === 'number' ? atMs : this.time();
    f.ts = Number(zeekTs(ms));
    f.uid = zeekUid(this.seed('z' + svc));
    var ls = { product: 'zeek', service: svc };
    if (extraLs) Object.keys(extraLs).forEach(function (k) { ls[k] = extraLs[k]; });
    var ordered = {};
    order.forEach(function (k) { if (f[k] !== undefined) ordered[k] = f[k]; });
    var line = zeekLine(Object.assign({}, ordered, { ts: zeekTs(ms) }), order);
    return this.push({
      kind: 'zeek-' + svc, source: 'Zeek \u00b7 ' + svc + '.log (' + title + ')', logsource: ls, os: 'network',
      host: 'zeek-sensor', fields: ordered, from: from, line: '[synthetic] ' + line,
    });
  };

  // Returns the event, or null when the blocked form has no access-log line.
  Composer.prototype.webAccess = function (url, from) {
    var refused = this.blocked;
    if (refused) {
      if (this.blockedAs('waf')) {
        // only a web-edge control (a WAF / IPS) answers the request with a 403
        this.blockedShows('the web request is refused — the access-log line records 403 Forbidden (sc-status 403); the '
          + 'blocking control (a WAF / IPS' + (this.blockKinds.waf ? ': ' + this.blockKinds.waf.join(', ') : '') + ') also logs the '
          + 'block in its own format, which is not composed');
      } else if (this.blockedAs('drop')) {
        this.blockedShows('the web request is filtered before it reaches the web server, so no access-log line is written; '
          + 'the filtering control' + this.by('drop') + ' logs the drop in its own format, which is not composed');
        return null;
      } else if (this.blockedAs('unreachable')) {
        this.unreachable('the request never reaches the web server and no access-log line is written');
        return null;
      } else if (this.blockedAs('patched')) {
        this.blockedShows('the service is patched / configured' + this.by('patched') + ', so the weakness the request needs is '
          + 'not there — the web server logs the request with whatever status the fixed application returns; that line '
          + 'is not composed, so nothing here shows the request succeeding');
        return null;
      } else {
        this.otherBlock('the web request’s access-log line is not composed (the web server logs it with whatever status '
          + 'the application returns, so nothing here shows the request succeeding)');
        return null;
      }
    }
    var ms = this.time();
    var m = /^https?:\/\/([^/\s]+)(\/[^\s?]*)?(?:\?(\S*))?/i.exec(url) || [];
    var d = new Date(ms).toISOString();
    if (this.os === 'linux') return this.webCombined(ms, m, refused, from);
    if (this.os === null) this.webFormat = 'iis-assumed';   // noted once the move is composed
    var f = {
      date: d.slice(0, 10), time: d.slice(11, 19), 's-sitename': 'W3SVC1', 's-computername': this.host, 's-ip': this.ip,
      'cs-method': 'GET', 'cs-uri-stem': m[2] || '/', 'cs-uri-query': m[3] || '-', 's-port': 443, 'cs-username': '-',
      'c-ip': ATTACKER_IP, 'cs-version': 'HTTP/1.1', 'cs-user-agent': 'curl/8.5.0', 'cs-referer': '-', 'cs-host': m[1] || '<target>',
      'sc-status': refused ? 403 : 200, 'sc-substatus': 0, 'sc-win32-status': 0, 'sc-bytes': refused ? 1233 : 1532,
      'cs-bytes': 112 + String(m[2] || '/').length, 'time-taken': refused ? 1 : 15,
    };
    var order = ['date', 'time', 's-ip', 'cs-method', 'cs-uri-stem', 'cs-uri-query', 's-port', 'cs-username', 'c-ip',
      'cs-user-agent', 'cs-referer', 'sc-status', 'sc-substatus', 'sc-win32-status', 'time-taken'];
    return this.push({
      kind: 'web-access', source: 'Web server \u00b7 W3C extended access log', logsource: { category: 'webserver' },
      os: 'web', host: this.host, fields: f, from: from,
      line: '[synthetic] ' + order.map(function (k) { return String(f[k]); }).join(' '),
    });
  };
  var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  // Apache / nginx "combined" access-log line on a Linux element — the same Sigma webserver taxonomy fields, no IIS fields
  Composer.prototype.webCombined = function (ms, m, refused, from) {
    var dt = new Date(ms), p2 = function (n) { return (n < 10 ? '0' : '') + n; };
    var clf = p2(dt.getUTCDate()) + '/' + MONTHS[dt.getUTCMonth()] + '/' + dt.getUTCFullYear() + ':' + p2(dt.getUTCHours())
      + ':' + p2(dt.getUTCMinutes()) + ':' + p2(dt.getUTCSeconds()) + ' +0000';
    var stem = m[2] || '/', query = m[3] || '-';
    var f = {
      date: dt.toISOString().slice(0, 10), time: dt.toISOString().slice(11, 19), 's-ip': this.ip,
      'cs-method': 'GET', 'cs-uri-stem': stem, 'cs-uri-query': query, 's-port': 443, 'cs-username': '-',
      'c-ip': ATTACKER_IP, 'cs-version': 'HTTP/1.1', 'cs-user-agent': 'curl/8.5.0', 'cs-referer': '-', 'cs-host': m[1] || '<target>',
      'sc-status': refused ? 403 : 200, 'sc-bytes': refused ? 492 : 1532,
    };
    var req = 'GET ' + stem + (query !== '-' ? '?' + query : '') + ' HTTP/1.1';
    this.webFormat = 'combined';   // noted once the move is composed
    return this.push({
      kind: 'web-access', source: 'Web server · combined access log (Apache / nginx)', logsource: { category: 'webserver' },
      os: 'web', host: this.host, fields: f, from: from,
      line: '[synthetic] ' + ATTACKER_IP + ' - - [' + clf + '] "' + req + '" ' + f['sc-status'] + ' ' + f['sc-bytes']
        + ' "-" "curl/8.5.0"',
    });
  };

  // ── commands ──────────────────────────────────────────────────────────────────────────────────────────────────────
  var CMD_PARENT = { image: SYS32 + 'cmd.exe', cmd: '"C:\\Windows\\System32\\cmd.exe" ' };
  var EXPLORER_PARENT = { image: 'C:\\Windows\\explorer.exe', cmd: 'C:\\Windows\\Explorer.EXE' };

  Composer.prototype.command = function (cmd, tactic) {
    var tok = firstToken(cmd);
    if (tok === 'nmap') return this.scan(cmd);
    if (tok === 'ssh') return this.sshSession(cmd);
    if (OFF_ESTATE[tok] || tactic === 'reconnaissance' || tactic === 'resource-development') {
      this.note('`' + cmd + '` runs off your estate (on the adversary\u2019s own machine against public sources) \u2014 nothing to log here, so no event is composed.', P_WHY);
      return;
    }
    var url = /https?:\/\/\S+/i.exec(cmd);
    if ((tok === 'curl' || tok === 'wget') && url && (tactic === 'initial-access' || /^https?:\/\/<target>/i.test(url[0]))) {
      if (!this.webAccess(url[0], cmd)) return;
      this.note('The request\u2019s TLS session would also appear in a network sensor\u2019s log (Zeek ssl / conn); the pulled '
        + 'SigmaHQ rule set has no Zeek ssl or conn rules, so only the web server\u2019s access-log line is composed.', P_DETAIL);
      return;
    }
    var isWin = Object.prototype.hasOwnProperty.call(WIN, tok), isUnix = Object.prototype.hasOwnProperty.call(UNIX, tok);
    if (!isWin && !isUnix) {
      this.note('No log-source mapping for `' + tok + '` \u2014 no event is composed for `' + cmd + '`.', P_WHY);
      return;
    }
    // the element's type / label names its OS: the other OS's commands do not run there
    var cmdOs = isWin ? 'windows' : 'linux';
    if (this.os && this.os !== cmdOs) {
      this.note('`' + cmd + '` is a ' + (isWin ? 'Windows' : 'Linux / Unix') + ' command, but this element runs '
        + (this.os === 'windows' ? 'Windows' : 'Linux') + ' (from its type / label) \u2014 no event is composed for it.', P_OS);
      return;
    }
    if (this.blockedAs('exec') && tok !== 'psexec') {
      // execution prevention stops the binary before it starts: no process-creation record for it
      (this.blockedProc[cmdOs] = this.blockedProc[cmdOs] || []).push(cmd);
      return;
    }
    if (this.blocked && this.blockKinds.feature && tok !== 'psexec') {
      // the feature the command needs is disabled / removed: nothing starts, so no process-creation record
      this.blockedFeature.push(cmd);
      return;
    }
    // blocked by a NON-execution control: the command itself still starts (and is logged); the block stops what it attempts
    if (this.blocked && tok !== 'psexec') this.ranAnyway.push(cmd);
    if (isWin) {
      var bin = WIN[tok];
      var parent = tok === 'cmd' ? EXPLORER_PARENT : CMD_PARENT;
      if (tok === 'psexec') return this.psexec(cmd, bin);
      var create = tok === 'schtasks' && /\s\/create\b/i.test(cmd);
      // an ONLOGON / ONSTART task needs an elevated (High-integrity) session; a blocked move's schtasks is not elevated
      // (that is how the creation is refused), so it runs at Medium integrity and no task is created
      var elevated = create && !this.blocked && /\/sc\s+(?:onlogon|onstart)\b/i.test(cmd);
      var p = this.sysmon1(cmd, bin, parent, cmd, undefined, elevated);
      if (elevated) {
        this.note('An ONLOGON / ONSTART scheduled task needs an elevated (administrator) session, so this schtasks process '
          + 'is shown at High integrity.', P_DETAIL);
      }
      // net.exe hands user / group / localgroup / accounts sub-commands to net1.exe, which Sysmon logs as its child
      var sub = /^\S+\s+(user|group|localgroup|accounts)\b(.*)$/i.exec(cmd);
      if (tok === 'net' && sub) {
        this.sysmon1('C:\\Windows\\system32\\net1  ' + cmd.replace(/^\S+\s+/, ''), WIN.net1,
          { image: p.fields.Image, cmd: cmd, guid: p.fields.ProcessGuid, pid: p.fields.ProcessId }, cmd);
      }
      if (create) {
        // blocked (the command ran but its action was refused): the task is NOT created, so no 4698
        if (this.blocked) this.blockedShows('the task is not created, so no Security 4698 is written');
        else this.task4698(cmd, elevated);
      }
      return;
    }
    this.linuxProc(stripShellComment(cmd), UNIX[tok], cmd);
  };

  Composer.prototype.scan = function (cmd) {
    // only a network filter drops the probe; any other blocker does not act on it, so it is shown as it crosses the perimeter
    var rp = 8080, dropped = this.blockedAs('drop');
    // blocked at the perimeter: the probe is dropped, so the record is an unanswered attempt (S0), not a reset (REJ)
    this.zeek('conn', 'connection summary', {
      'id.orig_h': ATTACKER_IP, 'id.orig_p': port(this.seed('scan')), 'id.resp_h': this.ip, 'id.resp_p': rp,
      proto: 'tcp', service: '-', duration: dropped ? null : 0.000021, orig_bytes: 0, resp_bytes: 0, conn_state: dropped ? 'S0' : 'REJ',
      local_orig: 'F', local_resp: 'T', missed_bytes: 0, history: dropped ? 'S' : 'Sr', orig_pkts: 1, orig_ip_bytes: 44,
      resp_pkts: dropped ? 0 : 1, resp_ip_bytes: dropped ? 0 : 40, tunnel_parents: '-',
    }, CONN_FIELDS, cmd);
    if (dropped) {
      this.blockedShows('the scan probe is dropped' + (this.by('drop') ? ' by the filtering control' + this.by('drop') : '')
        + ' \u2014 the Zeek conn record is an unanswered attempt (conn_state S0)');
    } else if (this.blocked) {
      this.otherBlock('the probe is shown only as it crosses your perimeter (a rejected-connection record); what the block '
        + 'stops is not composed');
    }
    this.note('`' + cmd + '` runs on the adversary\u2019s machine; only the probe crossing your perimeter is visible. A network '
      + 'sensor would write one conn.log record per probed port \u2014 one representative ' + (dropped ? 'unanswered' : 'rejected')
      + '-connection record is shown.', P_WHERE);
  };

  Composer.prototype.task4698 = function (cmd, elevated) {
    var tn = /\/tn\s+("[^"]+"|\S+)/i.exec(cmd), tr = /\/tr\s+("[^"]+"|\S+)/i.exec(cmd);
    var name = tn ? tn[1].replace(/^"|"$/g, '') : '<name>';
    var action = tr ? tr[1].replace(/^"|"$/g, '') : '<command>';
    var trig = /\/sc\s+onlogon/i.test(cmd) ? '<LogonTrigger><Enabled>true</Enabled></LogonTrigger>'
      : '<TimeTrigger><Enabled>true</Enabled></TimeTrigger>';
    // the task XML as 4698 records it (the schema namespace is part of the real record, it is not a host contacted)
    var xml = '<?xml version="1.0" encoding="UTF-16"?>\r\n<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
      + '<RegistrationInfo><Author>' + xmlEsc(DOMAIN_NB + '\\<user>') + '</Author><URI>\\' + xmlEsc(name) + '</URI></RegistrationInfo>'
      + '<Triggers>' + trig + '</Triggers>'
      + '<Principals><Principal id="Author"><UserId>' + xmlEsc(DOMAIN_NB + '\\<user>') + '</UserId><LogonType>InteractiveToken</LogonType></Principal></Principals>'
      + '<Actions Context="Author"><Exec><Command>' + xmlEsc(action) + '</Command></Exec></Actions></Task>';
    this.security(4698, 'Microsoft-Windows-Security-Auditing', 'a scheduled task was created', {
      SubjectUserSid: 'S-1-5-21-0-0-0-1001', SubjectUserName: '<user>', SubjectDomainName: DOMAIN_NB,
      SubjectLogonId: '0x' + hex(fnv(this.label + (elevated ? '|logon-elevated' : '|logon')) & 0xffffff, 6), TaskName: '\\' + name, TaskContent: xml,
    }, ['SubjectUserName', 'SubjectDomainName', 'TaskName'], cmd);
    this.note('Security 4698 is written only when "Audit Other Object Access Events" is enabled.', P_DETAIL);
  };

  // step 14: an SSH pivot (T1021.004). The target records it in sshd's own log — never as a Windows NTLM logon (4624)
  Composer.prototype.sshSession = function (cmd) {
    if (this.blocked) {
      this.blockedShows('the SSH session is refused or filtered; sshd (or the filtering control) records that in its own '
        + 'log, which is not composed');
    }
    this.note('`' + cmd + '` opens an SSH session: the target records it in sshd\u2019s own log (auth.log / journald on Linux, '
      + 'OpenSSH/Operational on Windows), which is not composed here \u2014 and an SSH logon writes no Windows logon event '
      + '(4624), so none is composed.', P_WHY);
  };

  Composer.prototype.psexec = function (cmd, bin) {
    // PsExec runs on the SOURCE host; the logon and the PSEXESVC service install are written on the target — this
    // element, the destination of the lateral move (`\\<host>` in the command line).
    this.sysmon1(cmd, bin, CMD_PARENT, cmd, '<src-host>');
    if (this.blocked && !this.blockedAs('auth')) {
      if (this.blockedAs('drop')) {
        this.filtered();
        this.blockedShows('PsExec starts on the source host, but its connection to this element is filtered (no logon, no PSEXESVC service install)');
      } else if (this.blockedAs('unreachable')) {
        this.unreachable('PsExec starts on the source host, but its connection fails before any logon: no logon event '
          + 'and no PSEXESVC service install (no System 7045) are written here');
      } else if (this.blockedAs('exec')) {
        // an execution control on the target: the logon and the service install happen, PSEXESVC.exe is stopped from running
        this.logon4624(3, cmd);
        this.service7045(cmd);
        this.blockedShows('the logon (4624) and the PSEXESVC service install (7045) are written, but execution prevention'
          + this.by('exec') + ' stops PSEXESVC.exe from running \u2014 no process-creation event for it');
      } else {
        this.otherBlock('PsExec starts on the source host; no logon or PSEXESVC service install is composed on this element');
      }
      return;
    }
    if (this.blocked) {
      // the target refuses the logon, so PsExec never gets to copy and install its service
      this.logon4625(3, cmd);
      this.blockedShows('PsExec starts on the source host, but this element refuses its logon (4625) and no PSEXESVC '
        + 'service is installed (no System 7045)');
      this.note('PsExec runs on the source host (shown as <src-host>); the refused network logon (4625) is written on '
        + 'this element, the target.', P_WHERE);
      return;
    }
    this.logon4624(3, cmd);
    this.service7045(cmd);
    this.note('PsExec runs on the source host (shown as <src-host>); the network logon (4624) and the PSEXESVC service '
      + 'install (7045) are written on this element, the target.', P_WHERE);
  };

  // ── behaviour prose ───────────────────────────────────────────────────────────────────────────────────────────────
  Composer.prototype.behaviour = function (text, tactic, from) {
    var t = String(text).toLowerCase();
    text = from || text;   // events record the verbatim entry they were composed from
    var any = function (re) { return re.test(t); };
    var before = this.events.length;
    if (any(/spearphish|phishing|\blure\b/)) {
      this.note('Spearphishing is seen in mail-gateway / mail-server telemetry, which is outside the pulled SigmaHQ rule '
        + 'set \u2014 no event is composed for it.', P_WHY);
      return;
    }
    if (any(/off-estate|stages infrastructure|registers domains/) || tactic === 'resource-development') {
      this.note('This activity runs off your estate \u2014 nothing to log here, so no event is composed.', P_WHY);
      return;
    }
    if (any(/\bexploit\b/)) {
      this.note('No exploit request is composed (non-weaponised). A defender would look at the web server / WAF and '
        + 'application logs of the exposed service.', P_WHY);
      return;
    }
    if (any(/encrypted for ransom|denial-of-service|destructive|impact techniques/) || tactic === 'impact') {
      this.note('Impact behaviour is described, not composed: no destructive activity is turned into events. A defender '
        + 'would use file-modification telemetry (Sysmon EID 11 / 23), service-state changes (System 7036 / 7040) and '
        + 'network-flow volume.', P_WHY);
      return;
    }
    var acted = false;
    if (any(/credential material|lsass|service tickets?|kerberos/)) { this.credAccess(text); acted = true; }
    if (any(/(clear|tamper)[^.;]*\blogs?\b/)) { this.logCleared(text); acted = true; }
    if (any(/sign in|signs in|authenticate|remote session|\blog ?on\b/)) { this.logonProse(text, any(/\brdp\b|remote desktop/)); acted = true; }
    var exfil = any(/exfiltrat|transfer the staged|outbound data/);
    // "over the (existing) C2 channel" in exfiltration prose names the route, it is not a new beacon
    if (any(/beacon|\bc2\b|command and control/) && !exfil) { this.beacon(text); acted = true; }
    if (exfil) { this.exfil(text); acted = true; }
    if (acted) {
      if (any(/obfuscat/)) {
        this.note('Obfuscating tooling leaves no single log record of its own \u2014 '
          + (this.events.length > before ? 'only the log-clearing part is composed.' : 'no event is composed for it.'), P_WHY);
      }
      return;
    }
    // nothing composable — name the log source a defender would use. Worded once the whole move is composed: when the
    // move's other entries did compose events, the note names the prose line it is about (it must not read as "no event").
    if (any(/stage files|screen|clipboard|keystroke|archive/) || tactic === 'collection') {
      this.proseOnly.push({ from: text, alone: 'Collection is described without a command, so no event is composed.',
        tail: 'A defender would use file-access auditing (Security 4663) and file-creation telemetry (Sysmon EID 11) for staging archives.' });
    } else if (any(/run key|cron|new service/) || tactic === 'persistence') {
      this.proseOnly.push({ from: text, alone: 'Persistence prose with no command \u2014 no event is composed.',
        tail: 'A defender would use registry telemetry (Sysmon EID 13 for Run keys), service installs (System 7045) and cron / auditd logs on Linux.' });
    } else if (any(/suid|token|privilege-escalation|privilege escalation/) || tactic === 'privilege-escalation') {
      this.proseOnly.push({ from: text, alone: 'Privilege-escalation prose with no command \u2014 no event is composed.',
        tail: 'A defender would use process-creation telemetry (Sysmon EID 1 / auditd EXECVE) and token / privilege-use auditing (Security 4672, 4673).' });
    } else if (any(/obfuscat/)) {
      this.note('Obfuscating tooling leaves no single log record of its own \u2014 no event is composed.', P_WHY);
    } else {
      this.note('The move describes a technique class without a specific behaviour \u2014 no event is composed.', P_WHY);
    }
  };

  var LINUX_NOTE = ' (from its type / label)';

  // the element itself is the domain controller (its type / label says so): it writes its own 4769
  var DC_RE = /\bdomain[ -]?controller\b|\bactive directory\b|\bad ?ds\b|\bdc-?\d{1,3}\b/i;
  Composer.prototype.credAccess = function (text) {
    var lsassStopped = false;
    if (this.os === 'linux') {
      this.note('This element runs Linux' + LINUX_NOTE + ': there is no lsass, so no Sysmon EID 10 is composed; on Linux, '
        + 'credential harvesting shows in auditd file-access records (e.g. reads of /etc/shadow), which are not composed here.', P_OS);
    } else if (this.blockedAs('lsass')) {
      // only a credential-protection control refuses the lsass handle
      var named = (this.blockKinds.lsass || []).map(function (m) { return LSASS_BY[m] + ': ' + m; });
      this.blockedShows('the lsass handle open is refused by the protecting control (' + (named.length ? named.join('; ')
        : 'LSA protection / an EDR') + '), which logs the refusal in its own format, so no Sysmon EID 10 is composed');
      lsassStopped = true;
    } else if (this.blockedAs('exec')) {
      this.blockedShows('execution prevention' + this.by('exec') + ' stops the harvesting tool before it runs, so no lsass '
        + 'access (Sysmon EID 10) and no service-ticket request (Security 4769) is written');
      return;
    } else if (this.blocked) {
      this.otherBlock('no lsass access (Sysmon EID 10) is composed for the blocked move');
    } else {
      var ms = this.time();
      var f = winBase('Microsoft-Windows-Sysmon', 'Microsoft-Windows-Sysmon/Operational', 10, this.fqdn, ms, this.seed('10'));
      f.RuleName = '-';
      f.UtcTime = utcTime(ms);
      f.SourceProcessGUID = guid(this.seed('src'));
      f.SourceProcessId = pid(this.seed('src'));
      f.SourceThreadId = pid(this.seed('thr'));
      f.SourceImage = TEMP_TOOL;
      f.TargetProcessGUID = guid(this.label + '|lsass');
      f.TargetProcessId = pid(this.label + '|lsass');
      f.TargetImage = 'C:\\Windows\\system32\\lsass.exe';
      f.GrantedAccess = '0x1010';
      f.SourceUser = DOMAIN_NB + '\\<user>';
      f.TargetUser = 'NT AUTHORITY\\SYSTEM';
      this.push({
        kind: 'sysmon-10', source: 'Sysmon \u00b7 Event ID 10 (process access)',
        logsource: { product: 'windows', category: 'process_access', service: 'sysmon' }, os: 'windows', host: this.host,
        fields: f, from: text,
        line: '[synthetic] ' + iso(ms) + ' ' + this.host + ' Sysmon EID=10 ' + kv(f, ['SourceImage', 'TargetImage', 'GrantedAccess', 'SourceUser']),
      });
    }
    // The TGS request is written on the domain controller that issues the ticket — this element when it is the DC,
    // otherwise a separate DC shown as <dc>. Blocked, the form follows what the control does to the request:
    //   rc4 (AES-only Kerberos): the DC refuses the RC4 request — 4769 failure 0xE KDC_ERR_ETYPE_NOTSUPP, etype 0xFFFFFFFF;
    //   pwpolicy: the ticket IS issued (4769 success) — the policy only makes offline cracking of it fail;
    //   exec (with an lsass refusal, i.e. an EDR): the tool is stopped, so no ticket is requested;
    //   anything else: the request is not composed ('other').
    var rc4 = this.blockedAs('rc4'), issued = !this.blocked || (!rc4 && this.blockedAs('pwpolicy'));
    if (this.blocked && !rc4 && !issued) {
      if (lsassStopped && this.blockedAs('exec')) {
        this.blockedShows('the endpoint control' + this.by('exec') + ' stops the harvesting tool, so it requests no service '
          + 'tickets and no Security 4769 is written');
      } else {
        this.otherBlock('no service-ticket request (Security 4769) is composed for the blocked move');
      }
      return;
    }
    var onDc = this.os !== 'linux' && DC_RE.test((typeof this.input.elemType === 'string' ? this.input.elemType : '') + ' ' + this.label);
    var dcHost = onDc ? undefined : '<dc>', where = onDc ? 'on this element (the domain controller itself)' : 'on the domain controller, shown as <dc>';
    this.security(4769, 'Microsoft-Windows-Security-Auditing', 'a Kerberos service ticket was requested', {
      TargetUserName: '<user>@' + DOMAIN_DNS.toUpperCase(), TargetDomainName: DOMAIN_DNS.toUpperCase(),
      ServiceName: '<service>', TicketOptions: '0x40810000', TicketEncryptionType: rc4 ? '0xffffffff' : '0x17',
      // a request made on the DC itself reaches its own KDC over the loopback address
      IpAddress: onDc ? '::1' : '::ffff:' + this.ip, IpPort: port(this.seed('krb')), Status: rc4 ? '0xe' : '0x0', TransmittedServices: '-',
    }, ['TargetUserName', 'ServiceName', 'TicketOptions', 'TicketEncryptionType', 'IpAddress', 'Status'], text, dcHost);
    if (rc4) {
      this.blockedShows('the RC4 service-ticket request is refused on the domain controller' + this.by('rc4')
        + ' \u2014 Security 4769 with failure code 0xE (KDC_ERR_ETYPE_NOTSUPP, RC4 not allowed) and no ticket issued');
      this.note('The refused service-ticket request (Security 4769) is written ' + where + '.', P_WHERE);
    } else if (this.blocked) {
      this.blockedShows('the password policy' + this.by('pwpolicy') + ' does not refuse the request: the service ticket is '
        + 'issued and logged (Security 4769, Status 0x0), and the policy makes offline cracking of it fail, which writes no log record');
      this.note('The service-ticket request (Security 4769) is written ' + where + '.', P_WHERE);
    } else if (this.os === 'linux') {
      this.note('The RC4 (0x17) service-ticket request (Security 4769) is written ' + where + '.', P_WHERE);
    } else {
      this.note('The lsass handle open (Sysmon EID 10) is written on this element; the RC4 (0x17) service-ticket request '
        + '(Security 4769) is written ' + where + '. CallTrace is omitted.', P_WHERE);
    }
  };

  Composer.prototype.logCleared = function (text) {
    if (this.os === 'linux') {
      this.note('Security 1102 is a Windows record; on this Linux element' + LINUX_NOTE + ' log tampering shows in auditd / '
        + 'journald records, which are not composed here.', P_OS);
      return;
    }
    if (this.blocked) { this.blockedShows('the log is not cleared, so no Security 1102 is written'); return; }
    this.security(1102, 'Microsoft-Windows-Eventlog', 'the audit log was cleared', {
      SubjectUserSid: 'S-1-5-21-0-0-0-1001', SubjectUserName: '<user>', SubjectDomainName: DOMAIN_NB,
      SubjectLogonId: '0x' + hex(fnv(this.label + '|logon') & 0xffffff, 6),
    }, ['SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'], text);
  };

  Composer.prototype.logonProse = function (text, rdp) {
    if (this.os === 'linux') {
      this.note('Windows logon events (4624 / 4625) are not written by a Linux element' + LINUX_NOTE + '; its sshd '
        + 'authentication records (auth.log) are outside the pulled rule set and are not composed.', P_OS);
      return;
    }
    if (this.blocked && !this.blockedAs('auth')) {
      if (this.blockedAs('drop')) this.filtered();
      else if (this.blockedAs('unreachable')) this.unreachable('the session never reaches a logon: no logon event (4624 / 4625) is written here');
      else if (this.blockedAs('exec')) {
        // the logon itself is not what an execution control stops: it is written; what runs after it is stopped
        this.logon4624(3, text);
        this.blockedShows('the logon is written (4624); the execution control' + this.by('exec') + ' stops what the session then tries to run');
      } else this.otherBlock('no logon event is composed for the blocked session');
      return;
    }
    if (this.blocked) {
      this.logon4625(3, text);
      if (rdp) this.blockedShows('a refused RDP logon is also recorded as logon type 3, because Network Level Authentication runs first');
      return;
    }
    this.logon4624(3, text);
    if (rdp) this.logon4624(10, text);
  };

  Composer.prototype.beacon = function (text) {
    var resolver = internalIp('dns-resolver');   // the estate's internal resolver
    var sysmon = this.os !== 'linux', mode = null;
    if (this.blocked) {
      // dns: protective DNS answers NXDOMAIN; drop: the name resolves, the egress filter drops the connection;
      // inspect: the name resolves, the inspecting proxy stops the session; exec: the beaconing process never runs
      mode = this.blockedAs('dns') ? 'dns' : this.blockedAs('drop') ? 'drop' : this.blockedAs('inspect') ? 'inspect' : null;
      if (!mode && this.blockedAs('exec')) {
        this.blockedShows('execution prevention' + this.by('exec') + ' stops the beaconing process on the host, so no C2 '
          + 'lookup or connection is made');
        return;
      }
      if (!mode) { this.otherBlock('no C2 lookup or connection is composed for the blocked beacon'); return; }
    }
    var refused = mode === 'dns';
    this.zeek('dns', 'DNS query', {
      'id.orig_h': this.ip, 'id.orig_p': port(this.seed('dns')), 'id.resp_h': resolver, 'id.resp_p': 53, proto: 'udp',
      trans_id: fnv(this.seed('tid')) % 65536, rtt: 0.012345, query: C2_NAME, qclass: 1, qclass_name: 'C_INTERNET',
      qtype: 1, qtype_name: 'A', rcode: refused ? 3 : 0, rcode_name: refused ? 'NXDOMAIN' : 'NOERROR', AA: 'F', TC: 'F',
      RD: 'T', RA: 'T', Z: 0, answers: refused ? null : C2_IP, TTLs: refused ? null : '300.000000', rejected: 'F',
    }, DNS_FIELDS, text, { category: 'dns' });   // Zeek dns.log is also Sigma's generic `category: dns` source
    var dnsMs = this.t0 + this.seq * EVENT_MS;
    if (sysmon) {
      // the same lookup seen on the host: Sysmon writes EID 22 when the answer arrives, ~rtt after Zeek's query ts
      var ms = dnsMs + 13;
      var f = winBase('Microsoft-Windows-Sysmon', 'Microsoft-Windows-Sysmon/Operational', 22, this.fqdn, ms, this.seed('22'));
      f.RuleName = '-';
      f.UtcTime = utcTime(ms);
      f.ProcessGuid = guid(this.seed('c2p'));
      f.ProcessId = pid(this.seed('c2p'));
      f.QueryName = C2_NAME;
      f.QueryStatus = refused ? '9003' : '0';    // 9003 = DNS_ERROR_RCODE_NAME_ERROR (NXDOMAIN)
      f.QueryResults = refused ? '-' : '::ffff:' + C2_IP + ';';
      f.Image = TEMP_TOOL;
      f.User = DOMAIN_NB + '\\<user>';
      this.push({
        kind: 'sysmon-22', source: 'Sysmon \u00b7 Event ID 22 (DNS query)',
        logsource: { product: 'windows', category: 'dns_query', service: 'sysmon' }, os: 'windows', host: this.host,
        fields: f, from: text,
        line: '[synthetic] ' + iso(ms) + ' ' + this.host + ' Sysmon EID=22 ' + kv(f, ['Image', 'QueryName', 'QueryStatus', 'QueryResults']),
      });
    } else {
      this.note('Sysmon EID 22 (DNS query) is Windows-only, so on this Linux element' + LINUX_NOTE + ' only the network '
        + 'sensor\u2019s Zeek dns record is composed.', P_OS);
    }
    if (refused) {
      this.blockedShows('the C2 name lookup is refused at the DNS layer' + this.by('dns') + ' \u2014 NXDOMAIN (Zeek rcode 3'
        + (sysmon ? '; Sysmon EID 22 QueryStatus 9003' : '') + ') and no C2 address is returned; a block at the egress '
        + 'proxy / firewall instead would be logged by that control in its own format');
    } else if (mode === 'drop') {
      // the egress filter drops the beacon's connection: three unanswered SYNs to the resolved address
      this.zeek('conn', 'connection summary', {
        'id.orig_h': this.ip, 'id.orig_p': port(this.seed('c2conn')), 'id.resp_h': C2_IP, 'id.resp_p': 443, proto: 'tcp',
        service: null, duration: 3.004112, orig_bytes: 0, resp_bytes: 0, conn_state: 'S0', local_orig: 'T',
        local_resp: 'F', missed_bytes: 0, history: 'S', orig_pkts: 3, orig_ip_bytes: 180, resp_pkts: 0,
        resp_ip_bytes: 0, tunnel_parents: '-',
      }, CONN_FIELDS, text, null, dnsMs + 20);
      this.blockedShows('the C2 name still resolves, but the egress filter' + this.by('drop') + ' drops the connection to '
        + C2_IP + ' \u2014 the Zeek conn record is an unanswered attempt (conn_state S0, 0 bytes sent); the filtering control '
        + 'logs the drop in its own format, which is not composed');
    } else if (mode === 'inspect') {
      this.blockedShows('the C2 name still resolves, but the inspecting control' + this.by('inspect') + ' stops the session '
        + 'and logs that in its own format; the session' + "\u2019" + 's own record depends on where that control sits, so none is composed');
    }
    this.note('One DNS lookup of the C2 name is shown (' + C2_NAME + ', RFC 2606); a beacon repeats it at an interval.', P_DETAIL);
  };

  Composer.prototype.exfil = function (text) {
    // "over the (existing) C2 channel" — the transfer goes to the C2 address the beacon resolved, not a separate one
    var viaC2 = /over the (?:existing )?c2 channel(?! or)/i.test(text);
    var dest = viaC2 ? C2_IP : EXFIL_IP, destNote = dest + ' (RFC 5737' + (viaC2 ? ', the C2 address ' + C2_NAME + ' resolves to' : '') + ')';
    if (this.blocked && !this.blockedAs('drop')) {
      if (this.blockedAs('inspect')) {
        this.blockedShows('the inspecting control (network DLP / SSL/TLS inspection' + (this.by('inspect') ? ': ' + this.by('inspect').slice(2, -1) : '') + ') stops the transfer '
          + 'and logs the block in its own format; the session' + "\u2019" + 's own record depends on where that control sits, so no '
          + 'conn record is composed and nothing here shows data leaving');
      } else if (this.blockedAs('exec')) {
        this.blockedShows('the transfer never starts \u2014 execution prevention' + this.by('exec') + ' stops the staging / upload '
          + 'process on the host, so no outbound connection is logged');
      } else {
        this.otherBlock('no outbound connection is composed for the blocked transfer');
      }
      return;
    }
    if (this.blocked) {
      // the egress control drops the connection: three unanswered SYNs, nothing transferred
      this.zeek('conn', 'connection summary', {
        'id.orig_h': this.ip, 'id.orig_p': port(this.seed('exfil')), 'id.resp_h': dest, 'id.resp_p': 443, proto: 'tcp',
        service: null, duration: 3.004112, orig_bytes: 0, resp_bytes: 0, conn_state: 'S0', local_orig: 'T',
        local_resp: 'F', missed_bytes: 0, history: 'S', orig_pkts: 3, orig_ip_bytes: 180, resp_pkts: 0,
        resp_ip_bytes: 0, tunnel_parents: '-',
      }, CONN_FIELDS, text);
      this.blockedShows('the outbound transfer is dropped' + (this.by('drop') ? ' by the egress filter' + this.by('drop') : '')
        + ' \u2014 the Zeek conn record is an unanswered connection attempt (conn_state S0, 0 bytes sent)');
      this.note('One outbound connection attempt to ' + destNote + ' stands for the transfer.', P_DETAIL);
      return;
    }
    var ob = 734003200, rb = 1048576;
    var op = Math.ceil(ob / 1448), rp = Math.ceil(op / 2);
    this.zeek('conn', 'connection summary', {
      'id.orig_h': this.ip, 'id.orig_p': port(this.seed('exfil')), 'id.resp_h': dest, 'id.resp_p': 443, proto: 'tcp',
      service: 'ssl', duration: 1843.512207, orig_bytes: ob, resp_bytes: rb, conn_state: 'SF', local_orig: 'T',
      local_resp: 'F', missed_bytes: 0, history: 'ShADadFf', orig_pkts: op, orig_ip_bytes: ob + op * 52, resp_pkts: rp,
      resp_ip_bytes: rb + rp * 52, tunnel_parents: '-',
    }, CONN_FIELDS, text);
    this.note('One long outbound TLS connection carrying ~700 MiB to ' + destNote + ' stands for the transfer.', P_DETAIL);
  };

  // ── public API ────────────────────────────────────────────────────────────────────────────────────────────────────
  function firstEnterpriseTactic(tactics) {
    if (!Array.isArray(tactics)) return null;
    for (var i = 0; i < tactics.length; i++) if (ENTERPRISE_TACTICS.indexOf(tactics[i]) !== -1) return tactics[i];
    return null;
  }

  /**
   * Compose the synthetic events for one move. Pure + deterministic.
   *  input: { attackId, name, tactics:[shortname], domain, label, elemType, commands:[string], describe, step, result,
   *           blockers:[M-id] }   (blockers: the ATT&CK mitigations modelled as blocking a 'blocked…' move — they decide its failed form)
   *  opts:  { baseTime }   (ms since epoch; default 2026-01-01T09:00:00Z)
   */
  function eventsFor(input, opts) {
    input = input && typeof input === 'object' ? input : {};
    var c = new Composer(input, opts || {});
    var domain = typeof input.domain === 'string' ? input.domain : '';
    var attackId = typeof input.attackId === 'string' ? input.attackId : '';
    // non-Enterprise: by domain, or by an id only those domains use (ATLAS AML.T…, ICS T0xxx — Enterprise ids start at T1001)
    var nonEnt = Object.prototype.hasOwnProperty.call(NON_ENTERPRISE_DOMAINS, domain) ? NON_ENTERPRISE_DOMAINS[domain]
      : /^AML\./i.test(attackId) ? 'AI systems' : /^T0\d{3}(\.|$)/i.test(attackId) ? 'ICS' : null;
    if (nonEnt) {
      c.note('SigmaHQ\u2019s rule set has no rules for this technique class\u2019s telemetry (' + nonEnt
        + ') \u2014 no event is composed.', P_WHY);
      return { events: [], notes: c.sortedNotes() };
    }
    var tactic = firstEnterpriseTactic(input.tactics);
    var cmds = Array.isArray(input.commands) ? input.commands.filter(function (x) { return typeof x === 'string' && x.trim(); }) : [];
    if (!cmds.length) {
      c.note('No command or behaviour is given for this move \u2014 no event is composed.', P_WHY);
      return { events: [], notes: c.sortedNotes() };
    }
    cmds.forEach(function (raw) {
      var cmd = raw.trim();
      if (/no in-scope technique/i.test(cmd)) { c.note('No in-scope technique on this element \u2014 nothing to compose.', P_WHY); return; }
      if (input.describe === true) c.behaviour(cmd, tactic, cmd);
      else if (cmd.charAt(0) === '#') c.behaviour(cmd.replace(/^#+\s*/, ''), tactic, cmd);
      else c.command(cmd, tactic);
    });
    // process executions the block prevented: execution prevention stops the binary before it starts
    var tick = function (list) { return list.map(function (x) { return '`' + x + '`'; }).join(', '); };
    if (c.blockedProc.windows) {
      c.blockedShows('execution prevention' + c.by('exec') + ' stops ' + tick(c.blockedProc.windows) + ' \u2014 no process-creation event '
        + '(Sysmon EID 1) is written for a blocked binary; the execution control logs the block in its own event log '
        + '(application control: AppLocker event 8004 or WDAC Code Integrity 3077; an antivirus / EDR: its own detection log), '
        + 'outside the pulled rule set');
    }
    if (c.blockedProc.linux) {
      c.blockedShows('execution prevention' + c.by('exec') + ' stops ' + tick(c.blockedProc.linux) + ' \u2014 no process-creation event is '
        + 'written for a blocked binary; the Linux execution control (SELinux / AppArmor / fapolicyd) logs the denial in '
        + 'its own format, which is not composed');
    }
    if (c.blockedFeature.length) {
      c.blockedShows(tick(c.blockedFeature) + (c.blockedFeature.length === 1 ? ' does' : ' do') + ' not run \u2014 the blocking '
        + 'control' + c.by('feature') + ' disables or removes the feature ' + (c.blockedFeature.length === 1 ? 'it needs' : 'they need')
        + ', so no process-creation event is composed');
    }
    if (c.ranAnyway.length) {
      // what the (non-execution) control refuses instead — only the mechanisms the named blockers really have
      var refuses = [];
      if (c.blockedAs('auth')) refuses.push('refuses the logon or privileged action the command needs');
      if (NET_MECHS.some(function (k) { return c.blockedAs(k); })) refuses.push('filters the connection the command needs');
      if (!refuses.length) refuses.push('stops what the command attempts and logs that in its own format, which is not composed');
      c.blockedShows(tick(c.ranAnyway) + (c.ranAnyway.length === 1 ? ' still starts' : ' still start') + ' and ' + (c.ranAnyway.length === 1 ? 'is' : 'are')
        + ' logged \u2014 the blocking control is not an execution control; it ' + refuses.join(', or ') + '');
    }
    if (c.otherParts.length) {
      // name only the blockers with no mechanism shown above (a blocker credited with a refused record must not be called invisible)
      var shown = {}; Object.keys(c.blockKinds).forEach(function (k) { if (k !== 'other' && c.blockedPartsUsed && c.blockedPartsUsed[k]) (c.blockKinds[k] || []).forEach(function (m) { shown[m] = 1; }); });
      var rest = c.blockers.filter(function (m) { return !shown[m]; });
      c.blockedShows(c.otherParts.join('; ') + ' \u2014 for ' + (c.otherParts.length === 1 ? 'that part' : 'those parts') + ', the block'
        + (rest.length ? ' (' + rest.join(', ') + ')' : '') + ' does not show in these log sources: the control logs it in its own format, which is not composed');
    }
    if (c.blocked) {
      var by = c.blockers.length ? ' by ' + c.blockers.join(', ') : '';
      c.note(c.blockedParts.length
        ? 'This move was modelled as blocked' + by + ', so nothing here shows it succeeding: ' + c.blockedParts.join('; ') + '.'
        : 'This move was modelled as blocked' + by + '; nothing composed here shows it succeeding.', P_BLOCKED);
    }
    if (c.os === null) {
      var onEl = c.events.filter(function (e) { return e.host === c.host; });
      var hasWin = onEl.some(function (e) { return e.os === 'windows'; }), hasLin = onEl.some(function (e) { return e.os === 'linux'; });
      if (hasWin && hasLin) {
        c.note('This move\u2019s commands mix Windows and Linux, and the element\u2019s type / label does not name its '
          + 'operating system, so this one element shows both Windows (Sysmon) and Linux (Sysmon for Linux) events; a real '
          + 'host writes only one of the two sets.', P_OS);
      } else if (hasWin) {
        // Windows events (from commands or behaviour) on an element that names no OS — a firewall, a switch, a Mac …
        c.note('These events assume a Windows host \u2014 the element\u2019s type / label does not name its operating system.', P_OS);
      }
    }
    if (c.webFormat === 'iis-assumed') {
      c.note('The access-log line is in IIS W3C format \u2014 the element\u2019s type / label does not name its web server, so IIS '
        + 'is assumed (Apache / nginx on Linux write the combined format).', P_DETAIL);
    } else if (c.webFormat === 'combined') {
      c.note('The access-log line is in the Apache / nginx combined format \u2014 this element runs Linux' + LINUX_NOTE + '.', P_DETAIL);
    }
    // prose entries with nothing composable: when the move's other entries composed events, name the line the note is about
    c.proseOnly.forEach(function (p) {
      if (c.events.length) {
        c.note('The line `' + p.from + '` names no command, so no event is composed for that part \u2014 the events shown come '
          + 'from this move' + "\u2019" + 's other entries. ' + p.tail, P_DETAIL);
      } else c.note(p.alone + ' ' + p.tail, P_WHY);
    });
    if (c.events.length) c.note('All events are synthetic \u2014 composed from the text above, not captured from any system.', P_SYNTH);
    return { events: c.events, notes: c.sortedNotes() };
  }

  // ── rules ─────────────────────────────────────────────────────────────────────────────────────────────────────────
  function sigmaEval(opts) {
    if (opts && opts.SigmaEval) return opts.SigmaEval;
    if (global && global.SigmaEval) return global.SigmaEval;
    if (typeof globalThis !== 'undefined' && globalThis.SigmaEval) return globalThis.SigmaEval;
    if (typeof require === 'function') { try { return require('./sigma-eval.js'); } catch (_) { /* not in Node */ } }
    return null;
  }
  function lsKey(ls) {
    ls = ls || {};
    return ['product', 'category', 'service'].map(function (k) { return ls[k] ? String(ls[k]).toLowerCase() : ''; }).join('|');
  }

  /** Compile every rule once and bucket by logsource. Compile failures are counted, never matched. */
  function indexRules(rules, opts) {
    var SE = sigmaEval(opts);
    if (!SE || typeof SE.compile !== 'function') throw new Error('CyberTelemetry.indexRules needs SigmaEval');
    var buckets = Object.create(null), order = [];
    var out = { buckets: [], total: 0, compiled: 0, unsupported: 0, unsupportedReasons: {}, unsupportedRules: [], SigmaEval: SE };
    (Array.isArray(rules) ? rules : []).forEach(function (rule) {
      if (!rule || typeof rule !== 'object') return;
      out.total++;
      var cr;
      try { cr = SE.compile(rule); } catch (e) { cr = { ok: false, reason: 'compile threw: ' + (e && e.message ? e.message : e) }; }
      if (!cr || !cr.ok) {
        out.unsupported++;
        var reason = (cr && cr.reason) || 'unknown';
        out.unsupportedReasons[reason] = (out.unsupportedReasons[reason] || 0) + 1;
        out.unsupportedRules.push({ id: rule.id || null, title: rule.title || null, reason: reason });
        return;
      }
      out.compiled++;
      var key = lsKey(rule.logsource);
      if (!buckets[key]) { buckets[key] = { logsource: Object.assign({}, rule.logsource || {}), entries: [] }; order.push(key); }
      buckets[key].entries.push({ rule: rule, match: cr.match });
    });
    out.buckets = order.map(function (k) { return buckets[k]; });
    return out;
  }

  var LEVEL_RANK = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
  var STATUS_RANK = { stable: 0, test: 1, experimental: 2 };
  function rank(map, v) { v = String(v || '').toLowerCase(); return Object.prototype.hasOwnProperty.call(map, v) ? map[v] : 9; }

  function ruleTechniques(rule) {
    if (rule.attack && Array.isArray(rule.attack.techniques)) return rule.attack.techniques.map(function (t) { return String(t).toUpperCase(); });
    if (Array.isArray(rule.tags)) {
      return rule.tags.map(String).filter(function (t) { return /^attack\.t\d{4}(\.\d{3})?$/i.test(t); })
        .map(function (t) { return t.slice(7).toUpperCase(); });
    }
    return [];
  }
  function isTagged(rule, attackId) {
    if (!attackId) return false;
    var id = String(attackId).toUpperCase(), parent = id.split('.')[0];
    return ruleTechniques(rule).some(function (t) {
      return t === id || (id.indexOf('.') !== -1 && t === parent) || t.indexOf(id + '.') === 0;
    });
  }

  // A placeholder such as <command> keeps its angle brackets inside the synthetic values. A rule that matches only
  // because of those characters (e.g. a cmd.exe stdin-redirection `<` rule) matches the placeholder SYNTAX, not the
  // behaviour — such a match is a placeholder artefact. It is detected by re-matching a copy of the event whose
  // placeholders are replaced by their bare upper-case word (<command> → COMMAND).
  var PH = /<([A-Za-z][A-Za-z0-9-]*)>|&lt;([A-Za-z][A-Za-z0-9-]*)&gt;/g;
  function neutralFields(fields) {
    var out = {}, changed = false;
    Object.keys(fields).forEach(function (k) {
      var v = fields[k];
      if (typeof v === 'string' && (v.indexOf('<') !== -1 || v.indexOf('&lt;') !== -1)) {
        var n = v.replace(PH, function (_, a, b) { return String(a || b).toUpperCase(); });
        if (n !== v) changed = true;
        out[k] = n;
      } else out[k] = v;
    });
    return changed ? out : null;
  }

  /**
   * Every (event, rule) match: only rules whose logsource matches the event; sorted level → status → title.
   * opts: { attackId, keepPlaceholderArtefacts } — placeholder artefacts are left out unless keepPlaceholderArtefacts,
   * in which case they are returned with `placeholderArtefact: true`.
   */
  function matchRules(events, compiled, opts) {
    if (!Array.isArray(events) || !compiled || !Array.isArray(compiled.buckets)) return [];
    var SE = compiled.SigmaEval || sigmaEval(opts);
    var attackId = opts && opts.attackId, keep = !!(opts && opts.keepPlaceholderArtefacts);
    var out = [];
    events.forEach(function (ev, i) {
      if (!ev || !ev.fields) return;
      var neutral;   // computed on the first match only
      compiled.buckets.forEach(function (b) {
        if (!SE.logsourceMatches(b.logsource, ev.logsource)) return;
        b.entries.forEach(function (en) {
          var m = en.match(ev.fields);
          if (!m) return;
          if (neutral === undefined) neutral = neutralFields(ev.fields);
          var artefact = !!neutral && !en.match(neutral);
          if (artefact && !keep) return;
          var hit = { eventIndex: i, rule: en.rule, selections: m.selections || [], tagged: isTagged(en.rule, attackId) };
          if (artefact) hit.placeholderArtefact = true;
          out.push(hit);
        });
      });
    });
    out.sort(function (a, b) {
      return rank(LEVEL_RANK, a.rule.level) - rank(LEVEL_RANK, b.rule.level)
        || rank(STATUS_RANK, a.rule.status) - rank(STATUS_RANK, b.rule.status)
        || String(a.rule.title || '').localeCompare(String(b.rule.title || ''), 'en')
        || a.eventIndex - b.eventIndex
        || String(a.rule.id || '').localeCompare(String(b.rule.id || ''), 'en');
    });
    return out;
  }

  /**
   * The distinct rules among matchRules' hits, in its order (first hit of each rule id). One rule can match several
   * events of a move (net.exe and its net1.exe child), so "+N more rules" must count these, not the hits.
   */
  function distinctRules(matches) {
    var seen = Object.create(null), out = [];
    (Array.isArray(matches) ? matches : []).forEach(function (m) {
      var id = m && m.rule && m.rule.id;
      if (id === undefined || id === null || seen[id]) return;
      seen[id] = true;
      out.push(m);
    });
    return out;
  }

  var api = {
    eventsFor: eventsFor, matchRules: matchRules, indexRules: indexRules, distinctRules: distinctRules, FRAMING: FRAMING,
    // exposed for tests
    _internal: { hostName: hostName, internalIp: internalIp, isTagged: isTagged, osOf: osOf, q: q, DEFAULT_BASE: DEFAULT_BASE,
      ATTACKER_IP: ATTACKER_IP, C2_NAME: C2_NAME, C2_IP: C2_IP, EXFIL_IP: EXFIL_IP },
  };
  api.CyberTelemetry = api;
  global.CyberTelemetry = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : this);
