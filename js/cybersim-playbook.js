/*
 * cybersim-playbook.js — the CURATED, ATT&CK-grounded content for the Attacker/SOC dual-screen (step 10).
 *
 * Global `CyberPlaybook`. Pure + standalone (no DOM, no network, no engine). Given one walk "move"
 * (the cs:walkstep detail: { attackId, name, tactics, band, bandLabel, coverage, coverageWords, domain }),
 * `playbookFor(step)` returns the ILLUSTRATIVE attacker commands + the SOC view for that technique class.
 *
 * HONESTY / SAFETY (load-bearing — see STEP10-OPSVIEW-DESIGN.md):
 *  - Everything here is ILLUSTRATIVE and generic to the technique's TACTIC (plus a few common-technique
 *    overrides). Commands use placeholders (<target>/<user>/<host>) and are NEVER run. Nothing is tailored
 *    to the user's real hosts.
 *  - NON-WEAPONISED / NON-DESTRUCTIVE: no working exploits or payloads. For destructive tactics (impact) and
 *    the sensitive credential-access "dumping" class, we DESCRIBE the behaviour — we do not print an
 *    operational/destructive command. A deny-list test guards this.
 *  - The SOC view is GATED on the user's real posture (coverage): a detection is "in place" only when the
 *    move's coverage is 'detected' or 'covered'. We never claim WHICH detection, and never fabricate a real
 *    log — the alert line is explicitly an illustrative example tied to an ATT&CK data source for the tactic.
 *  - No fabricated ATT&CK ids/names — those come from the move itself. No probabilities of its own, no reachability (the
 *    modelled block rates of step 15 come from CyberSim / CyberPath and are the user's stated model).
 */
(function (global) {
  'use strict';

  // CTRLEFF: the Virtual Patching perimeter rate is the user's Control Effectiveness (CyberPath, the one source of the
  // coefficients), read when the framing is built — never a fixed number here
  function framing() {
    var P = global.CyberPath;
    var vp = P && P.getEffectiveness && P.fmtPct ? ': ' + P.fmtPct(P.getEffectiveness().vpPerimeter) + ' on perimeter steps' : ': its own rate on perimeter steps';
    return 'Illustrative only. These example commands are associated with the ATT&CK technique class — '
      + 'none is run against your system. The Security Analyst view reflects what your marked detections would plausibly '
      + 'surface. No exploit is executed; any block rate shown is the model you set (it grows with the share of relevant '
      + 'mitigations in place; Virtual Patching, hypothetical' + vp + '), not a measured likelihood.';
  }

  // The curated per-TACTIC content (Enterprise ATT&CK tactic shortnames). Each:
  //   cmds:  illustrative command CLASSES (placeholders; never run). `describe:true` → behaviour text, no command
  //          (used where an operational command would be destructive/sensitive).
  //   src:   the ATT&CK data source(s) that typically detect this tactic (grounds the SOC line).
  //   alert: an ILLUSTRATIVE SIEM alert line (clearly an example, never a real log).
  var TACTICS = {
    'reconnaissance': {
      label: 'Reconnaissance',
      cmds: ['nmap -sV -Pn <target>', 'theHarvester -d <domain> -b all', 'whois <domain>'],
      src: 'Network Traffic (flow/content)',
      alert: '[example] perimeter IDS: repeated port scan from <src-ip> against <target>',
    },
    'resource-development': {
      label: 'Resource development',
      describe: true,
      cmds: ['Adversary stages infrastructure off-estate (registers domains, stands up C2, builds tooling). '
        + 'Nothing runs on your hosts at this stage.'],
      src: 'Threat intel / passive DNS (off-estate)',
      alert: '[example] threat-intel match: newly-registered look-alike domain for <domain>',
    },
    'initial-access': {
      label: 'Initial access',
      cmds: ['# spearphishing message delivered to <user>', 'curl -s https://<target>/<public-endpoint>',
        '# exploit a vulnerable public-facing service'],
      src: 'Application Log / Email Gateway / Network Traffic',
      alert: '[example] WAF: anomalous request to <public-endpoint> on <target>; mail gateway flags lure to <user>',
    },
    'execution': {
      label: 'Execution',
      cmds: ['powershell -NoProfile -Command "<script>"', 'cmd.exe /c <command>', 'python3 -c "<script>"'],
      src: 'Process creation / Command execution (script-block & process logs)',
      alert: '[example] EDR: suspicious child process / PowerShell script-block on <host> by <user>',
    },
    'persistence': {
      label: 'Persistence',
      cmds: ['schtasks /create /tn <name> /tr <command> /sc onlogon', '# add a Run key / cron job / new service'],
      src: 'Scheduled Job / Windows Registry / Service creation / File',
      alert: '[example] SIEM: new scheduled task "<name>" created on <host> outside change window',
    },
    'privilege-escalation': {
      label: 'Privilege escalation',
      cmds: ['sudo -l', '# abuse a SUID binary / token, or a local privilege-escalation flaw'],
      src: 'Process creation / OS API / Logon session',
      alert: '[example] EDR: unexpected token manipulation / SUID abuse on <host>',
    },
    'defense-evasion': {
      label: 'Defense evasion',
      cmds: ['# clear or tamper with event logs; obfuscate tooling to evade controls'],
      src: 'Windows Event Log / Process / File',
      alert: '[example] SIEM: Security event log cleared (Event ID 1102) on <host>',
    },
    'credential-access': {
      label: 'Credential access',
      describe: true,
      cmds: ['Adversary harvests credential material (memory, the local account store, or cached tickets) and '
        + 'requests service tickets for offline cracking. Illustrative behaviour — no dumping command is shown.'],
      src: 'Process access to LSASS / Authentication logs / Kerberos service-ticket requests',
      alert: '[example] EDR: process accessed LSASS memory on <host>; burst of Kerberos TGS requests from <user>',
    },
    'discovery': {
      label: 'Discovery',
      cmds: ['whoami /all', 'net user /domain', 'net group "Domain Admins" /domain', 'systeminfo'],
      src: 'Process / Command execution',
      alert: '[example] EDR: domain/account discovery commands run in quick succession on <host> by <user>',
    },
    'lateral-movement': {
      label: 'Lateral movement',
      cmds: ['# authenticate to <host> with valid accounts over SMB/RDP/WinRM', 'psexec \\\\<host> -u <user> <command>'],
      src: 'Logon session / Network share / SMB·RDP·WinRM logs',
      alert: '[example] SIEM: lateral logon (type 3/10) to <host> from <src-host> with <user>',
    },
    'collection': {
      label: 'Collection',
      cmds: ['# stage files of interest; capture screen / clipboard / keystrokes into a local archive'],
      src: 'File access / Clipboard / Screen-capture API',
      alert: '[example] DLP: large staging archive assembled on <host> from sensitive shares',
    },
    'command-and-control': {
      label: 'Command and control',
      cmds: ['# beacon to <c2> over HTTPS or DNS on an encrypted channel'],
      src: 'Network Traffic (DNS/HTTPS) / Proxy logs',
      alert: '[example] NDR: periodic beacon from <host> to <c2> with low-variance intervals (possible C2)',
    },
    'exfiltration': {
      label: 'Exfiltration',
      cmds: ['# transfer the staged archive out over the C2 channel or to cloud storage'],
      src: 'Network Traffic / Data-transfer volume',
      alert: '[example] DLP/NDR: unusual outbound data volume from <host> to <external-dst>',
    },
    'impact': {
      label: 'Impact',
      describe: true,
      cmds: ['Impact techniques (e.g. data encrypted for ransom, defacement, or stopping a service) would run '
        + 'here. Illustrative behaviour only — no destructive command is shown or run.'],
      src: 'Windows Event Log / File modification / Service state',
      alert: '[example] SIEM: mass file-rename/modification burst and service stop on <host>',
    },
  };

  // generic fallback for tactics outside the Enterprise table (ICS / ATLAS / Mobile shortnames)
  var GENERIC = {
    label: 'Adversary action',
    describe: true,
    cmds: ['Adversary performs a technique of this class against the element. Illustrative only — no command '
      + 'is shown or run, and nothing is tailored to your environment.'],
    src: 'Relevant ATT&CK data sources for this technique',
    alert: '[example] SIEM/sensor: activity consistent with this technique on the affected element',
  };

  // a few common-technique OVERRIDES (by attackId) for a more specific illustrative line. Still non-operational.
  var OVERRIDES = {
    'T1190': { cmds: ['curl -s https://<target>/<vulnerable-endpoint>', '# exploit the public-facing application'], tactic: 'initial-access' },
    'T1566': { cmds: ['# spearphishing email with a lure delivered to <user>'], tactic: 'initial-access' },
    'T1078': { cmds: ['# sign in with valid (stolen/default) account credentials as <user>'], tactic: 'defense-evasion' },
    'T1059': { cmds: ['powershell -NoProfile -Command "<script>"', 'bash -c "<script>"'], tactic: 'execution' },
    'T1053': { cmds: ['schtasks /create /tn <name> /tr <command> /sc onlogon', 'crontab -e  # add <command>'], tactic: 'persistence' },
    'T1021': { cmds: ['# remote session to <host> over RDP/SMB/WinRM with <user>'], tactic: 'lateral-movement' },
    // step 14 (the threat model's sequences pivot over these): the protocol the sub-technique names, not psexec / NTLM
    'T1021.001': { cmds: ['# remote session to <host> over remote desktop (RDP) with <user>'], tactic: 'lateral-movement',
      src: 'Logon session (type 10 RemoteInteractive) / RDP connection logs',
      alert: '[example] SIEM: RDP logon (type 10) to <host> from <src-host> with <user>' },
    'T1021.004': { cmds: ['ssh <user>@<host>'], tactic: 'lateral-movement',
      src: 'sshd authentication log (auth.log / journald; OpenSSH/Operational on Windows) / SSH connection logs',
      alert: '[example] SIEM: SSH logon to <host> from <src-host> with <user> (sshd "Accepted publickey / password")' },
    'T1486': { describe: true, cmds: ['Data is encrypted for ransom on <host>. Illustrative behaviour only — no ransomware command is shown or run.'], tactic: 'impact' },
    'T1498': { describe: true, cmds: ['A network denial-of-service floods <target>. Illustrative behaviour only — no attack command is shown or run.'], tactic: 'impact' },
    'T1041': { cmds: ['# exfiltrate the staged data over the existing C2 channel'], tactic: 'exfiltration' },
    'T1071': { cmds: ['# C2 over a standard application-layer protocol (HTTPS/DNS) to <c2>'], tactic: 'command-and-control' },
  };

  var own = function (o, k) { return typeof k === 'string' && Object.prototype.hasOwnProperty.call(o, k); };
  // the move's first ENTERPRISE tactic (own-property checked, so 'constructor'/'__proto__' can never match), or null
  function firstEnterpriseTactic(tactics) {
    if (!Array.isArray(tactics)) return null;
    for (var i = 0; i < tactics.length; i++) if (own(TACTICS, tactics[i])) return tactics[i];
    return null;
  }

  /**
   * The illustrative attacker + SOC content for one walk move. Pure + deterministic.
   *  step: { attackId, name, tactics:[shortname], band, bandLabel, coverage, coverageWords, domain, ... }
   * Returns { framing, attacker, soc }. For an inert move (no technique) both panels say so honestly.
   */
  function playbookFor(step) {
    step = step && typeof step === 'object' ? step : {};
    var attackId = typeof step.attackId === 'string' ? step.attackId : null;
    var name = typeof step.name === 'string' ? step.name : null;
    var coverage = step.coverage || null;
    var coverageWords = step.coverageWords || '';
    var techLabel = (attackId ? attackId + ' · ' : '') + (name || step.label || 'this element');

    // inert element: no in-scope technique — be explicit, show no commands
    if (coverage === 'inert' || (!attackId && !name && !(step.tactics && step.tactics.length))) {
      return {
        framing: framing(),
        attacker: { title: 'Threat Actor', technique: techLabel, tactic: '—', illustrative: true,
          commands: ['# no in-scope technique maps to this element — nothing for an adversary to run here'],
          note: 'This element carries no in-scope technique.' },
        soc: { title: 'Security Analyst', state: 'inert', detectionInPlace: false, dataSource: '—', alerts: [],
          note: 'No in-scope technique on this element, so there is nothing to detect here.' },
      };
    }

    var ovr = own(OVERRIDES, attackId) ? OVERRIDES[attackId] : null;
    // the move's REAL tactic drives the label + the SOC data source; an override only refines the example commands
    // (its tactic is a fallback for a move that carries no Enterprise tactic)
    var tacticKey = firstEnterpriseTactic(step.tactics) || (ovr && own(TACTICS, ovr.tactic) ? ovr.tactic : null);
    var base = tacticKey ? TACTICS[tacticKey] : GENERIC;
    var cmds = (ovr && ovr.cmds) ? ovr.cmds : base.cmds;
    var describe = ovr ? !!ovr.describe : !!base.describe;
    // an override may also name the protocol's own log source / example alert (e.g. SSH: sshd's log, not Windows logons)
    var src = (ovr && ovr.src) || base.src, alertEx = (ovr && ovr.alert) || base.alert;

    // mitigation-aware attacker note — reads the coverage under the ACTIVE scenario and never claims efficacy. Under a
    // hypothetical scenario (Virtual Patching) a mitigation may be one the SCENARIO adds, so the note
    // must not say "you marked" (the same caveat the board's self-attestation carries).
    var forced = step.forced === true;
    var scen = step.presetLabel || 'this';
    // the 'None' scenario sets aside every control the user marked — never word its result as "you did not mark"
    var noneScen = step.preset === 'none';
    var mitInPlace = coverage === 'mitigated' || coverage === 'covered';
    var atkNote;
    if (mitInPlace) {
      atkNote = forced
        ? 'A mitigation in place under the hypothetical ' + scen + ' scenario would impede this technique class'
          + ' — this includes controls the scenario adds, not only what you marked in the Hunt Planning. Illustrative; no exploit is run.'
        : 'A mitigation you marked would impede this technique class (' + (coverageWords || 'mitigation marked in place') + ') — illustrative; no exploit is run.';
    } else if (coverage === 'unmapped') {
      atkNote = 'No control is mapped to this technique in the data.';
    } else {
      atkNote = forced
        ? 'No mitigation is in place for this technique class, even with the controls the hypothetical ' + scen + ' scenario adds.'
        : (noneScen
          ? 'No mitigation is in place under the None scenario, which sets aside the controls you marked.'
          : 'No mitigation is marked for this technique class in your current posture.');
    }

    // detection-gated SOC view. Scenarios force MITIGATIONS only (detections are always the user's own), so a detection
    // "in place" here is one the user marked. state: 'detected' | 'unmapped' | 'not-marked' (inert returned above).
    var detInPlace = coverage === 'detected' || coverage === 'covered';
    var soc;
    if (detInPlace) {
      soc = {
        title: 'Security Analyst', state: 'detected', detectionInPlace: true, dataSource: src,
        alerts: [alertEx],
        note: 'A detection you marked is in place for this technique (' + (coverageWords || 'detection marked in place')
          + '), so activity like this would plausibly surface — for example via ' + src + '. The line above is an illustrative example, not a real log.',
      };
    } else {
      // "unmapped" for the SOC = no DETECTION is mapped (even when mitigations are — e.g. every ATLAS technique), so the
      // analyst never says "not marked" about a detection that does not exist in the data
      var unmapped = coverage === 'unmapped' || step.detectionsMapped === false;
      soc = {
        title: 'Security Analyst', state: unmapped ? 'unmapped' : 'not-marked', detectionInPlace: false, dataSource: src, alerts: [],
        // no claim about the user's LOGGING (unknowable) — only that no marked detection would raise an alert
        note: (unmapped
          ? 'No detection is mapped to this technique in the data'
          : (noneScen
            ? 'No detection is in place under the None scenario, which sets aside the detections you marked'
            : 'No detection is marked for this technique in your current posture'))
          + ', so no alert would be raised here. A relevant detection would typically draw on ' + src + '.',
      };
    }

    return {
      framing: framing(),
      attacker: {
        title: 'Threat Actor', technique: techLabel,
        tactic: base.label,
        illustrative: true, describe: describe,
        commands: cmds.slice(),
        note: atkNote,
      },
      soc: soc,
    };
  }

  global.CyberPlaybook = {
    playbookFor: playbookFor,
    get FRAMING() { return framing(); },
    // exposed for tests
    TACTICS: TACTICS, OVERRIDES: OVERRIDES, GENERIC: GENERIC,
  };
})(typeof window !== 'undefined' ? window : this);
