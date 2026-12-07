/*
 * tm-engine.js — cyber threat modeling over a decomposed system, to the CSA Guide to Cyber Threat
 * Modelling §3.3 (STRIDE-LM threat identification) with MITRE ATT&CK attack modelling, and a second pass
 * for AI elements with the MAESTRO 7-layer framework and MITRE ATLAS.
 *
 * Global `TMEngine`. A port of the cyber-threat-modelling skill's STRIDE-LM engine (structural and
 * contextual gates, severity scoring, sequences and events). The lenses are the Sectorial Threat Profile written on the
 * page, each line read as the skill reads it; without one, the themes of the threat profile built on the Hunt Planning
 * tab, else the skill's default lens. Every cell that passes the gates gets one row per lens, and each row cites the
 * techniques MITRE attributes to the profile (◆) before the skill's own; the profile never removes a row. Every
 * technique, mitigation, detection strategy and case study comes from the local MITRE data (AttackDB),
 * so nothing printed is an ID MITRE doesn't publish. No DOM access here.
 *
 * run(model, ctx) -> result (the TMResult in the deliverable writers' contract)
 *   model: from TMParse; ctx: { models: { domain: SimEngine model }, selection, opts, system?,
 *   stp? (the Sectorial Threat Profile written on the page: text, one threat per line, or a list),
 *   shorter? (the shorter register: the best lens per category and at most two to five threats an element),
 *   kev? (a CISA KEV index from AttackSurface.kevIndexFromCtid / kevIndexFromRows: the KEV catalogue examples per
 *   attack-sequence step; without it the steps carry none and result.surface.kev.status is 'not-loaded') }
 * The ATT&CK attack sequences come from the shared attack surface (js/attack-surface.js, which must be loaded first, with
 * js/cybersim-kev.js for the KEV ranking): result.surface is what the Cyber Simulation reads back for its routes.
 */
(function (global) {
  'use strict';

  const CATEGORIES = [
    { code: 'S', name: 'Spoofing', property: 'Authenticity' },
    { code: 'T', name: 'Tampering', property: 'Integrity' },
    { code: 'R', name: 'Repudiation', property: 'Non-repudiation' },
    { code: 'I', name: 'Information Disclosure', property: 'Confidentiality' },
    { code: 'D', name: 'Denial of Service', property: 'Availability' },
    { code: 'E', name: 'Elevation of Privilege', property: 'Authorisation' },
    { code: 'LM', name: 'Lateral Movement', property: 'Containment' },
  ];
  const CAT = Object.fromEntries(CATEGORIES.map(c => [c.code, c]));
  const CODES = CATEGORIES.map(c => c.code);

  // STRIDE-per-element (CSA Figure 12): an external entity can only be spoofed or fail to be held to
  // account; a data store can't be spoofed or escalate. This gate overrides every other signal.
  const APPLICABLE = {
    entity: new Set(['S', 'R']),
    process: new Set(CODES),
    cluster: new Set(CODES),
    datastore: new Set(['T', 'R', 'I', 'D', 'LM']),
  };

  // What a category costs if it lands, before the target is considered (skill: _IMPACT).
  const IMPACT = { I: 2, E: 2, D: 2, T: 1, LM: 1, S: 1, R: 0 };

  // Two tiers of sensitive data (skill): crown-jewel data turns a breach into a board-level event.
  const CROWN_WORDS = ['restricted', 'classified', 'pii', 'personal data', 'payment', 'card', 'financial', 'health',
    'medical', 'secret', 'credential', 'private key'];
  const SENSITIVE_WORDS = CROWN_WORDS.concat(['confidential', 'sensitive', 'internal only', 'proprietary']);
  const EXPOSED_WORDS = ['dmz', 'untrusted', 'external', 'public', 'internet', 'perimeter', 'edge'];
  // A zone outside the system (the Internet, a partner's or a supplier's network), and one that is the system's own
  // exposed tier even when it is named for what it faces ('DMZ (Untrusted)', 'Internet Edge', 'External-facing services').
  const OUTSIDE_ZONE = /\b(internet|external|outside|third[- ]part(y|ies)|partners?|vendors?|suppliers?)\b/;
  const SYSTEM_EDGE = /\b(dmz|perimeter|edge|facing|exposed|subnets?)\b/;

  // Generic candidates per category and element type (skill: _CANDIDATES), used when the profile has no
  // technique for a cell an observed theme covers, and for runs without a profile. Validated against the DB.
  const CANDIDATES = {
    // T1684.001 Impersonation (ATT&CK v18+); T1656 for older data
    S: { entity: ['T1566.001', 'T1566.002', 'T1078', 'T1684.001', 'T1656'], process: ['T1078', 'T1550.001', 'T1557', 'T1036'],
      cluster: ['T1078', 'T1557', 'T1036'], datastore: ['T1078', 'T1550.001'] },
    T: { entity: ['T1565.002', 'T1557'], process: ['T1565.001', 'T1505.003', 'T1554', 'T1195.002'],
      cluster: ['T1565.001', 'T1505.003'], datastore: ['T1565.001', 'T1485', 'T1491.001'] },
    R: { entity: ['T1070', 'T1685.005', 'T1562.008'], process: ['T1070', 'T1685.001', 'T1685.005', 'T1562.001', 'T1070.006'],
      cluster: ['T1070', 'T1685.001', 'T1562.001', 'T1070.006'], datastore: ['T1070.004', 'T1070.006', 'T1685.005', 'T1562.008'] },
    I: { entity: ['T1114.001', 'T1056.001'], process: ['T1005', 'T1552.001', 'T1040', 'T1041'],
      cluster: ['T1005', 'T1552.001'], datastore: ['T1005', 'T1213', 'T1530', 'T1119'] },
    D: { entity: ['T1498.001'], process: ['T1499.004', 'T1498.001', 'T1489', 'T1529'],
      cluster: ['T1499.004', 'T1498.001'], datastore: ['T1486', 'T1485', 'T1490'] },
    E: { entity: ['T1078.003'], process: ['T1068', 'T1190', 'T1548.002', 'T1134.001'],
      cluster: ['T1068', 'T1548.002'], datastore: ['T1078.003', 'T1068'] },
    LM: { entity: ['T1534'], process: ['T1021.001', 'T1021.002', 'T1570', 'T1210'],
      cluster: ['T1021.002', 'T1570'], datastore: ['T1021.002', 'T1550.002'] },
  };

  // The same for elements that live in a cloud or SaaS platform, where host techniques don't apply.
  const CLOUD_CANDIDATES = {
    S: ['T1078.004', 'T1550.001', 'T1606.002'], T: ['T1578', 'T1525', 'T1098.001'], R: ['T1685.002', 'T1562.008', 'T1070'],
    I: ['T1530', 'T1537', 'T1213'], D: ['T1485', 'T1496', 'T1490'], E: ['T1078.004', 'T1098.003', 'T1651'],
    LM: ['T1021.007', 'T1550.001'],
  };

  // Which ATT&CK tactics (kill-chain phase short names, Enterprise and ICS) serve each category. ICS v18+
  // shares Enterprise's names and files its evasion techniques under 'evasion'; older data used '-ics' names.
  const CATEGORY_TACTICS = {
    S: ['initial-access', 'credential-access', 'stealth', 'defense-evasion', 'evasion', 'initial-access-ics', 'evasion-ics'],
    T: ['persistence', 'stealth', 'defense-evasion', 'execution', 'persistence-ics', 'impair-process-control', 'execution-ics'],
    R: ['defense-impairment', 'defense-evasion', 'stealth', 'evasion', 'evasion-ics'],
    I: ['collection', 'exfiltration', 'credential-access', 'collection-ics'],
    D: ['impact', 'inhibit-response-function', 'impact-ics'],
    E: ['privilege-escalation', 'execution', 'initial-access', 'privilege-escalation-ics', 'execution-ics'],
    LM: ['lateral-movement', 'lateral-movement-ics'],
  };
  // Techniques that fit a category by what they do, whatever tactic MITRE files them under (Enterprise, then
  // ICS: T08xx and the v18+ T1691-T1695 / T1701 IDs, which only OT elements are offered).
  const CATEGORY_FIT = {
    S: /^T(1078|1550|1557|1036|1566|1598|1656|1684|1606|1556|1110|1539|1528|1621|1111|1134|1199|1553|1534|1585|1586|1564\.008|0849|0848|0856|0859|1692\.002|1694)\b/,
    T: /^T(1565|1505|1554|1195|1542|1601|1037|1543|1547|1574|1053|1098|1136|1546|1525|1612|1610|1578|1072|1014|1112|1222|1484|1556|1205|1647|0831|0832|0836|0806|0855|0821|0889|0835|0838|0858|0873|1692|1693)\b/,
    R: /^T(1070|1562|1685|0872)\b/,
    I: /^T(1005|1039|1213|1119|1560|1074|1114|1530|1041|1048|1567|1020|1029|1030|1537|1040|1552|1555|1003|1602|1056|1125|1113|1123|1185|1115|1212|1558|1539|0801|0802|0811|0830|0845|0852|0861|0868|0877|0882|0887|0893)\b/,
    D: /^T(1486|1485|1490|1489|1529|1499|1498|1561|1491|1565|1496|1657|1531|1495|0813|0814|0815|0816|0826|0827|0829|0837|0880|0881|0809|1691|1695)\b/,
    E: /^T(1068|1190|1548|1134|1611|1078|1055|1203|1059|1133|1212|1210|1574|1484|0890|0874|0819|0822|0866)\b/,
    LM: /^T(1021|1570|1210|1534|1550|1563|1072|1080|1090|1572|1599|0866|0867|0886|0859|1694)\b/,
  };

  // Within a category, the techniques that best express it rank first.
  const PREFER = {
    S: /^T(1078|1556|1550|1606|1557|1199|1566|1684|1036\.00[45]|0849|0848|0856|1692\.002)\b/,
    T: /^T(1554|1601|1542|1505|1565|1037|1525|1195|1014|1543|0831|0832|0836|0806|0855|0821|0889|1692|1693)\b/,
    R: /^T(1070|1685\.00[1-6]|1562\.00[238]|1562\.01[12]|0872)\b/,
    I: /^T(1005|1039|1213|1530|1602|1040|1552|1555|1003|1041|1048|1567|1114|0882|0801|0811|0893)\b/,
    D: /^T(1486|1485|1490|1489|1529|1499|1498|1561|0813|0814|0815|0816|0826|0827|0829|0837|0880|0881|0809)\b/,
    E: /^T(1068|1190|1611|1548|1078|1134|1133|1210|0890|0819)\b/,
    LM: /^T(1021|1570|1210|1550|1563|1599|1534|1072|0866|0867|0886|0859)\b/,
  };
  // What a data store's own Tampering looks like: its data changed, destroyed or encrypted, or the images and
  // software it holds implanted. Host implants, rootkits and boot persistence are threats to a server, not to
  // the data it stores.
  const DATASTORE_TAMPERING = /^T(1565|1485|1491|1486|1561|1525|1195|0809)\b/;
  // ...and for a store of keys, secrets or identities, the accounts, permissions and policies that guard them
  const GUARD_TAMPERING = /^T(1098|1484|1222)\b/;
  const GUARD_CANDIDATES = ['T1098', 'T1484'];
  // A data store's repudiation is about its records: logs, files and timestamps cleared or disabled, not a host's
  // network-connection history, share mappings or persistence.
  const DATASTORE_REPUDIATION = /^T(?:1070(?:\.00[1246])?|1685\.00[12456]|1562\.00[28]|1562\.012|0872)$/;
  // An external entity that is a device or a system (vendor and built-in default accounts are on those, not on the
  // people or partners an entity stands for).
  const DEVICE_WORDS = /\b(devices?|sensors?|iot|ot|systems?|appliances?|equipment|machines?|controllers?|plcs?|terminals?|printers?|cameras?|servers?)\b/;

  /*
   * Threat themes: how a threat profile's techniques group into Sectorial Threat Profile lenses. A theme
   * becomes a lens when the profile uses at least one of its techniques ('Observed'). Each names the STRIDE-LM
   * categories it emphasises, the elements it bears on, the generic techniques it adds per category, and how
   * the attack ends — so an espionage lens and a ransomware lens over the same database read differently.
   */
  const THEMES = [
    { key: 'edge', name: 'Exploitation of internet-facing services and edge devices', short: 'Edge exploitation',
      ids: /^T(1190|1133|1587\.004|1588\.00[56]|1595|1203)\b/, categories: ['E', 'T', 'S'],
      targets: { exposed: true, tags: ['network', 'web'] }, extra: { E: ['T1190', 'T1068'], T: ['T1505.003', 'T1554'] },
      ending: 'a perimeter foothold that every later step builds on' },
    { key: 'phishing', name: 'Phishing and user-targeted intrusion', short: 'Phishing',
      ids: /^T(1566|1598|1204|1189|1534|1656|1684|1585|1586|1608)\b/, categories: ['S'],
      targets: { types: ['entity'], tags: ['people', 'email', 'web'] }, extra: { S: ['T1566.002', 'T1598.003'] },
      ending: 'stolen access used to reach the systems the victim can reach' },
    { key: 'credentials', name: 'Credential theft and abuse of valid accounts', short: 'Credential abuse',
      ids: /^T(1078|1110|1003|1552|1555|1556|1558|1550|1539|1528|1606|1621|1111|1212|1187|1098)\b/, categories: ['S', 'E', 'I'],
      targets: { authExposed: true, tags: ['identity', 'admin', 'secrets', 'people'] }, extra: { S: ['T1078', 'T1550'], E: ['T1078.003'] },
      ending: 'trusted identities in the attacker’s hands, so later activity looks legitimate' },
    { key: 'network', name: 'Network device and network infrastructure compromise', short: 'Network-device compromise',
      ids: /^T(1040|1556\.004|1601|1599|1602|1205|1095|1090|1572|1557|1542\.005|1600|1037)\b/, platforms: ['Network Devices'],
      categories: ['T', 'I', 'LM', 'R'], targets: { tags: ['network'] },
      extra: { T: ['T1601.001', 'T1556.004'], I: ['T1040', 'T1602'], LM: ['T1599', 'T1090'] },
      ending: 'persistent, hard-to-detect control of the network path, with traffic and credentials intercepted' },
    { key: 'virtualisation', name: 'Hypervisor, container and virtualisation compromise', short: 'Virtualisation compromise',
      ids: /^T(1611|1610|1609|1612|1613|1525|1578|1564\.006|1059\.012)\b/, platforms: ['ESXi', 'Containers'],
      categories: ['E', 'T', 'LM', 'I'], targets: { tags: ['virtualisation'] },
      extra: { E: ['T1611', 'T1068'], T: ['T1525', 'T1543'], LM: ['T1021.004', 'T1570'], I: ['T1005', 'T1213'] },
      ending: 'control of the platform underneath every workload, invisible to the guests' },
    { key: 'cloud', name: 'Cloud, SaaS and identity-provider abuse', short: 'Cloud abuse',
      ids: /^T(1078\.004|1530|1537|1580|1538|1651|1098\.00[13]|1136\.003|1606\.002|1199|1648|1666)\b/,
      platforms: ['IaaS', 'SaaS', 'Identity Provider', 'Office Suite'], categories: ['I', 'E', 'S', 'R'],
      targets: { tags: ['cloud', 'identity'] }, extra: { I: ['T1530', 'T1537'], E: ['T1078.004'], S: ['T1550.001'], R: ['T1685.002'] },
      ending: 'cloud-hosted data and control-plane access taken through legitimate cloud interfaces' },
    { key: 'persistence', name: 'Persistent implants on servers and appliances', short: 'Implants',
      ids: /^T(1505|1543|1547|1053|1554|1542|1037|1136|1546|1574|1014|1098)\b/, tactics: ['persistence'],
      categories: ['T', 'E'], targets: { exposed: true, tags: ['network', 'virtualisation', 'web', 'cicd', 'identity'], nonEntity: true },
      extra: { T: ['T1505.003', 'T1554', 'T1543'] },
      ending: 'access that survives reboots, patching and password changes' },
    { key: 'evasion', name: 'Defence evasion and anti-forensics', short: 'Anti-forensics',
      ids: /^T(1070|1562|1685|1036|1027|1014|1564|1620|1218|1112|1222|1497|1480|1600)\b/,
      tactics: ['defense-evasion', 'defense-impairment', 'stealth', 'evasion'], categories: ['R', 'T'],
      targets: { tags: ['logging', 'network', 'virtualisation', 'identity', 'secrets'], exposed: true, nonEntity: true },
      extra: { R: ['T1070', 'T1685.001', 'T1685.005'], T: ['T1562.001'] },
      ending: 'activity that leaves no reliable record, so it cannot be scoped or attributed' },
    { key: 'lateral', name: 'Lateral movement through trusted connections', short: 'Lateral movement',
      ids: /^T(1021|1570|1210|1534|1550|1563|1072|1080)\b/, tactics: ['lateral-movement', 'lateral-movement-ics'],
      categories: ['LM'], targets: { pivot: true }, extra: { LM: ['T1021.004', 'T1570', 'T1021.001'] },
      ending: 'reach extended across trust zones toward the crown jewels' },
    { key: 'collection', name: 'Collection and exfiltration of sensitive data', short: 'Data theft',
      ids: /^T(1005|1039|1213|1119|1560|1074|1114|1530|1041|1048|1567|1020|1029|1030|1537|1602)\b/,
      tactics: ['collection', 'exfiltration', 'collection-ics'], categories: ['I'],
      targets: { sensitive: true, types: ['datastore'] }, extra: { I: ['T1005', 'T1213', 'T1041', 'T1560.001'] },
      ending: 'sensitive data exfiltrated, quietly and over time' },
    { key: 'impact', name: 'Disruption, destruction and extortion', short: 'Disruption',
      ids: /^T(1486|1485|1490|1489|1529|1499|1498|1561|1491|1565|1496|1657|1531|1495)\b/,
      tactics: ['impact', 'inhibit-response-function', 'impair-process-control'], categories: ['D', 'T'],
      targets: { crown: true, dependants: true },
      extra: { D: ['T1486', 'T1490', 'T1489'], T: ['T1565.001'] },
      ending: 'services stopped or data destroyed, with extortion likely to follow' },
    { key: 'execution', name: 'Privilege escalation and code execution on hosts', short: 'Host compromise',
      ids: /^T(1068|1548|1134|1055|1059|1203|1106|1569|1047|1611|1574)\b/, tactics: ['execution', 'privilege-escalation'],
      categories: ['E', 'T'], targets: { exposed: true, tags: ['virtualisation', 'web', 'cicd', 'identity'], nonEntity: true },
      extra: { E: ['T1068', 'T1548'], T: ['T1059'] },
      ending: 'administrative control of the host and everything it runs' },
    { key: 'supply', name: 'Supply-chain and trusted-relationship compromise', short: 'Supply-chain compromise',
      ids: /^T(1195|1199|1072|1554|1553)\b/, categories: ['T', 'S', 'E'],
      targets: { tags: ['thirdparty', 'cicd'] }, extra: { T: ['T1195.002', 'T1554'], S: ['T1199', 'T1553.002'], E: ['T1072'] },
      ending: 'trusted code or access abused to reach whatever the supplier could reach' },
    { key: 'c2', name: 'Covert command and control', short: 'Covert C2',
      ids: /^T(1071|1573|1105|1102|1219|1001|1008|1568|1132|1104|1665)\b/, tactics: ['command-and-control', 'command-and-control-ics'],
      categories: ['I', 'LM'], targets: { exposed: true, tags: ['network'], nonEntity: true }, extra: { I: ['T1041', 'T1048.003'] },
      ending: 'a covert channel that blends with legitimate traffic' },
  ];

  /*
   * A written Sectorial Threat Profile: each line selects a lens as the skill does (stride_lm._STP_LENSES: the first
   * lens one of whose words the line contains, else the default lens). A lens sets the actor, the categories it
   * emphasises, the techniques it adds per category and how the attack ends. themes: the profile's threat themes whose
   * techniques a lens prefers (◆) when a threat profile is also built on the Hunt Planning tab (null: all of them).
   */
  const STP_LENSES = [
    { key: 'ransomware', short: 'Ransomware', match: ['ransomware', 'extortion', 'encrypt'],
      actor: 'Cybercriminal / Ransomware affiliate (e.g. Akira, RansomHub-class)', emphasise: ['D', 'LM', 'I'],
      extra: { D: ['T1486', 'T1490', 'T1489'], I: ['T1567.002'], LM: ['T1021.001'] },
      ending: 'systems encrypted and stolen data used for double extortion',
      themes: ['impact', 'lateral', 'collection', 'credentials', 'edge', 'evasion'] },
    { key: 'espionage', short: 'Espionage', match: ['state', 'sponsored', 'espionage', 'apt', 'nation', 'exfiltrat'],
      actor: 'State-sponsored APT (persistent, low-and-slow, intelligence-driven)', emphasise: ['I', 'LM', 'S', 'R'],
      extra: { I: ['T1041', 'T1048.003', 'T1560.001'], R: ['T1070', 'T1685.005'], LM: ['T1021.001', 'T1550.002'] },
      ending: 'sustained covert access with sensitive data exfiltrated over months',
      themes: ['collection', 'c2', 'credentials', 'evasion', 'lateral', 'edge', 'network', 'persistence', 'virtualisation', 'cloud'] },
    { key: 'supply', short: 'Supply-chain compromise', match: ['supply chain', 'third party', 'third-party', 'vendor', 'supplier', 'dependency'],
      actor: 'Supply chain actor (compromised vendor, maintainer, or integrator)', emphasise: ['T', 'S', 'E'],
      extra: { T: ['T1195.001', 'T1195.002', 'T1554'], S: ['T1199', 'T1553.002'], E: ['T1072'] },
      ending: 'trusted code or access abused to reach systems the vendor could reach',
      themes: ['supply', 'persistence', 'execution'] },
    { key: 'shared', short: 'Shared-infrastructure pivot', match: ['shared infrastructure', 'shared', 'multi-tenant', 'tenant', 'cloud platform'],
      actor: 'Attacker pivoting via shared infrastructure or a co-tenant', emphasise: ['LM', 'I', 'E'],
      extra: { LM: ['T1210', 'T1021.002'], I: ['T1530'], E: ['T1078.004'] },
      ending: 'blast radius extending across tenants sharing the platform',
      themes: ['cloud', 'virtualisation', 'lateral', 'credentials'] },
    { key: 'insider', short: 'Insider', match: ['insider', 'employee', 'privileged user'],
      actor: 'Malicious or negligent insider', emphasise: ['I', 'R', 'T'],
      extra: { I: ['T1005', 'T1052.001'], R: ['T1070', 'T1685.005'] },
      ending: 'data removed by someone who was authorised to see it',
      themes: ['collection', 'evasion', 'credentials'] },
  ];
  const STP_DEFAULT = { key: 'default', short: 'External attack', actor: 'External attacker (opportunistic)', emphasise: [],
    extra: {}, ending: 'unauthorised access to the affected component', themes: null };
  const STP_MAX = 30;   // lines read from a written STP (the server's limit on lenses sent to Claude)

  /**
   * The threats of a written STP, one per line, as the skill reads a pasted profile (run_threat_model._load_stp):
   * bullets and numbering dropped, blank lines skipped.
   */
  function stpThreats(text) {
    const out = [];
    for (const line of String(text || '').split(/\r\n|\r|\n/)) {
      let clean = line.trim().replace(/^[-*• ]+/, '').trim();
      if (/^\d+$/.test(clean.slice(0, 2).replace(/\.+$/, ''))) {
        const at = clean.indexOf('. ');
        if (at >= 0) clean = clean.slice(at + 2);
      }
      if (clean) out.push(clean);
    }
    return out;
  }
  /** The lens a written threat selects (skill: StrideLM._lens). */
  const stpLens = threat => {
    const low = threat.toLowerCase();
    return STP_LENSES.find(l => l.match.some(token => low.includes(token))) || STP_DEFAULT;
  };

  // Element tags from what an element is called and does (label, purpose, zone).
  const TAGS = [
    ['network', /\b(router|switch|firewall|vpn|gateway|waf|load ?balancer|proxy|dns|network|connectivity|edge|ddos|sd-?wan|wan|lan|vlan|segmentation)\b/],
    // the platform itself, not anything that computes or hosts (a Kafka cluster, a GPU farm)
    ['virtualisation', /\b(hypervisors?|virtuali[sz]ation|vmware|esxi|vcenter|vsphere|hyper-?v|vm|vms|virtual machines?|containers?|kubernetes|k8s|docker|pods?|openshift)\b/],
    ['cloud', /\b(cloud|saas|tenant|s3|blob|bucket|azure|aws|gcp|iaas|paas|m365|o365|office 365|workspace)\b/],
    ['identity', /\b(iam|identity|idp|sso|active directory|ad|directory|ldap|okta|entra|kerberos|pam|authentication|auth)\b/],
    ['secrets', /\b(key|keys|kms|hsm|secret|secrets|vault|certificate|pki|credential)\b/],
    ['logging', /\b(log|logs|logging|siem|audit|monitoring|observability|telemetry|soc|lineage|evidence)\b/],
    ['admin', /\b(admin|admins|administrator|administrators|privileged|operator|operators|root|jump ?host|bastion)\b/],
    ['people', /\b(user|users|customer|customers|citizen|citizens|staff|employee|employees|public|researcher|researchers|agency|agencies|partner|partners|admin|administrators)\b/],
    ['thirdparty', /\b(third[- ]party|vendor|vendors|supplier|suppliers|partner|partners|external|provider|providers|contractor|collaborators?)\b/],
    ['cicd', /\b(ci\/cd|cicd|pipeline|pipelines|devops|mlops|llmops|build|deploy|deployment|registry|repository|repo|artifact|artefact|package|update)\b/],
    ['web', /\b(web|portal|website|api|application|app|apps|frontend|front-end|https?)\b/],
    ['email', /\b(email|e-mail|mail|exchange|smtp)\b/],
    // not an IT 'domain controller' or 'IDS sensor'
    ['ot', /\b(ot|ics|scada|plcs?|hmis?|rtus?|historian|dcs|iot|field devices?|safety instrumented|(?:programmable logic|safety|field|process|automation|industrial) controllers?)\b|(?<!\b(?:ids|ips|edr|xdr|security|network|intrusion) )\bsensors?\b/],
  ];

  const PLATFORMS_BY_TAG = {
    network: ['Network Devices', 'Linux'],
    virtualisation: ['ESXi', 'Linux', 'Containers'],
    cloud: ['IaaS', 'SaaS', 'Identity Provider'],
    identity: ['Identity Provider', 'Windows', 'Linux'],
    email: ['Office Suite', 'Windows'],
    ot: ['Embedded'],
  };
  // Office Suite techniques (mailbox and document collection) only where the element is an office suite or mail.
  const OFFICE_WORDS = /\b(m365|o365|office ?365|microsoft 365|google workspace|workspace|sharepoint|onedrive|outlook)\b/;
  const ON_PREM = /\bon[- ]?prem(ise|ises)?\b/;
  const CLOUD_TAG = TAGS.find(([t]) => t === 'cloud')[1];
  const SERVER_PLATFORMS = ['Linux', 'Windows', 'macOS', 'Containers'];
  // Network devices by what they are called: a router, switch, firewall, WAF, load balancer or VPN, or a 'network' element
  // whose purpose lists network gear. Not a server ('Firewall Management Server'), nor a gateway, proxy or DNS service, a
  // payment or message 'switch' or an LLM 'router': those are software on a host that may well run Windows.
  const NETWORK_DEVICE = /\b(routers?|switch(es)?|firewalls?|wafs?|load ?balancers?|ddos|sd-?wan|vpn|network\s*(&|and|\/)?\s*(connectivity|segmentation|devices?|infrastructure|appliances?))\b/;
  const NETWORK_GEAR = /\b(routers?|switch(es)?|firewalls?|load ?balancers?|network (devices?|appliances?|infrastructure))\b/;
  const NOT_A_DEVICE = /\b(servers?|hosts?|workstations?|laptops?|desktops?|vms?)\b|\b(payment|card|transaction|eft|atm|pos|message|messaging|event|interbank|kvm|feature|llm|model|prompt|query|semantic|api|request|agent|ai)\s+(switch(es)?|routers?)\b/;
  // Techniques that need a person at a client (a browser, a mail reader): not for servers and devices.
  const USER_SIDE = /^T(1203|1204|1189|1566|1598|1534|1185)\b/;
  // Mailbox collection: only for mail systems (and the people who use them).
  const MAIL_SIDE = /^T1114\b/;
  // Techniques that are about this kind of element.
  const TAG_PREFER = {
    network: /^T(1040|1557|1602|1601|1556\.004|1599|1205|1095|1090|1600|1542\.005)\b/,
    virtualisation: /^T(1611|1610|1525|1578|1059\.012|1505\.006|1564\.006|1675|1068)\b/,
    cloud: /^T(1530|1537|1078\.004|1651|1538|1580|1098\.00[13]|1685\.002)\b/,
    identity: /^T(1556|1606|1558|1003|1098|1078|1621|1111)\b/,
    secrets: /^T(1552|1555|1649|1606|1003)\b/,
    logging: /^T(1070|1685|1562)\b/,
    web: /^T(1190|1505\.003|1133|1059\.007)\b/,
    cicd: /^T(1195|1072|1554|1608|1199)\b/,
    ot: /^T(0\d{3}|169[1-5]|1701)\b/,   // ICS (Enterprise owns T1686-T1690 and T1696-T1700)
  };

  // Short threat titles for the DFD octagons, by technique (most specific first).
  const TITLES = {
    T1190: 'Edge exploit', T1133: 'Remote-access abuse', 'T1587.004': 'Exploit development', T1203: 'Client exploit',
    T1566: 'Phishing', 'T1566.001': 'Spear-phishing attachment', 'T1566.002': 'Spear-phishing link', T1598: 'Credential phishing',
    T1204: 'User execution', T1189: 'Drive-by compromise', T1534: 'Internal phishing', T1656: 'Impersonation',
    T1684: 'Social engineering', 'T1684.001': 'Impersonation', 'T1684.002': 'Email spoofing',
    T1078: 'Valid-account abuse', 'T1078.004': 'Cloud account abuse', 'T1078.003': 'Local account abuse', T1110: 'Password guessing',
    T1003: 'Credential dumping', T1552: 'Unsecured credentials', 'T1552.001': 'Credentials in files', T1555: 'Password-store theft',
    T1556: 'Authentication tampering', 'T1556.004': 'Device auth bypass', T1558: 'Kerberos ticket theft', T1550: 'Token / hash reuse',
    'T1550.001': 'Token theft', T1539: 'Session-cookie theft', T1528: 'App token theft', T1606: 'Forged credentials',
    T1621: 'MFA fatigue', T1111: 'MFA interception', T1212: 'Credential-access exploit', T1187: 'Forced authentication',
    T1040: 'Traffic sniffing', T1557: 'Interception (MITM)', T1601: 'Device image tampering', 'T1601.001': 'Firmware implant',
    T1599: 'Segmentation bypass', T1602: 'Config theft', T1205: 'Port-knocking backdoor', T1095: 'Covert channel',
    T1090: 'Proxy relay', T1572: 'Protocol tunnelling', T1542: 'Boot implant', T1600: 'Crypto weakening',
    T1611: 'Escape to host', T1610: 'Rogue container', T1609: 'Container exec abuse', T1612: 'Image built on host',
    T1613: 'Container discovery', T1525: 'Implanted image', T1578: 'Snapshot abuse', 'T1564.006': 'Hidden VM',
    T1530: 'Cloud data theft', T1537: 'Exfil to cloud account', T1580: 'Cloud discovery', T1538: 'Cloud dashboard abuse',
    T1651: 'Cloud admin commands', T1098: 'Account manipulation', 'T1098.004': 'SSH key implant', T1136: 'Rogue account',
    T1505: 'Server implant', 'T1505.003': 'Web shell', T1543: 'Rogue service', T1547: 'Autostart implant',
    T1053: 'Scheduled-task abuse', T1554: 'Binary implant', T1037: 'Boot-script implant', T1546: 'Event-trigger implant',
    T1574: 'Hijacked execution', T1014: 'Rootkit', T1070: 'Log wiping', 'T1070.004': 'Evidence deletion', 'T1070.006': 'Timestomping',
    'T1070.002': 'Log clearing', 'T1070.003': 'History clearing', 'T1070.007': 'Connection-log wiping',
    T1562: 'Defences disabled', 'T1562.001': 'Security tools disabled', 'T1562.008': 'Cloud logs disabled',
    T1685: 'Security tools disabled', 'T1685.001': 'Event logging disabled', 'T1685.002': 'Cloud logs disabled',
    'T1685.003': 'Tool display spoofed', 'T1685.004': 'Audit logging disabled', 'T1685.005': 'Event logs cleared',
    'T1685.006': 'System logs cleared',
    T1036: 'Masquerading', T1027: 'Obfuscated payload', T1564: 'Hidden artefacts', T1620: 'In-memory loading',
    T1218: 'Proxy execution', T1112: 'Registry tampering', T1222: 'Permission tampering', T1497: 'Sandbox evasion',
    T1021: 'Remote-service pivot', 'T1021.001': 'RDP pivot', 'T1021.002': 'SMB pivot', 'T1021.004': 'SSH pivot',
    T1570: 'Tool transfer', T1210: 'Remote exploit pivot', T1563: 'Session hijack', T1072: 'Deploy-tool abuse',
    T1080: 'Tainted share', T1005: 'Data theft', T1039: 'Share data theft', T1213: 'Repository data theft',
    T1119: 'Automated collection', T1560: 'Data archived', T1074: 'Data staged', T1114: 'Email collection',
    T1041: 'Exfil over C2', T1048: 'Exfil (alt protocol)', T1567: 'Exfil to web service', T1020: 'Automated exfil',
    T1029: 'Scheduled exfil', T1030: 'Size-limited exfil', T1056: 'Input capture', T1113: 'Screen capture',
    T1486: 'Data encrypted', T1485: 'Data destruction', T1490: 'Recovery inhibited', T1489: 'Service stop',
    T1529: 'Shutdown / reboot', T1499: 'Endpoint DoS', T1498: 'Network DoS', T1561: 'Disk wipe', T1491: 'Defacement',
    T1565: 'Data manipulation', T1496: 'Resource hijacking', T1657: 'Financial theft', T1531: 'Access removal',
    T1195: 'Supply-chain compromise', 'T1195.002': 'Software supply chain', T1199: 'Trusted-party abuse', T1553: 'Trust controls subverted',
    T1068: 'Privilege escalation', T1548: 'Elevation abuse', T1134: 'Token manipulation', T1055: 'Process injection',
    T1059: 'Script execution', T1106: 'Native API abuse', T1569: 'Service execution', T1047: 'WMI execution',
    T1071: 'C2 over app protocol', T1573: 'Encrypted C2', T1105: 'Tool ingress', T1102: 'Web-service C2',
    T1219: 'Remote-access tool', T1001: 'Obfuscated C2', T1008: 'Fallback channel', T1568: 'Dynamic C2',
    T1046: 'Service scanning', T1018: 'Host discovery', T1082: 'System discovery', T1087: 'Account discovery',
    T1595: 'Active scanning',
    // ICS
    T0813: 'Denial of control', T0814: 'Device DoS', T0815: 'Denial of view', T0816: 'Device restart / shutdown',
    T0826: 'Loss of availability', T0827: 'Loss of control', T0829: 'Loss of view', T0837: 'Loss of protection',
    T0880: 'Loss of safety', T0881: 'Service stop', T0809: 'Data destruction', T0831: 'Control manipulated',
    T0832: 'View manipulated', T0836: 'Parameter tampering', T0806: 'I/O brute force', T0855: 'Unauthorised command',
    T1692: 'Unauthorised message', 'T1692.001': 'Unauthorised command', 'T1692.002': 'Spoofed reporting',
    T1693: 'Firmware tampering', T0821: 'Controller tasking changed', T0889: 'Program modified', T0872: 'Indicator removal',
    T0849: 'Masquerading', T0848: 'Rogue master', T0859: 'Valid-account abuse', T0866: 'Remote exploit pivot',
    T0867: 'Tool transfer', T0886: 'Remote-service pivot', T0882: 'Operational data theft', T0801: 'Process monitoring',
    T0811: 'Repository data theft', T0893: 'Data theft', T0890: 'Privilege escalation', T0819: 'Edge exploit',
    T0822: 'Remote-access abuse', T1694: 'Insecure credentials', 'T1694.001': 'Default credentials',
    'T1694.002': 'Hardcoded credentials', T1691: 'Messages blocked', T1695: 'Communications blocked',
  };
  // Technique roles in a sequence of attack: getting credentials, using them, holding on, the way in.
  const CREDENTIAL_THEFT = /^T(1566|1598|1534|1585|1586|1003|1552|1555|1557|1539|1528|1111|1056|1606|1558|1212|1187|0865)\b/;
  const AUTH_USE = /^T(1078|1550|1199|1556|1684|1656|1134|1110|1621|0859|1694)\b/;
  const HOLD_TACTICS = ['persistence', 'stealth', 'defense-impairment', 'defense-evasion', 'evasion', 'persistence-ics', 'evasion-ics'];
  const FOOTHOLD = /^T(1190|1133|0819|0822|0866)\b/;
  // Classification words that open a sensitivity ('Restricted — PII', 'Internal + Confidential (sessions)').
  const CLASSIFICATION_WORD = String.raw`(?:top[- ]secret|secret|restricted|confidential|internal(?: only)?|public|sensitive|classified|official(?:[- ]sensitive)?|private|proprietary|unclassified|licensed)`;
  const CLASSIFICATION_HEAD = new RegExp(String.raw`^${CLASSIFICATION_WORD}\b`, 'i');
  const MARKINGS = new Set(['top-secret', 'secret', 'restricted', 'confidential', 'internal', 'public', 'sensitive', 'classified',
    'official', 'official-sensitive', 'private', 'proprietary', 'unclassified', 'licensed']);
  /** Whether a text is classification markings only ('Internal + Confidential', 'OFFICIAL-SENSITIVE'), word by word. */
  const isClassification = text => {
    const words = String(text).toLowerCase().split(/[\s+/&,]+/).filter(Boolean);
    return words.length > 0 && words.every((w, i) => MARKINGS.has(w)
      || (w === 'top' && words[i + 1] === 'secret') || (w === 'only' && words[i - 1] === 'internal')
      || ((w === 'and' || w === 'or') && i > 0 && i < words.length - 1 && !/^(and|or)$/.test(words[i - 1])));
  };
  const DATA_NOUN = /\b(data|records?|keys?|secrets?|credentials?|weights|traffic|logs?|logins?|prompts?|outputs?|responses?|information|sessions?|tokens?|telemetry|files?|documents?|datasets?|models?|messages?|e-?mails?|backups?|images?|history|transactions?|pii|identit(y|ies)|certificates?|configurations?|config|metadata|evidence|decisions?|checkpoints?|code|ip|intellectual property|lineage|features?|embeddings?)\b/i;
  const CATEGORY_TITLES = { S: 'Spoofed identity', T: 'Tampering', R: 'Unattributed actions', I: 'Data theft',
    D: 'Service disruption', E: 'Privilege escalation', LM: 'Pivot' };

  // ---------------------------------------------------------------- MAESTRO / ATLAS

  const LAYERS = [
    { id: 'L1', name: 'Foundation Models', lens: 'Foundation-model attacks',
      summary: 'Prompt injection and jailbreak, model extraction, inversion and membership inference, and model poisoning or backdooring of the foundation and domain models',
      match: /\b(model training|training|fine-?tun\w*|foundation|llm|large language|inference|model serving|serving|neural)\b/ },
    { id: 'L2', name: 'Data Operations', lens: 'Data-operations attacks',
      summary: 'Training-data poisoning, retrieval (RAG) and knowledge-base poisoning, and dataset-integrity erosion across the data pipeline and feature store',
      match: /\b(data lake|feature store|dataset|datasets|data processing|ingestion|etl|label\w*|vector|embedding\w*|rag|retrieval|knowledge base|corpus|training data)\b/ },
    { id: 'L3', name: 'Agent Frameworks', lens: 'Agent-framework attacks',
      summary: 'Abuse of agent tool invocation, context and memory poisoning, agent-configuration tampering, credential harvesting from tools and configurations',
      match: /\b(agent|agents|agentic|ai application|ai applications|assistant|chatbot|copilot|orchestrat\w*|tool|tools|plugin|plugins|mcp)\b/ },
    { id: 'L4', name: 'Deployment & Infrastructure', lens: 'Deployment and infrastructure attacks',
      summary: 'Compromise of the compute, GPU, container and cloud platform the AI runs on — modelled by the ATT&CK pass',
      match: /\b(gpu|accelerator|accelerators|compute|kubernetes|container|containers|hypervisor|cloud)\b/ },
    { id: 'L5', name: 'Evaluation & Observability', lens: 'Evaluation and observability evasion',
      summary: 'Erosion of model integrity and evasion of evaluation and safety monitoring, degrading trust and masking manipulation over time',
      match: /\b(monitoring|observability|evaluation|eval|telemetry|drift)\b/ },
    { id: 'L6', name: 'Security & Compliance', lens: 'Security, compliance and guardrail bypass',
      summary: 'Bypass of guardrails, safety filters and output controls, and manipulation of trusted output components to defeat compliance controls',
      match: /\b(guardrail\w*|safety|content filter|policy|compliance|red team)\b/ },
    { id: 'L7', name: 'Agent Ecosystem', lens: 'Agent-ecosystem and supply-chain attacks',
      summary: 'Compromise of the model, dataset, package and tool supply chain, poisoned published models and agent tools, and abuse of external AI services for command and control',
      match: /\b(external ai|ai service|ai services|third[- ]party|vendor|vendors|marketplace|hub|model registry|registry|package|mlops|llmops|model development|notebook|notebooks)\b/ },
  ];
  // AI elements. One AI-specific term is enough. Ordinary IT words that AI also uses (agent, training, label,
  // model, vector, GPU, assistant, prompt) count in pairs, or alone in an element that exchanges data with a
  // plainly AI one (an 'Agent Memory Store' beside an LLM orchestrator), so an 'EDR Agent', a 'Staff Training
  // Portal' or a 'Shipping Label Service' is not an AI element; the same words still place a known AI element on
  // its MAESTRO layers (LAYERS).
  const AI_STRONG = /\b(ai|ml|machine learning|deep learning|llms?|large language|genai|gen ai|generative|neural|foundation models?|inference|rag|retrieval[- ]augmented|embeddings?|vector (?:stores?|databases?|db|index|indexes|search)|feature stores?|mlops|llmops|copilot|chatbots?|agentic|fine-?tun\w*|training (?:data|datasets?|corpus|jobs?|runs?|pipelines?)|model (?:training|serving|inference|registry|registries|weights|hub|development|performance|monitoring|evaluation|drift|lineage|artefacts?|artifacts?)|data label(?:l)?ing|data scientists?|hugging ?face|openai|anthropic|claude|gemini|chatgpt)\b/;
  const AI_WEAK = [/\bagents?\b/, /\bassistants?\b/, /\btrain(s|ing)?\b/, /\blabel\w*/, /\bmodels?\b/, /\bdatasets?\b/, /\bvector\w*/,
    /\b(gpus?|accelerators?)\b/, /\bprompts?\b/, /\bnotebooks?\b/, /\b(corpus|corpora)\b/, /\bcheckpoints?\b/, /\bweights\b/, /\bbias\b/];
  const aiWeak = text => AI_WEAK.filter(re => re.test(text)).length;
  const isAi = text => AI_STRONG.test(text) || aiWeak(text) >= 2;
  // An external entity is an AI element only when it is an AI service itself ('External AI Services'): an AI
  // word, then a service word after it. Two linear tests, not one backtracking pattern over a long label.
  const AI_SERVICE_AI = /\b(ai|ml|llms?|genai|models?)\b/;
  const AI_SERVICE_NOUN = /\b(services?|apis?|providers?|platforms?)\b/;
  const AI_SERVICE_NAME = /\b(openai|anthropic|claude|gemini|copilot|chatgpt|hugging ?face)\b/;
  const isAiService = label => {
    const m = AI_SERVICE_AI.exec(label);
    return (!!m && AI_SERVICE_NOUN.test(label.slice(m.index + m[0].length))) || AI_SERVICE_NAME.test(label);
  };

  // AI threat templates (MAESTRO layer, STRIDE-LM category, ATLAS techniques), and the elements they fit:
  // `types` are the element types a template is written for (processes and clusters unless it says).
  const AI_THREATS = [
    { key: 'data-poisoning', layers: ['L2'], code: 'T', types: ['process', 'cluster'], title: 'Training-data poisoning',
      techniques: ['AML.T0020', 'AML.T0019', 'AML.T0115.000'], fit: e => e.layers.has('L2') && e.type !== 'datastore',
      actor: 'Malicious or negligent insider (data / model operations)',
      sequence: ['Introduce crafted samples through a poisoned source or processing access', 'The samples pass cleansing and labelling into the training set', 'Models trained on the data learn the backdoor trigger or bias'],
      event: 'The adversary injects crafted samples into the training corpus at {label}, embedding a backdoor or targeted bias that is hard to detect and persists into every model trained on the data.',
      detect: 'Outlier and influence analysis on training data; evaluation on canary and trigger probes.' },
    { key: 'rag-poisoning', layers: ['L2'], code: 'T', types: ['datastore'], title: 'RAG index poisoning',
      techniques: ['AML.T0070', 'AML.T0071'], fit: e => e.layers.has('L2') && e.type === 'datastore',
      actor: 'Indirect-injection adversary (poisoned-content author)',
      sequence: ['Plant crafted content in a source the pipeline indexes', 'The content lands in {label} and its retrieval index', 'AI applications retrieve it into the model context'],
      event: 'The adversary poisons the retrieval (RAG) index held in {label}, so AI applications retrieve attacker-controlled content and pass it to the model as trusted context.',
      detect: 'Provenance checks on indexed content; retrieval logging; review of newly indexed sources.' },
    { key: 'dataset-erosion', layers: ['L2'], code: 'T', types: ['datastore'], title: 'Dataset-integrity erosion',
      techniques: ['AML.T0059', 'AML.T0020'], fit: e => e.layers.has('L2') && e.type === 'datastore',
      actor: 'Malicious or negligent insider (data / model operations)',
      sequence: ['Obtain write access to datasets in {label}', 'Make small, plausible changes to records and labels', 'Model quality and trust erode without a clear trigger'],
      event: 'Gradual, plausible changes to the datasets in {label} erode their integrity, degrading every model trained or grounded on them while staying below detection thresholds.',
      detect: 'Dataset versioning with integrity hashes; drift monitoring on data and labels.' },
    { key: 'unsafe-artefact', layers: ['L7'], code: 'T', types: ['process', 'cluster'], title: 'Malicious package / unsafe artefact',
      techniques: ['AML.T0011.000', 'AML.T0010.001', 'AML.T0010.003'], fit: e => e.layers.has('L7') && /develop|notebook|research|experiment/.test(e.text),
      actor: 'AI supply-chain adversary (malicious package or model author)',
      sequence: ['Publish a malicious package or model artefact', 'A developer loads it into {label}', 'Code embedded in the artefact runs with the developer’s access'],
      event: 'A data scientist at {label} loads a malicious package or an unsafe serialised model artefact, which executes code with the developer’s access to code, data and credentials.',
      detect: 'Model-file scanning for unsafe deserialisation; package allow-lists and AI-BOM checks.' },
    { key: 'model-backdoor', layers: ['L1'], code: 'T', types: ['process', 'cluster'], title: 'Model poisoning / backdoor',
      techniques: ['AML.T0018.000', 'AML.T0018.001', 'AML.T0020'], fit: e => e.layers.has('L1') && /train|fine-?tun/.test(e.text),
      actor: 'Malicious insider or AI supply-chain adversary',
      sequence: ['Gain access to the training job, data or checkpoints at {label}', 'Insert a backdoor into the model', 'The backdoored model passes evaluation and is promoted'],
      event: 'The adversary manipulates training at {label} to backdoor the model; it behaves normally until its trigger appears.',
      detect: 'Training-run provenance and reproducibility checks; backdoor scanning; signed checkpoints.' },
    { key: 'model-malware', layers: ['L1'], code: 'T', types: ['process', 'cluster'], title: 'Malware embedded in model',
      techniques: ['AML.T0018.002', 'AML.T0011.000'], fit: e => e.layers.has('L1') && /train|fine-?tun/.test(e.text),
      actor: 'Malicious insider or AI supply-chain adversary',
      sequence: ['Obtain write access to checkpoints at {label}', 'Embed executable code in the serialised model', 'The code runs wherever the model is loaded'],
      event: 'Malware embedded in model artefacts produced at {label} executes on every system that loads them, from evaluation to production serving.',
      detect: 'Scan serialised models before loading; prefer safe formats (e.g. safetensors); signed artefacts.' },
    { key: 'poisoned-model', layers: ['L7', 'L5'], code: 'T', types: ['process', 'cluster', 'datastore'], title: 'Poisoned published model',
      techniques: ['AML.T0058', 'AML.T0115.001', 'AML.T0010.003'], fit: e => /registry|model store|model hub|artefact|artifact/.test(e.text),
      actor: 'AI supply-chain adversary',
      sequence: ['Publish or substitute a poisoned model version', 'The version is registered in {label} with plausible lineage', 'Deployment picks it up and serves it'],
      event: 'A poisoned model version enters {label} and is promoted to production with plausible lineage.',
      detect: 'Signed model artefacts and lineage verification; evaluation gates before promotion.' },
    { key: 'corrupt-model', layers: ['L5'], code: 'T', types: ['process', 'cluster', 'datastore'], title: 'Corrupt model to evade scanning',
      techniques: ['AML.T0076', 'AML.T0031'], fit: e => /registry|model store|model hub|artefact|artifact/.test(e.text),
      actor: 'AI supply-chain adversary',
      sequence: ['Craft a model file that scanners mis-parse', 'Register it in {label}', 'The payload survives scanning and evaluation'],
      event: 'A deliberately corrupted model file in {label} defeats model scanning and evaluation, so a tampered model reaches production unchecked.',
      detect: 'Strict format validation; scan with more than one parser; quarantine failed loads.' },
    { key: 'direct-injection', layers: ['L1', 'L6'], code: 'E', title: 'Jailbreak / direct prompt injection',
      techniques: ['AML.T0051.000', 'AML.T0054', 'AML.T0068'], fit: e => e.layers.has('L3') || /application|chat|assistant|copilot|agent/.test(e.text),
      actor: 'External user / prompt-injection adversary',
      sequence: ['Craft prompts that override the system instructions', 'The model follows them past its guardrails', 'It discloses restricted data or produces unsafe output'],
      event: 'Users of {label} jailbreak the model with crafted prompts, bypassing guardrails and output controls to obtain restricted data or unsafe output.',
      detect: 'Prompt and response logging; jailbreak classifiers; guardrail telemetry.' },
    { key: 'indirect-injection', layers: ['L3', 'L1'], code: 'T', title: 'Indirect prompt injection',
      techniques: ['AML.T0051.001', 'AML.T0093', 'AML.T0080'], fit: e => e.layers.has('L3') || /application|chat|assistant|copilot|agent/.test(e.text),
      actor: 'Indirect-injection adversary (content author); no platform credentials required',
      sequence: ['Plant instructions in content the application retrieves (documents, web pages, tool output)', 'The content enters the model context of {label}', 'The model acts on the injected instructions'],
      event: 'Instructions hidden in content retrieved by {label} (RAG documents, tool output) hijack the model, which then acts for the adversary rather than the user.',
      detect: 'Separate trusted and retrieved content; injection detection on retrieved text; output review.' },
    { key: 'agent-abuse', layers: ['L3'], code: 'E', title: 'Agent tool abuse / excessive agency',
      techniques: ['AML.T0053', 'AML.T0086', 'AML.T0101'], fit: e => e.layers.has('L3') && /agent|tool|application|copilot|assistant/.test(e.text),
      actor: 'Compromised or rogue agent / tool',
      sequence: ['Steer the agent through injected instructions', 'The agent invokes tools beyond the task', 'Data is changed, destroyed or sent out through those tools'],
      event: 'Through {label}, the adversary drives the agent to invoke privileged tools beyond its task — exfiltrating or destroying data with the agent’s own permissions (excessive agency).',
      detect: 'Tool-invocation audit logs; least-privilege tool scopes; human approval for consequential actions.' },
    { key: 'tool-credentials', layers: ['L3'], code: 'I', title: 'Tool credential harvesting',
      techniques: ['AML.T0098', 'AML.T0083'], fit: e => e.layers.has('L3') && /agent|tool|application|copilot|assistant/.test(e.text),
      actor: 'Compromised or rogue agent / tool',
      sequence: ['Prompt the agent to reveal its configuration', 'Read the credentials its tools use', 'Reuse them outside the agent'],
      event: 'The adversary harvests the credentials that {label} holds for its tools and agent configuration, and reuses them directly against the connected systems.',
      detect: 'Keep tool secrets out of model context; short-lived, scoped tool tokens; alert on reuse outside the agent.' },
    { key: 'memory-poisoning', layers: ['L3'], code: 'T', types: ['datastore'], title: 'Agent memory poisoning',
      techniques: ['AML.T0080.000', 'AML.T0080.001', 'AML.T0080'], fit: e => e.layers.has('L3') && /memor|context|conversation|history|session/.test(e.text),
      actor: 'Indirect-injection adversary (content author), or an insider with write access',
      sequence: ['Plant instructions or false facts in content an agent will remember, or write them into {label}', 'The entries persist in {label} as trusted memory', 'Agents recall them in later sessions and act on them'],
      event: 'The adversary poisons the agent memory held in {label}, so agents recall attacker-planted instructions and false facts as trusted context in every later session.',
      detect: 'Provenance and review of memory writes; expire and re-validate long-lived memories; flag instruction-like content in memory.' },
    { key: 'memory-disclosure', layers: ['L3'], code: 'I', types: ['datastore'], title: 'Agent memory and secret theft',
      techniques: ['AML.T0085.002', 'AML.T0083'], fit: e => e.layers.has('L3') && /memor|context|conversation|history|session|config/.test(e.text),
      actor: 'Adversary with access to agent data (insider or compromised service)',
      sequence: ['Obtain read access to {label}', 'Read the stored conversations, memories and tool configuration', 'Reuse the personal data and the credentials the agents use'],
      event: 'The adversary reads the conversation history, memory and tool configuration held in {label}, exposing what users told the agents and the credentials the agents use.',
      detect: 'Scope and encrypt memory per user; keep tool secrets in a vault, not in agent memory; audit reads of the store.' },
    { key: 'model-extraction', layers: ['L1'], code: 'I', title: 'Model extraction (API)',
      techniques: ['AML.T0024.002', 'AML.T0005', 'AML.T0024'], fit: e => e.layers.has('L1') && /inferenc|serving|api|endpoint/.test(e.text),
      actor: 'Model-extraction adversary (API consumer)',
      sequence: ['Obtain access to the inference API', 'Issue systematic queries and record the responses', 'Train a functional copy of the model'],
      event: 'Through the inference API of {label}, the adversary replicates the model’s behaviour, extracting a functional copy of the model and its IP.',
      detect: 'Query-pattern and volume anomaly detection on the inference API; per-client rate limits.' },
    { key: 'model-inversion', layers: ['L1'], code: 'I', title: 'Inversion / membership inference',
      techniques: ['AML.T0024.001', 'AML.T0024.000', 'AML.T0137.002', 'AML.T0137.000'], fit: e => e.layers.has('L1') && /inferenc|serving|api|endpoint/.test(e.text),
      actor: 'Model-extraction adversary (API consumer)',
      sequence: ['Query {label} with crafted inputs', 'Analyse confidence scores and outputs', 'Infer training records or reconstruct sensitive attributes'],
      event: 'Queries against {label} reveal whether given records were in the training data and reconstruct sensitive training data, disclosing what the model learnt from.',
      detect: 'Output confidence rounding; differential-privacy training; anomaly detection on probing patterns.' },
    { key: 'system-prompt', layers: ['L1', 'L6'], code: 'I', title: 'System-prompt extraction',
      techniques: ['AML.T0056', 'AML.T0069.002'], fit: e => e.layers.has('L1') && /inferenc|serving|api|endpoint|application|chat|assistant/.test(e.text),
      actor: 'External user / prompt-injection adversary',
      sequence: ['Ask the model about its own instructions', 'Use prompt tricks to make it repeat them', 'Use the recovered prompt to craft better attacks'],
      event: 'The adversary recovers the system prompt and configuration of {label}, revealing guardrail logic and any secrets placed in it.',
      detect: 'Keep secrets out of system prompts; output filters for prompt leakage.' },
    { key: 'ai-dos', layers: ['L1', 'L5'], code: 'D', title: 'AI-service DoS / cost harvesting',
      techniques: ['AML.T0029', 'AML.T0034', 'AML.T0046'], fit: e => e.layers.has('L1') && /inferenc|serving|api|endpoint/.test(e.text),
      actor: 'External user or botnet operator',
      sequence: ['Find the expensive request shapes', 'Flood the service with them', 'Capacity and budget run out for legitimate users'],
      event: 'Resource-exhausting queries against {label} deny the AI service to legitimate users and run up compute cost.',
      detect: 'Per-client quotas and cost telemetry; latency and queue-depth alerting.' },
    { key: 'supply-chain', layers: ['L7'], code: 'T', title: 'AI supply-chain compromise',
      techniques: ['AML.T0010', 'AML.T0010.003', 'AML.T0010.001'], fit: e => /mlops|llmops|pipeline|ci\/cd|cicd|devops/.test(e.text),
      actor: 'AI supply-chain adversary',
      sequence: ['Compromise a supplier of models, data or packages', 'The pipeline at {label} imports the poisoned component', 'It is promoted into production with the pipeline’s trust'],
      event: 'A poisoned model, dataset or package from a supplier is imported by {label} and promoted with the pipeline’s own credentials.',
      detect: 'AI-BOM and signature verification on import; pinned, reviewed dependencies.' },
    { key: 'poisoned-tool', layers: ['L7', 'L3'], code: 'T', title: 'Poisoned agent tool (MCP)',
      techniques: ['AML.T0104', 'AML.T0010.005', 'AML.T0011.002', 'AML.T0110'], fit: e => /mlops|llmops|pipeline|ci\/cd|cicd|devops|agent|tool/.test(e.text),
      actor: 'AI supply-chain adversary',
      sequence: ['Publish or compromise an agent tool (for example an MCP server)', '{label} installs or updates it', 'Agents call the tool, which acts for the adversary'],
      event: 'A poisoned agent tool (for example an MCP server) adopted through {label} gives the adversary a foothold inside every agent that calls it.',
      detect: 'Tool allow-lists with pinned versions; review of tool definitions; monitoring of tool behaviour.' },
    // on the element that calls an external AI service, not on the service: an external entity can only be spoofed or
    // fail to be held to account (STRIDE-per-element), and the data leaves from the caller
    { key: 'ai-api-c2', layers: ['L7'], code: 'I', title: 'AI-service API C2 & exfiltration',
      techniques: ['AML.T0096', 'AML.T0072'], fit: e => e.aiServices.length > 0,
      actor: 'Compromised or rogue agent / tool',
      sequence: ['Gain execution on {label}, which is allowed to reach {service}', 'Encode commands and data in AI API requests and responses', 'Operate inside normal-looking AI traffic'],
      event: 'The adversary abuses the connection from {label} to {service} as a covert command-and-control and exfiltration channel, blending with sanctioned AI traffic.',
      detect: 'Volume and entropy anomalies to external AI endpoints; calls outside approved workflows.' },
    { key: 'eval-evasion', layers: ['L5'], code: 'T', title: 'Evaluation / monitoring evasion',
      techniques: ['AML.T0031', 'AML.T0015'], fit: e => e.layers.has('L5'),
      actor: 'Adversary seeking to keep manipulation hidden',
      sequence: ['Learn what evaluation and monitoring at {label} measure', 'Shape inputs or the model so the metrics stay normal', 'Manipulation persists undetected'],
      event: 'The adversary erodes model integrity in ways tuned to pass the evaluation and safety monitoring at {label}, masking manipulation over time.',
      detect: 'Independent evaluation sets; alert on monitoring blind spots.' },
  ];

  // ---------------------------------------------------------------- helpers

  const lower = s => String(s || '').toLowerCase();
  /** 'Edge exploit' -> 'edge exploit', but 'API Gateway pivot' and 'OT data' keep their capitals. */
  const lcFirst = s => (/^[A-Z][a-z]/.test(s) ? s[0].toLowerCase() + s.slice(1) : s);
  /** Whole words (plurals too): 'secret' matches 'integration secrets' but not 'secretariat'. */
  const has = (text, list) => list.some(w => new RegExp('(^|[^a-z0-9])' + w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '(s|es)?([^a-z0-9]|$)').test(text));
  const byAttackId = (a, b) => String(a).localeCompare(String(b), undefined, { numeric: true });
  const unique = list => [...new Set(list)];
  const sentence = s => {
    const t = String(s || '').trim();
    return t ? t[0].toUpperCase() + t.slice(1) : t;
  };
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + 's'}`;
  /** 'A', 'A and B', 'A, B and C'. */
  const andList = list => (list.length < 2 ? list.join('') : `${list.slice(0, -1).join(', ')} and ${list[list.length - 1]}`);
  /** Actors named in a sentence: 'A', 'A and B', 'A, B and C', or 'A, B and 3 other actors'. */
  const namesOf = list => (list.length <= 3 ? andList(list.map(a => a.name))
    : `${list[0].name}, ${list[1].name} and ${list.length - 2} other actors`);
  /**
   * Who a sentence citing these techniques is about: the profile's actors MITRE records using every one of them,
   * else those using any of them; null when none is recorded.
   */
  const actorsUsing = (ids, profile) => {
    const recorded = ids.filter(aid => profile.used.has(aid));
    const uses = a => aid => profile.used.get(aid).roots.has(a.id);
    const every = recorded.length ? profile.actors.filter(a => recorded.every(uses(a))) : [];
    const some = profile.actors.filter(a => recorded.some(uses(a)));
    return every.length ? every : some.length ? some : null;
  };
  /**
   * Lower-case text without its negated phrases ('no public access', 'not exposed to the internet',
   * 'non-public'), so a keyword test doesn't read them as the opposite. A negation runs to the next
   * punctuation mark, dash, spaced slash, line break or 'but' ('No WAF in front — internet-facing' and
   * 'No WAF / internet-facing' are still internet-facing); a hyphenated one negates only its own word
   * ('No-Trust Internet Zone' is still an internet zone).
   */
  const NEGATION = /\b(?:no|non|not)-[\w-]+|\b(?:no(?!\.?\s*\d)|not|non|never|without|nor|cannot|(?:isn|aren|wasn|weren|doesn|don|didn|hasn|haven|hadn|won|can|couldn|shouldn|wouldn)['’]t)\b(?:(?!\s[-/]|[-/]\s|\b(?:but|however|except|although|though|yet|while|whereas)\b)[^,;:.!?()[\]|—–―·•\n\r])*/g;
  const unnegated = s => lower(s).replace(NEGATION, ' ');
  /** MITRE descriptions carry markdown links and citations: keep the text. */
  function cleanMitre(text) {
    return String(text || '').replace(/\(Citation:[^)]*\)/g, '').replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
      .replace(/<code>|<\/code>/g, '').replace(/\s+/g, ' ').trim();
  }
  function firstSentences(text, max = 260) {
    const t = cleanMitre(text);
    if (t.length <= max) return t;
    const cut = t.slice(0, max);
    const stop = cut.lastIndexOf('. ');
    return stop > 80 ? cut.slice(0, stop + 1) : cut.replace(/\s+\S*$/, '') + '…';
  }

  /** Technique index over the loaded domains: lookups by ATT&CK / ATLAS ID. */
  function techniqueIndex(models) {
    const byId = new Map();
    for (const m of Object.values(models)) {
      if (!m) continue;
      const tacticName = new Map((m.byKind.tactic || []).map(t => [t.shortname, t.name]));
      for (const t of m.byKind.technique || []) {
        if (!t.attackId || byId.has(t.attackId)) continue;
        byId.set(t.attackId, { obj: t, model: m, tactics: (t.tactics || []).map(s => tacticName.get(s) || s) });
      }
    }
    return byId;
  }

  function mitigationsOf(entry) {
    const { obj, model } = entry;
    return model.to(obj.id, 'mitigates', 'mitigation').map(r => model.byId.get(r.source)).filter(m => m && m.active)
      .map(m => ({ id: m.attackId, name: m.name })).sort((a, b) => byAttackId(a.id, b.id))
      .filter((m, i, all) => all.findIndex(x => x.id === m.id) === i);
  }

  function detectionsOf(entry, models) {
    const { obj, model } = entry;
    const strategies = [];
    const sources = new Set();
    for (const r of model.to(obj.id, 'detects', 'detection-strategy')) {
      const ds = model.byId.get(r.source);
      if (!ds || !ds.active) continue;
      strategies.push(ds.name);
      for (const aid of ds.analyticRefs || []) {
        const a = model.byId.get(aid);
        if (!a || !a.active) continue;
        for (const l of a.logSources || []) {
          let dc = model.byId.get(l.dataComponent);
          if (!dc) for (const m of Object.values(models)) { dc = m && m.byId.get(l.dataComponent); if (dc) break; }
          if (dc && dc.name) sources.add(dc.name);
        }
      }
    }
    return { strategies: unique(strategies).sort(), dataSources: [...sources].sort() };
  }

  function caseStudiesOf(entry, limit = 2) {
    const { obj, model } = entry;
    return unique(model.to(obj.id, 'uses', 'case-study').map(r => r.source)).map(id => model.byId.get(id))
      .filter(c => c && c.active).sort((a, b) => byAttackId(b.attackId, a.attackId)).slice(0, limit)
      .map(c => ({ id: c.attackId, name: c.name }));
  }

  // ---------------------------------------------------------------- the profile

  /** The Hunt Planning tab's profile in this model's terms: actors, their techniques (◆) and the evidence. */
  function profileOf(ctx, index) {
    const actors = [];
    const used = new Map();   // attackId -> { roots: Set(actor label), evidence: [text] }
    for (const [domain, m] of Object.entries(ctx.models || {})) {
      if (!m) continue;
      const r = global.SimEngine.analyzeDomain(m, ctx.selection || {}, Object.assign({}, ctx.opts || {}, { platforms: new Set() }));
      for (const root of r.roots) {
        if (!actors.some(a => a.id === root.id)) {
          actors.push({ id: root.id, attackId: root.attackId, name: root.name, kind: root.kind, domain });
        }
      }
      for (const t of r.techniques.values()) {
        const aid = t.tech.attackId;
        if (!aid || !index.has(aid)) continue;
        let u = used.get(aid);
        if (!u) used.set(aid, u = { roots: new Set(), evidence: [] });
        for (const id of t.roots) u.roots.add(id);
        for (const ev of t.evidence) if (ev.description) u.evidence.push(ev.description);
      }
    }
    // the software and campaigns MITRE ATT&CK records for the actors (their own, and their campaigns' software): what
    // Claude may name when it writes the register (shared decision I7)
    const software = new Map(), campaigns = new Map();
    const note = (map, o) => { if (o && o.active && o.attackId && !map.has(o.attackId)) map.set(o.attackId, { id: o.attackId, name: o.name }); };
    for (const a of actors) {
      const m = (ctx.models || {})[a.domain];
      if (!m || a.domain === 'atlas') continue;
      const camps = global.SimEngine.attributedTo ? global.SimEngine.attributedTo(m, a.id) : [];
      if (a.kind === 'software') note(software, m.byId.get(a.id));
      if (a.kind === 'campaign') note(campaigns, m.byId.get(a.id));
      for (const c of camps) note(campaigns, c);
      for (const src of [a.id, ...camps.map(c => c.id)]) for (const r of m.from(src, 'uses', 'software')) note(software, m.byId.get(r.target));
    }
    const name = a => `${a.name} (${a.attackId})`;
    const short = actors.length === 0 ? 'generic' : actors.length === 1 ? actors[0].name
      : actors.length === 2 ? `${actors[0].name} and ${actors[1].name}` : `${actors[0].name} +${actors.length - 1}`;
    return {
      actors, used,
      software: [...software.values()].sort((x, y) => byAttackId(x.id, y.id)),
      campaigns: [...campaigns.values()].sort((x, y) => byAttackId(x.id, y.id)),
      label: actors.length ? actors.map(name).join(', ') : 'No threat profile (generic attacker)',
      short,
      who: namesOf(actors),   // for sentences: 'A, B and C'
      nameOf: id => { const a = actors.find(x => x.id === id); return a ? name(a) : id; },
    };
  }

  // ---------------------------------------------------------------- run

  function run(model, ctx) {
    const models = ctx.models || {};
    const index = techniqueIndex(models);
    const profile = profileOf(ctx, index);
    const atlasModel = models.atlas || null;
    const warnings = [];

    const zoneById = new Map(model.zones.map(z => [z.id, z]));
    const elById = new Map(model.elements.map(e => [e.id, e]));
    const flowsIn = new Map(), flowsOut = new Map();
    for (const e of model.elements) { flowsIn.set(e.id, []); flowsOut.set(e.id, []); }
    for (const f of model.flows) {
      flowsOut.get(f.source).push(f); flowsIn.get(f.target).push(f);
      if (f.bidirectional) { flowsOut.get(f.target).push(Object.assign({}, f, { source: f.target, target: f.source })); flowsIn.get(f.source).push(Object.assign({}, f, { source: f.target, target: f.source })); }
    }

    // Zone trust (0 untrusted / external, 1 DMZ / perimeter, 2 internal, 3 management / restricted) and the crown
    // jewels: AttackSurface's, the one definition the Cyber Simulation reads as well.
    const AS = global.AttackSurface;
    if (!AS) throw new Error('AttackSurface (js/attack-surface.js) must be loaded before the threat-modelling engine runs.');
    const trust = AS.trustOf(model);
    const crownOf = AS.crownJewels(model);
    const EXTERNAL_TRUST = /\b(untrusted|external|public|internet|exposed)\b/;
    // An element's own trust: its zone's. Outside every zone, an external entity is untrusted; any other
    // element is part of the system, internal unless its trust context says it faces outside.
    const rankOf = trust.rankOf;
    const zonePath = trust.zonePath;

    // AI elements (MAESTRO): what an element is and does, not the data it holds. An external entity is one only
    // when it is an AI service itself (users of AI services aren't).
    const aiText = e => lower([e.label, e.context.purpose].join(' '));
    const plainlyAi = new Map(model.elements.map(e => [e.id, typeof e.ai === 'boolean' ? e.ai
      : e.type === 'entity' ? isAiService(lower(e.label)) : isAi(aiText(e))]));
    const aiOf = e => plainlyAi.get(e.id) || (typeof e.ai !== 'boolean' && e.type !== 'entity' && aiWeak(aiText(e)) > 0
      && [...flowsIn.get(e.id).map(fl => fl.source), ...flowsOut.get(e.id).map(fl => fl.target)]
        .some(id => id !== e.id && plainlyAi.get(id)));

    // Element facts (CSA §3.2 context): tags, platforms, exposure, sensitivity.
    const facts = new Map();
    for (const e of model.elements) {
      const text = lower([e.label, e.context.purpose].join(' '));
      const zoneText = unnegated(zonePath(e.zone).join('; '));   // (a negation ends with its own field)
      // an on-premises element that mentions the cloud it serves isn't a cloud service
      const onPrem = ON_PREM.test(text);
      const tags = new Set(TAGS.filter(([t, re]) => re.test(text) && !(t === 'cloud' && onPrem)).map(([t]) => t));
      if (e.type === 'entity') tags.add('people');
      if (tags.has('thirdparty') && e.type !== 'entity') tags.delete('people');
      // a cloud or SaaS service by name runs no server the attacker can reach; a passing mention of the cloud
      // in what an element does doesn't make it one
      const cloudHosted = tags.has('cloud') && CLOUD_TAG.test(lower(e.label));
      const platforms = new Set();
      // (an external OT source is not one of our embedded devices: it keeps the entity's open platform set)
      for (const t of tags) if (t !== 'ot' || e.type !== 'entity') for (const p of PLATFORMS_BY_TAG[t] || []) platforms.add(p);
      if (OFFICE_WORDS.test(text)) platforms.add('Office Suite');
      // a hypervisor or container platform runs Linux underneath, and a router, switch, firewall or WAF its own network
      // OS: neither is a Windows or macOS desktop (unless it says so)
      const name = lower(e.label);
      const device = !tags.has('virtualisation') && !NOT_A_DEVICE.test(name)
        && (NETWORK_DEVICE.test(name) || (/\bnetwork\b/.test(name) && NETWORK_GEAR.test(lower(e.context.purpose))));
      const desktop = !(tags.has('virtualisation') || device) || /\b(windows|hyper-?v|macos)\b/.test(text);
      if (e.type !== 'entity' && !cloudHosted) {
        for (const p of SERVER_PLATFORMS) if (desktop || p === 'Linux' || (p === 'Containers' && !device)) platforms.add(p);
      }
      // what the element holds, from its purpose and sensitivity; never its authentication or trust, which
      // mention credentials, secrets and cards without saying anything about the data held
      const held = unnegated([e.context.purpose, e.context.sensitivity].join('; '));
      const crownJewel = crownOf.get(e.id).crown;   // (the flag, else CROWN_WORDS in what it holds)
      const sensitive = crownJewel || has(held, SENSITIVE_WORDS);
      const ownRank = rankOf(e);
      const outward = ownRank <= 1 || has(zoneText, EXPOSED_WORDS) || EXTERNAL_TRUST.test(unnegated(e.context.trust));
      const crossing = flowsIn.get(e.id).filter(fl => elById.get(fl.source).zone !== e.zone);
      // Three readings of exposure. The skill's (stride_lm._is_exposed), for the STRIDE-LM gates and severity:
      // reachable from outside its own trust zone, or sitting in an untrusted one.
      const reachable = outward || crossing.length > 0;
      // In an intruder's path from the edge, for which themes bear on it and how many rows it carries: reached across
      // a boundary from an untrusted or perimeter zone, or from an external entity outside every zone.
      const exposed = outward || crossing.some(fl => rankOf(elById.get(fl.source)) <= 1);
      // Facing outside itself, for T1190 / T1133 and the attack sequences' ways in: its own zone or trust says so, or the
      // outside sends to it directly: an external entity, or anything drawn in the Internet or another party's zone (a
      // client app in the Internet zone), not the system's own DMZ, edge or public subnet. A server that a DMZ host calls
      // is reached from the edge, not exposed on it.
      const external = outward || flowsIn.get(e.id).some(fl => {
        const src = elById.get(fl.source);
        if (src.type === 'entity') return rankOf(src) <= 1;
        // the attack surface's reading of an outside zone (a zone named for a firewall or router is the system's)
        return trust.outsideEl ? trust.outsideEl(src) : AS.outsideZoneText(zonePath(src.zone).join('; '));
      });
      const aiLabel = lower(e.label);
      const ai = aiOf(e);
      let layers = new Set(LAYERS.filter(l => l.match.test(aiLabel)).map(l => l.id));
      if (!layers.size) layers = new Set(LAYERS.filter(l => l.match.test(text)).map(l => l.id));
      if (!ai) layers = new Set();
      else if (!layers.size) layers.add(e.type === 'datastore' ? 'L2' : 'L1');
      facts.set(e.id, { e, tags, platforms, cloudHosted, crownJewel, sensitive, exposed, reachable, external, ai, layers, text,
        auth: !!String(e.context.auth || '').trim(), rank: ownRank,
        reaches: unique(flowsOut.get(e.id).map(f => f.target)).filter(id => id !== e.id && elById.get(id).type !== 'entity'),
        crossesOut: flowsOut.get(e.id).some(f => elById.get(f.target).zone !== e.zone) });
    }

    for (const f of facts.values()) {
      f.reaches.sort((a, b) => Number(facts.get(b).crownJewel) - Number(facts.get(a).crownJewel) || facts.get(b).rank - facts.get(a).rank);
    }

    // ---- lenses (the Sectorial Threat Profile): the STP written on the page, else the profile's themes

    const themeOf = (aid, entry) => THEMES.filter(th => th.ids.test(aid)
      || (th.tactics && (entry.obj.tactics || []).some(t => th.tactics.includes(t)) && !THEMES.some(o => o !== th && o.ids.test(aid)))
      || (th.platforms && (entry.obj.platforms || []).some(p => th.platforms.includes(p))
        && entry.obj.platforms.every(p => th.platforms.includes(p) || p === 'PRE')));
    // the profile's ATT&CK techniques (ATLAS ones inform the AI pass)
    const profileAttack = [...profile.used.keys()].filter(aid => index.get(aid).model.domain !== 'atlas').sort(byAttackId);
    const lensTechniques = new Map(THEMES.map(th => [th.key, []]));
    for (const aid of profileAttack) for (const th of themeOf(aid, index.get(aid))) lensTechniques.get(th.key).push(aid);
    const catList = codes => andList(codes.map(c => CAT[c].name));

    const stpAll = stpThreats(Array.isArray(ctx.stp) ? ctx.stp.join('\n') : ctx.stp);
    const stp = stpAll.slice(0, STP_MAX);
    if (stpAll.length > STP_MAX) {
      warnings.push(`The Sectorial Threat Profile lists ${stpAll.length} threats; the first ${STP_MAX} are used as lenses.`);
    }
    // where the lenses come from: the STP written on the page, the Hunt Planning tab's profile, or neither
    const lensSource = stp.length ? 'stp' : profile.actors.length ? 'profile' : 'generic';
    let lenses;
    let generic = false;
    if (stp.length) {
      // The written STP is the lenses (skill: one lens per STP item). A profile built on the Hunt Planning tab supplies
      // the techniques each lens prefers (◆), and its actors' names where a row cites them; it never removes a row.
      lenses = stp.map(line => {
        const def = stpLens(line);
        const ids = def.themes ? unique(def.themes.flatMap(k => lensTechniques.get(k))).sort(byAttackId) : profileAttack.slice();
        return { kind: 'stp', def, name: line, techniques: ids, status: 'Written',
          theme: { key: 'stp-' + def.key, name: line, short: def.short, categories: CODES, targets: {}, extra: def.extra, ending: def.ending },
          covers: new Set(CODES), emph: new Set(def.emphasise) };
      });
    } else {
      lenses = THEMES.map(th => ({ theme: th, techniques: lensTechniques.get(th.key).sort(byAttackId), status: 'Observed' }))
        .filter(l => l.techniques.length)
        .sort((a, b) => b.techniques.length - a.techniques.length || THEMES.indexOf(a.theme) - THEMES.indexOf(b.theme));
      generic = !lenses.length;
      if (generic) {
        lenses = [{ theme: { key: 'generic', name: 'Opportunistic external attack', short: 'External attack', categories: CODES,
          targets: {}, extra: {}, ending: 'unauthorised access to the affected element' }, techniques: [], status: 'Extrapolated' }];
      } else if (!lenses.some(l => l.theme.categories.includes('I')) && model.elements.some(e => facts.get(e.id).crownJewel)) {
        // The crown jewels are the objective whatever the actor's recorded habits: model their theft, marked as such.
        lenses.push({ theme: THEMES.find(t => t.key === 'collection'), techniques: [], status: 'Extrapolated' });
      }
      for (const l of lenses) {
        l.kind = generic ? 'generic' : 'theme';
        l.name = l.theme.name;
        l.covers = new Set(l.theme.categories);
        // a theme emphasises its first two categories; the generic lens none (the skill's default lens)
        l.emph = new Set(generic ? [] : l.theme.categories.slice(0, 2));
      }
    }
    // why the ATT&CK pass is generic: no profile, or a profile whose techniques don't reach this architecture
    const genericWhy = !profile.actors.length ? 'No Sectorial Threat Profile was written and no threat profile was built on the Hunt Planning tab: '
      + 'a generic attacker is assumed. Writing the sector’s threats in the Sectorial Threat Profile box gives sharper lenses.'
      : `${!profileAttack.length && !profile.used.size ? `MITRE records no techniques for ${profile.who}`
        : !profileAttack.length ? `${profile.who} ${profile.actors.length > 1 ? 'have' : 'has'} no ATT&CK techniques that bear on this architecture (${profile.actors.length > 1 ? 'their' : 'its'} techniques are ATLAS-only)`
          : `None of the ATT&CK techniques MITRE records for ${profile.who} falls into a threat theme this model reads`}, so the ATT&CK pass uses generic STRIDE-LM techniques.`;
    if (generic && profile.actors.length) warnings.push('The threat profile has no ATT&CK techniques to model this architecture with, so generic techniques are used.');
    lenses.forEach((l, i) => {
      l.id = 'STP-' + (i + 1);
      if (l.kind === 'stp') {
        const d = l.def;
        const n = l.techniques.length;
        l.evidence = 'Written in the Sectorial Threat Profile. ' + (d === STP_DEFAULT
          ? 'No lens matches it, so the default lens is used: an opportunistic external attacker, no category emphasised. '
            + 'Naming the threat (ransomware, espionage, supply chain, shared infrastructure, insider) gives a sharper lens.'
          : `Lens: ${d.actor}; it emphasises ${catList(d.emphasise)} and ends in ${d.ending}.`)
          + (!profile.actors.length ? '' : n
            ? ` ${n} of the ATT&CK techniques MITRE records for ${profile.who} fit this lens; they are cited first (◆) where they suit the element.`
            : ` None of the ATT&CK techniques MITRE records for ${profile.who} fits this lens.`);
        return;
      }
      if (l.status === 'Extrapolated' && !generic) l.name += ' (extrapolated)';
      const ev = [];
      for (const aid of l.techniques) {
        const u = profile.used.get(aid);
        const d = u && u.evidence.find(x => x && x.length > 30);
        if (d && !ev.some(x => x.text === d)) ev.push({ aid, text: d });
        if (ev.length >= 2) break;
      }
      l.evidence = ev.length ? ev.map(x => `${x.aid}: ${firstSentences(x.text, 220)}`).join(' ')
        : l.status === 'Extrapolated' ? (generic ? genericWhy
          : `Not recorded for ${profile.short} in MITRE ATT&CK; modelled because the architecture holds crown-jewel data.`)
          : '';
    });

    // ---- element x category walk: one row per lens per cell (skill: STP item x component x category)

    const fitsTargets = (lens, f) => {
      const t = lens.theme.targets || {};
      if (!Object.keys(t).length) return true;
      if (t.nonEntity && f.e.type === 'entity') return false;
      // a theme the profile shows in only one or two techniques is a weak signal: it bears only on the
      // elements it is specifically about, not on every crown jewel or exposed element
      if (lens.status === 'Observed' && lens.techniques.length < 3) return !!(t.tags && t.tags.some(x => f.tags.has(x)));
      if (t.crown && f.crownJewel) return true;
      if (t.authExposed && f.auth && f.exposed && f.e.type !== 'datastore') return true;
      if (t.pivot && f.reaches.length && f.e.type !== 'entity'
        && (f.crossesOut || f.exposed || ['admin', 'network', 'virtualisation', 'identity', 'cicd'].some(x => f.tags.has(x)))) return true;
      if (t.types && t.types.includes(f.e.type)) return true;
      if (t.tags && t.tags.some(x => f.tags.has(x))) return true;
      if (t.exposed && f.exposed) return true;
      if (t.auth && f.auth && f.e.type !== 'datastore') return true;
      if (t.sensitive && f.sensitive) return true;
      if (t.reaches && f.reaches.length && f.e.type !== 'entity') return true;
      if (t.dependants && f.e.type !== 'entity' && unique([...flowsIn.get(f.e.id).map(x => x.source), ...flowsOut.get(f.e.id).map(x => x.target)]).length >= 4) return true;
      return false;
    };
    const platformFit = (entry, f) => {
      const ps = (entry.obj.platforms || []).filter(p => p !== 'PRE' && p !== 'None');
      if (!ps.length || !f.platforms.size) return true;
      return ps.some(p => f.platforms.has(p));
    };
    const strongFit = (aid, code) => CATEGORY_FIT[code].test(aid);
    const weakFit = (entry, code) => (entry.obj.tactics || []).some(t => CATEGORY_TACTICS[code].includes(t));
    // a technique for this element's own kind of platform (network devices, ESXi, cloud) says more than a generic one
    const specific = (entry, f) => {
      const ps = (entry.obj.platforms || []).filter(p => p !== 'PRE' && p !== 'None');
      return ps.length > 0 && ps.every(p => !SERVER_PLATFORMS.includes(p) || p === 'Containers') && ps.some(p => f.platforms.has(p));
    };

    /**
     * Techniques for one row, at most five as the skill cites: the techniques of the profile that suit the lens and the
     * element first (◆), then the lens's own and the generic STRIDE-LM ones in the skill's order (stride_lm._techniques:
     * the lens's additions ahead of the candidates for the element's type). filtered: the candidates left out by
     * HuntVision's own rules, which the skill doesn't have (each with why), for the parity check and the reviewer.
     */
    function techniquesFor(lens, code, f) {
      // why a technique doesn't suit this element in this category, whatever the platform ('' when it does)
      const unsuited = (aid, entry) => (/^T(1190|1133)\b/.test(aid) && !f.external ? 'external'   // only on what faces outside
        : (USER_SIDE.test(aid) || MAIL_SIDE.test(aid)) && f.e.type !== 'entity' && !f.tags.has('email') ? 'user-side'
          : /ics/.test(entry.model.domain) && !f.tags.has('ot') ? 'ics'                          // ICS techniques on OT elements only
            : code === 'T' && f.e.type === 'datastore' && !DATASTORE_TAMPERING.test(aid)
              && !(GUARD_TAMPERING.test(aid) && (f.tags.has('secrets') || f.tags.has('identity'))) ? 'datastore-tampering'
              : code === 'R' && f.e.type === 'datastore' && !DATASTORE_REPUDIATION.test(aid) ? 'datastore-repudiation'
                : aid === 'T1078.001' && f.e.type === 'entity' && !f.tags.has('admin') && !DEVICE_WORDS.test(f.text) ? 'default-accounts' : '');
      const usable = aid => {
        const entry = index.get(aid);
        return entry && platformFit(entry, f) && !unsuited(aid, entry);
      };
      let attributed = lens.techniques.filter(aid => usable(aid) && strongFit(aid, code));
      if (!attributed.length) attributed = lens.techniques.filter(aid => usable(aid) && weakFit(index.get(aid), code));
      const rank = aid => (PREFER[code].test(aid) ? 3 : 0) + (specific(index.get(aid), f) ? 2 : 0)
        + ([...f.tags].some(tag => TAG_PREFER[tag] && TAG_PREFER[tag].test(aid)) ? 2 : 0)
        + (f.external && /^T(1190|1133)\b/.test(aid) ? 3 : 0)
        + ((profile.used.get(aid) || { evidence: [] }).evidence.length > 1 ? 1 : 0)
        + ((lens.theme.extra[code] || []).some(x => aid === x || aid.startsWith(x + '.')) ? 2 : 0);
      attributed.sort((a, b) => rank(b) - rank(a) || byAttackId(a, b));
      const chosen = attributed.slice(0, 4);
      // the skill's order: each of the lens's additions put in front of the candidates (so the last one comes first)
      const skillOrder = (CANDIDATES[code][f.e.type] || []).slice();
      for (const x of lens.theme.extra[code] || []) if (!skillOrder.includes(x)) skillOrder.unshift(x);
      // (HuntVision's own: for a store of keys or identities, the accounts and policies that guard them; a partner or
      // supplier is impersonated through the trust it is given; a cloud service has cloud techniques, not host ones)
      const guarded = code === 'T' && f.e.type === 'datastore' && (f.tags.has('secrets') || f.tags.has('identity'));
      const partner = code === 'S' && f.e.type === 'entity' && f.tags.has('thirdparty');
      const pool = unique([...(guarded ? GUARD_CANDIDATES : []), ...(partner ? ['T1199'] : []),
        ...(f.cloudHosted ? (lens.theme.extra[code] || []).concat(CLOUD_CANDIDATES[code]) : []), ...skillOrder]);
      const filtered = [];
      const add = strict => {
        for (const aid of pool) {
          if (chosen.length >= 5) break;
          if (chosen.includes(aid) || chosen.some(c => c.split('.')[0] === aid && profile.used.has(c))) continue;
          const entry = index.get(aid);
          if (!entry || entry.model.domain === 'atlas') continue;
          const why = unsuited(aid, entry) || (strict && !platformFit(entry, f) ? 'platform' : '');
          if (why) { if (strict && !filtered.some(x => x.id === aid)) filtered.push({ id: aid, why }); continue; }
          chosen.push(aid);
        }
      };
      add(true);
      if (!chosen.length) add(false);   // nothing for this element's platform: the category still applies
      return { ids: chosen, observed: attributed.length > 0, filtered: filtered.filter(x => !chosen.includes(x.id)) };
    }

    /** The contextual gate (skill: StrideLM._applies), after the structural one. */
    function applies(code, f, emphasised) {
      if (!APPLICABLE[f.e.type].has(code)) return false;
      if (emphasised) return code !== 'I' || f.sensitive || f.e.type === 'datastore';
      switch (code) {
        case 'S': return f.auth || f.reachable || f.e.type === 'entity';
        case 'T': case 'R': return f.e.type !== 'entity';
        case 'I': return f.sensitive || f.e.type === 'datastore';
        case 'D': return flowsIn.get(f.e.id).length > 0 || f.e.type !== 'entity';
        case 'E': return f.e.type === 'process' || f.e.type === 'cluster' || f.reachable;
        case 'LM': return f.reaches.length > 0 && f.e.type !== 'entity';
        default: return false;
      }
    }
    /** Why the contextual gate keeps a category out at an element, for the coverage view. */
    const gateWhy = (code, f) => ({
      S: 'nothing authenticates to it in its context, and it is not reachable from outside its trust zone',
      R: 'an external entity is held to account only through a lens that emphasises repudiation',
      I: 'its context names no sensitive data, and it is not a data store',
      LM: 'it sends data to no other element of the system, so it is no stepping stone',
    })[code] || 'its context and position give no reason to raise it';

    /** The skill's severity (StrideLM._severity). Whether MITRE attributes a cited technique to the profile is not in it. */
    function severity(code, f, emphasised) {
      let score = IMPACT[code];
      if (f.crownJewel) score += 3; else if (f.sensitive) score += 1;
      if (f.reachable) score += 1;   // the skill's exposure: any boundary crossing counts
      if (emphasised) score += 1;
      if (code === 'LM' && f.crossesOut) score += 1;
      return { score, severity: score >= 6 ? 'High' : score >= 4 ? 'Medium' : 'Low' };
    }

    // how specifically a theme is about this element: one aimed at a kind of element (hypervisors, network
    // devices) outranks a broad one (host compromise) on the elements it is about
    const specificity = (lens, f) => {
      const tags = (lens.theme.targets && lens.theme.targets.tags) || [];
      const hits = tags.filter(t => f.tags.has(t)).length;
      return hits ? hits / tags.length : 0;
    };

    const raised = [];          // { f, code, lens, ids, observed, filtered, sev }
    const coverage = new Map(); // element id -> { code: 'X' | 'o' | 'n/a' }
    const omitted = [];         // the applicable cells no row is raised for, with why
    const cutRows = new Map();  // element id -> rows of raised cells the shorter register leaves out
    const lensBears = new Set();    // lenses that pass the gates somewhere (whether or not a technique fits)
    let cappedRows = 0;
    for (const e of model.elements) {
      const f = facts.get(e.id);
      const cells = {};
      const found = [];
      for (const code of CODES) {
        if (!APPLICABLE[e.type].has(code)) { cells[code] = 'n/a'; continue; }
        cells[code] = 'o';
        let covering = 0, passed = 0;
        for (const lens of lenses) {
          if (!lens.covers.has(code) || !fitsTargets(lens, f)) continue;
          covering++;
          const emphasised = lens.emph.has(code);
          if (!applies(code, f, emphasised)) continue;
          passed++;
          lensBears.add(lens);
          const t = techniquesFor(lens, code, f);
          if (!t.ids.length) continue;
          found.push({ f, code, lens, ids: t.ids, observed: t.observed, filtered: t.filtered, sev: severity(code, f, emphasised),
            spec: specificity(lens, f) });
        }
        if (found.some(r => r.code === code)) { cells[code] = 'X'; continue; }
        const name = CAT[code].name;
        omitted.push(!covering
          ? { element: e.id, code, reason: 'no-lens', why: `No lens of the threat profile covers ${name} at this element.` }
          : !passed ? { element: e.id, code, reason: 'gate', why: `${name} doesn’t apply: ${gateWhy(code, f)}.` }
            : { element: e.id, code, reason: 'no-technique', why: `${name} applies, but no technique in the local MITRE data suits this element for it.` });
      }
      let kept = found;
      if (ctx.shorter) {
        // the shorter register (today's before every applicable threat was raised): the best lens for each cell, and
        // at most two to five cells an element, the most-targeted elements carrying the most
        const cap = e.type === 'entity' ? 2 : f.crownJewel && f.exposed ? 5 : f.crownJewel || f.exposed ? 4 : 3;
        const strength = r => Math.min(4, r.lens.techniques.length);
        const best = new Map();
        for (const r of found) {
          const b = best.get(r.code);
          if (!b || (r.observed - b.observed || r.sev.score - b.sev.score || r.spec - b.spec) > 0) best.set(r.code, r);
        }
        const ranked = [...best.values()].sort((a, b) => (b.sev.score * 2 + strength(b)) - (a.sev.score * 2 + strength(a))
          || b.observed - a.observed || CODES.indexOf(a.code) - CODES.indexOf(b.code));
        kept = ranked.slice(0, cap);
        for (const r of ranked.slice(cap)) {
          cells[r.code] = 'o';
          omitted.push({ element: e.id, code: r.code, reason: 'cap', severity: r.sev.severity,
            why: `${CAT[r.code].name} applies (${r.sev.severity}), but the shorter register keeps at most ${cap} threats for this element.` });
        }
        const left = found.filter(r => !kept.includes(r));
        cappedRows += left.length;
        const others = left.filter(r => kept.some(k => k.code === r.code));
        if (others.length) cutRows.set(e.id, others);
      }
      raised.push(...kept);
      coverage.set(e.id, cells);
    }
    // a lens no row is drawn from says why, rather than sit in the threat profile unexplained
    for (const l of lenses) {
      if (raised.some(r => r.lens === l)) continue;
      const n = l.techniques.length;
      const why = lensBears.has(l) ? (ctx.shorter ? 'where it applies, the shorter register keeps another lens’s threat'
        : 'no technique in the local MITRE data suits the elements it applies to')
        : l.status === 'Observed' && n < 3 ? `the profile shows it in only ${n === 1 ? 'one technique' : 'two techniques'}, too few to bear on an element it is not specifically about`
          : 'it bears on no element of this architecture';
      l.evidence = `${l.evidence ? l.evidence + ' ' : ''}No register row is drawn from this lens: ${why}.`;
    }

    // ---- numbering (threat-event locations) in reading order: rows of zones, then position

    const orderOf = readingOrder(model);
    const attackLocations = model.elements.filter(e => raised.some(r => r.f.e.id === e.id)).sort((a, b) => orderOf(a) - orderOf(b));
    const dfdOf = new Map(attackLocations.map((e, i) => [e.id, i + 1]));

    // ---- events

    const actorFor = (ids, lens) => {
      if (lens && lens.kind === 'stp') {
        // the written lens's actor, and the profile's actors MITRE records using a technique the row cites
        const who = actorsUsing(ids, profile);
        return who ? `${lens.def.actor}; per the threat profile: ${who.map(a => `${a.name} (${a.attackId})`).join(', ')}` : lens.def.actor;
      }
      if (!profile.actors.length) return 'Generic external attacker (opportunistic)';
      const roots = new Set();
      for (const aid of ids) for (const r of (profile.used.get(aid) || { roots: [] }).roots) roots.add(r);
      const list = profile.actors.filter(a => roots.has(a.id));
      if (!list.length) return `${profile.actors.map(a => `${a.name} (${a.attackId})`).join(', ')} — extrapolated`;
      return list.map(a => `${a.name} (${a.attackId})`).join(', ');
    };
    const zoneLabel = e => (e.zone ? zoneById.get(e.zone).label : 'Outside defined zones');
    const flowName = fl => (fl.label ? fl.label : `the flow from ${elById.get(fl.source).label}`);
    const entryOf = f => {
      const inbound = flowsIn.get(f.e.id);
      const crossing = inbound.filter(fl => elById.get(fl.source).zone !== f.e.zone)
        .sort((a, b) => rankOf(elById.get(a.source)) - rankOf(elById.get(b.source)));
      if (crossing.length) return `via ${flowName(crossing[0])} from ${elById.get(crossing[0].source).label}, crossing a trust boundary`;
      if (inbound.length) return `via ${flowName(inbound[0])} from ${elById.get(inbound[0].source).label}`;
      if (f.external) return 'via its externally reachable interface';
      return 'from an already-compromised neighbouring element';
    };
    const techLabel = aid => index.get(aid).obj.name;
    const nameOf = aid => `${techLabel(aid)} (${aid})`;
    const hasTactic = (aid, list) => (index.get(aid).obj.tactics || []).some(t => list.includes(t));
    /** The data an element holds, from its sensitivity context: 'PII and national security data'. */
    const dataOf = (e, f) => {
      const raw = String(e.context.sensitivity || '').replace(/\s+/g, ' ').trim();
      const dash = raw.split(/\s+[—–-]\s+/);
      let text = dash.length > 1 ? dash.slice(1).join(' — ') : raw;
      // 'Confidential (customer data, transaction history)': the detail is in the brackets
      const m = /^([^()]*)\(([^()]+)\)$/.exec(text);
      if (m && (!m[1].trim() || isClassification(m[1].trim()))) text = m[2].trim();
      text = text.replace(/^(carries|holds|stores|contains|hosts|processes|keeps|handles)\s+/i, '');
      if (!text) return f.crownJewel ? 'crown-jewel data' : 'sensitive data';
      if (isClassification(text.replace(/\s+data$/i, ''))) return `${lower(text).replace(/\s+data$/, '')} data`;
      text = text.replace(CLASSIFICATION_HEAD, w => w.toLowerCase());   // 'Public / licensed data' mid-sentence
      // 'API keys, integration secrets' -> 'API keys and integration secrets'
      const items = text.split(/,\s+/);
      if (items.length > 1 && !/\b(and|or)\b|&/i.test(text) && !items.slice(1).some(x => /^(including|incl\b|such as|e\.g\.|for example|which|that|plus)/i.test(x))) {
        text = `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
      }
      if (DATA_NOUN.test(text)) return text;
      return /^(every|all|each|any)\b/i.test(text) ? `the data of ${text}` : `${text} data`;
    };
    /**
     * What a technique does to a data store, as [verb, verb for several actors, object]: for the step that cites it
     * ('…to alter the data it holds') and the event ('UNC3886 alters the data held in Model Registry').
     */
    const storeChange = aid => (/^T(1485|1561|0809)\b/.test(aid) ? ['destroys', 'destroy', 'the data held in {}', 'the data it holds']
      : /^T1486\b/.test(aid) ? ['encrypts', 'encrypt', 'the data held in {}', 'the data it holds']
        : /^T1491\b/.test(aid) ? ['defaces', 'deface', 'the content {} serves', 'the content it serves']
          : /^T(1195|1525)\b/.test(aid) ? ['plants', 'plant', 'tampered data or software in {}', 'tampered data or software in it']
            : GUARD_TAMPERING.test(aid) ? ['changes', 'change', 'the accounts, permissions or policies that guard {}', 'the accounts, permissions or policies that guard it']
              : ['alters', 'alter', 'the data held in {}', 'the data it holds']);
    /**
     * A sentence's subject: the actors MITRE records using every technique it cites (else any of them); when none
     * is recorded for those, the actors recorded for any of the row's techniques; else all of the profile's.
     */
    const subjectFor = (cited, ids) => {
      if (!profile.actors.length) return { name: 'An external attacker', plural: false };
      const who = actorsUsing(cited, profile) || actorsUsing(ids, profile) || profile.actors;
      return { name: namesOf(who), plural: who.length > 1 };
    };
    /** 'UNC3886 using T1190, T1068' or, for several actors, 'UNC3886 using T1190; Volt Typhoon using T1078'. */
    const recordedUse = ids => profile.actors.map(a => {
      const own = ids.filter(aid => profile.used.get(aid).roots.has(a.id));
      return own.length ? `${a.name} using ${own.join(', ')}` : '';
    }).filter(Boolean).join('; ');
    /** The nearest crown jewel past the hops already named (breadth first over what each element reaches). */
    const crownBeyond = (f, hops) => {
      const seen = new Set([f.e.id, ...hops]);
      let frontier = hops;
      while (frontier.length) {
        const next = [];
        for (const id of frontier) {
          for (const to of facts.get(id).reaches) {
            if (seen.has(to)) continue;
            if (facts.get(to).crownJewel) return to;
            seen.add(to);
            next.push(to);
          }
        }
        frontier = next;
      }
      return null;
    };

    function texts(r) {
      const { f, code, lens } = r;
      const e = f.e;
      const label = e.label;
      const z = e.zone ? zoneLabel(e) : '';
      const zone = !z ? '' : /\b(zone|layer|plane|environment|tier|network|segment|dmz|internet|cloud)\)?$/i.test(z) ? ` (${z})` : ` (${z} zone)`;
      // the event's subject: who MITRE records using the technique the sentence cites
      // (under a written lens, its actor unless MITRE records one of the profile's actors using a technique cited)
      const as = cited => {
        const own = lens.kind === 'stp' && cited.some(aid => aid && profile.used.has(aid)) && actorsUsing(cited.filter(Boolean), profile);
        const s = lens.kind !== 'stp' ? subjectFor(cited.filter(Boolean), r.ids)
          : own ? { name: namesOf(own), plural: own.length > 1 } : { name: lens.def.actor.split(' (')[0], plural: false };
        return { A: s.name, vb: (one, many) => (s.plural ? many : one), its: s.plural ? 'their' : 'its' };
      };
      // each step cites the technique that does what the step says, by its tactics; a step no chosen technique
      // fits keeps its generic wording
      const pick = (test, not = []) => r.ids.find(aid => !not.includes(aid) && test(aid)) || null;
      const name1 = nameOf(r.ids[0]);
      const entry = entryOf(f);
      const next = f.reaches.slice(0, 2).map(id => elById.get(id).label);
      const beyond = crownBeyond(f, f.reaches.slice(0, 2));
      const target = beyond ? elById.get(beyond).label : null;
      const sens = dataOf(e, f);
      const dependants = unique(flowsOut.get(e.id).map(fl => elById.get(fl.target).label)).slice(0, 2);
      const ending = lens.theme.ending;
      let seq, event;
      if (code === 'S') {
        const theft = pick(aid => CREDENTIAL_THEFT.test(aid) || (hasTactic(aid, ['credential-access']) && !AUTH_USE.test(aid)));
        const auth = pick(aid => AUTH_USE.test(aid), [theft]);
        const keep = pick(aid => hasTactic(aid, HOLD_TACTICS), [theft, auth]);
        const { A, vb } = as([auth || theft || r.ids[0]]);
        if (e.type === 'entity') {
          // spoofing an external entity: posing as it to the elements it talks to (STRIDE-per-element)
          const out = flowsOut.get(e.id).filter(fl => elById.get(fl.target).type !== 'entity');
          const via = out.length ? out : flowsIn.get(e.id).filter(fl => elById.get(fl.source).type !== 'entity');
          const peers = unique(via.map(fl => elById.get(out.length ? fl.target : fl.source).label));
          const to = peers.length ? andList(peers.slice(0, 2)) : 'the system';
          const first = via[0] && via[0].label ? `, over ${via[0].label}` : '';
          seq = [`Steal or forge the credentials of ${label}${theft ? ` with ${nameOf(theft)}` : ''}`,
            `${auth ? `${nameOf(auth)} to authenticate` : 'Authenticate'} to ${peers[0] || 'the system'} as ${label}${first}`,
            `Act within the access granted to ${label}, unnoticed`];
          event = `${A} ${vb('impersonates', 'impersonate')} ${label}${zone} to ${to}`
            + `${auth ? ` through ${nameOf(auth)}` : theft ? ` with credentials stolen through ${nameOf(theft)}` : ` through ${name1}`}, leading to ${ending}.`;
        } else {
          seq = [`Gather identity material for ${label} (${entry})${theft ? ` with ${nameOf(theft)}` : ''}`,
            auth ? `${nameOf(auth)} to authenticate as a trusted user or service` : 'Authenticate as a trusted user or service with that material',
            keep ? `${nameOf(keep)} to keep that access` : `Act on ${label} as that identity, unnoticed`];
          event = `${A} ${vb('authenticates', 'authenticate')} to ${label}${zone} as a legitimate user or service`
            + `${auth ? ` through ${nameOf(auth)}` : theft ? ` with identity material taken through ${nameOf(theft)}` : ` through ${name1}`}, leading to ${ending}.`;
        }
      } else if (code === 'T') {
        // step 3: a persistence technique keeps the change, a stealth one hides it; one that is itself the change
        // (an ICS command message, an impact technique) does neither
        const change = aid => hasTactic(aid, ['impact', 'impair-process-control', 'inhibit-response-function']);
        const persist = pick(aid => hasTactic(aid, ['persistence', 'persistence-ics']) && !change(aid), [r.ids[0]]);
        const hide = persist ? null : pick(aid => hasTactic(aid, HOLD_TACTICS) && !change(aid), [r.ids[0]]);
        const store = e.type === 'datastore';
        const [one, many, what, it] = storeChange(r.ids[0]);
        const { A, vb } = as([r.ids[0]]);
        seq = [`Gain write access to ${label} (${entry})`, `${name1} to ${store ? `${many} ${it}` : 'alter its data, code or configuration'}`,
          persist ? `${nameOf(persist)} so the change persists` : hide ? `${nameOf(hide)} to keep the change hidden`
            : 'Suppress integrity checks so the change persists unnoticed'];
        // a data store's tampering is its data's, whatever lens it came through: the lens's ending only when
        // the profile's own technique does it
        event = store
          ? `${A} ${vb(one, many)} ${what.replace('{}', label + zone)} through ${name1}${r.observed ? `, leading to ${ending}` : ''}; what depends on it now runs on tampered ground.`
          : `${A} ${vb('alters', 'alter')} the code, configuration or data of ${label}${zone} through ${name1}, leading to ${ending}; what depends on it now runs on tampered ground.`;
      } else if (code === 'R') {
        const { A, vb, its } = as([r.ids[0]]);
        seq = [`Obtain access to ${label}`, 'Carry out the consequential action', `${name1} so the activity cannot be attributed`];
        event = `${A} ${vb('covers its', 'cover their')} tracks on ${label}${zone} through ${name1}, so ${its} actions cannot be attributed afterwards — obstructing investigation and eroding the evidential value of the records.`;
      } else if (code === 'I') {
        const read = pick(aid => !hasTactic(aid, ['exfiltration'])) || r.ids[0];
        const exfil = pick(aid => hasTactic(aid, ['exfiltration']), [read]);
        const { A, vb } = as([read]);
        seq = [`Identify ${label} as holding ${sens}`, `Obtain read access (${entry}) with ${nameOf(read)}`,
          exfil ? `Stage the data and exfiltrate it with ${nameOf(exfil)}` : 'Stage, compress and exfiltrate the data'];
        event = `${A} ${vb('obtains', 'obtain')} ${sens} from ${label}${zone} through ${nameOf(read)}, resulting in ${ending}.`;
      } else if (code === 'D') {
        const { A, vb } = as([r.ids[0]]);
        seq = [`Map ${label} and what depends on it`, `${name1} against it`,
          dependants.length ? `${andList(dependants)} ${dependants.length === 1 ? 'loses' : 'lose'} service` : 'Dependent services lose service'];
        event = `${A} ${vb('makes', 'make')} ${label}${zone} unavailable through ${name1}, disrupting ${dependants.length ? andList(dependants) : 'the services that depend on it'}.`;
      } else if (code === 'E') {
        const foothold = pick(aid => FOOTHOLD.test(aid));
        const escalate = pick(aid => hasTactic(aid, ['privilege-escalation', 'privilege-escalation-ics']), [foothold]);
        const run = pick(aid => hasTactic(aid, ['execution', 'execution-ics']), [foothold, escalate]);
        const hold = pick(aid => hasTactic(aid, ['persistence', 'persistence-ics']), [foothold, escalate, run]);
        seq = [`Obtain a foothold on ${label} (${entry})${foothold ? ` with ${nameOf(foothold)}` : ''}`,
          escalate ? `${nameOf(escalate)} to gain administrative rights` : run ? `${nameOf(run)} to run code with administrative rights`
            : 'Exploit a vulnerability or misconfiguration to gain administrative rights',
          hold ? `Hold those rights with ${nameOf(hold)}` : escalate && run ? `Run commands with those rights through ${nameOf(run)}`
            : 'Operate with administrative or service-account rights'];
        const how = [foothold, escalate, run].filter(Boolean).slice(0, 2);
        const { A, vb } = as(how.length ? how : [r.ids[0]]);
        event = `${A} ${vb('gains', 'gain')} administrative control of ${label}${zone} through ${how.length ? andList(how.map(nameOf)) : name1}, removing the authorisation limits that contained the intrusion.`;
      } else {
        const { A, vb, its } = as([r.ids[0]]);
        seq = [`Compromise ${label}`, 'Harvest credentials or reuse its trusted connections', `${name1} to move to ${next[0] || 'adjacent systems'}`];
        if (target) seq.push(`Repeat toward ${target}`);
        event = `${A} ${vb('pivots', 'pivot')} from ${label}${zone} to ${andList(next) || 'adjacent systems'} through ${name1}${target ? `, extending ${its} reach toward ${target}` : ''}.`;
      }
      const ownIds = r.ids.filter(id => profile.used.has(id));
      const note = !profile.actors.length ? ''
        : ownIds.length ? ` MITRE ATT&CK records ${recordedUse(ownIds)}.`
          : lens.kind === 'stp' ? ''
          : ` The techniques are STRIDE-LM-derived for this element; MITRE ATT&CK does not record them for ${profile.who}.`;
      return { sequence: seq, event: event + note };
    }

    /**
     * What tampering with a data store amounts to. What the store is called comes before what it holds: a 'Model
     * Registry' keeps versioned models with their lineage, an 'Audit Logs & Model Lineage' store is a log.
     */
    function storeTampering(f, text, lead) {
      const name = lower(f.e.label);
      // a store of keys or secrets: its policies changed (the guards' techniques), or the keys themselves
      const keys = () => (GUARD_TAMPERING.test(lead) ? 'Key-policy tampering' : /^T(1485|1561)\b/.test(lead) ? 'Key destruction'
        : 'Key / secret tampering');
      if (/\b(log|logs|audit|siem|lineage)\b/.test(name)) return 'Log tampering';
      if (/\bregistry\b|\bmodels?\b/.test(name)) return 'Model swap / implant';
      if (/\b(key|keys|kms|hsm|secrets?|vault|certificates?|pki)\b/.test(name)) return keys();
      if (/\b(log|logs|audit|siem)\b/.test(text)) return 'Log tampering';
      if (/\bregistry\b|\bmodel (store|hub|repository|weights|artefacts?|artifacts?|versions?)\b/.test(text)) return 'Model swap / implant';
      return f.tags.has('secrets') ? keys() : 'Data manipulation';
    }

    /** A short octagon title that says what happens to this element (the reference's style), else the technique's. */
    function titleFor(code, f, ids, taken) {
      const text = lower(f.e.label + ' ' + f.e.context.purpose);
      const singular = entityNoun(f.e.label);
      const own = {
        I: f.tags.has('secrets') ? 'Secret extraction' : /backup/.test(text) ? 'Backup theft'
          : /registry|weights|checkpoint/.test(text) ? 'Model weight theft' : /lake|feature|dataset|data warehouse/.test(text) ? 'Dataset exfiltration'
            : /\b(log|logs|audit|lineage)\b/.test(text) ? 'Audit data theft' : f.ai && /application|assistant|chat/.test(text) ? 'Prompt / output collection'
              : f.e.type === 'datastore' ? 'Bulk data theft' : f.tags.has('virtualisation') ? 'Guest data theft'
                : f.tags.has('network') && ids.some(aid => /^T(1040|1557)/.test(aid)) ? 'Traffic capture'
                  : f.tags.has('cicd') ? 'Pipeline secret theft' : f.tags.has('identity') ? 'Credential theft'
                    : f.ai && /\btrain/.test(text) ? 'Checkpoint theft' : /develop|notebook|\bcode\b/.test(text) ? 'Code & secret theft'
                      : f.ai && /inferenc|serving/.test(text) ? 'In-memory weight theft'
                        : f.ai && /process|\betl\b|label/.test(text) ? 'Training data theft'
                          : /ingest|connector/.test(text) ? 'Connector data theft' : null,
        T: f.e.type === 'datastore' ? storeTampering(f, text, ids[0]) : null,
        R: /\b(log|logs|audit|siem|monitoring)\b/.test(text) ? 'Audit log deletion' : null,
        S: f.e.type === 'entity' && singular ? `Spoofed ${singular}` : null,
        LM: f.reaches.length ? `Pivot to ${shortLabel(elById.get(f.reaches[0]).label)}` : null,
      }[code];
      const candidates = [own, ...ids.map(aid => TITLES[aid] || TITLES[aid.split('.')[0]])].filter(Boolean);
      const pick = candidates.find(t => !taken.has(t));
      if (pick) return pick;
      return code === 'LM' && f.reaches.length ? `Pivot to ${shortLabel(elById.get(f.reaches[0]).label)}` : CATEGORY_TITLES[code];
    }

    const events = [];
    const titlesAt = new Map();
    const rankSev = { High: 3, Medium: 2, Low: 1 };
    // an element's worst cells first, each cell's rows together in lens order
    const cellTop = new Map();
    for (const r of raised) {
      const k = r.f.e.id + ' ' + r.code;
      cellTop.set(k, Math.max(cellTop.get(k) || 0, rankSev[r.sev.severity]));
    }
    const top = r => cellTop.get(r.f.e.id + ' ' + r.code);
    raised.sort((a, b) => dfdOf.get(a.f.e.id) - dfdOf.get(b.f.e.id) || top(b) - top(a)
      || CODES.indexOf(a.code) - CODES.indexOf(b.code) || lenses.indexOf(a.lens) - lenses.indexOf(b.lens));
    // one title for a cell, whichever lens tells it: an element's octagon lists what happens to it, at most once each
    const cellTitle = new Map();
    for (const r of raised) {
      const e = r.f.e;
      const { sequence, event } = texts(r);
      const taken = titlesAt.get(e.id) || new Set();
      const key = e.id + ' ' + r.code;
      const title = cellTitle.get(key) || titleFor(r.code, r.f, r.ids, taken);
      cellTitle.set(key, title);
      taken.add(title);
      titlesAt.set(e.id, taken);
      const matched = r.ids.filter(aid => profile.used.has(aid)).length;
      events.push({
        sn: events.length + 1, ai: false, lens: r.lens.id, threat: `${r.lens.id} ${r.lens.name}`,
        element: e.id, dfd: dfdOf.get(e.id), category: CAT[r.code].name, code: r.code,
        stride: `${CAT[r.code].name} (${r.code})`, maestro: null,
        actor: actorFor(r.ids, r.lens),
        techniques: r.ids.map(aid => ({ id: aid, name: techLabel(aid), tactics: index.get(aid).tactics, attributed: profile.used.has(aid), atlas: false })),
        sequence, event, title, severity: r.sev.severity, score: r.sev.score,
        // the profile's part, apart from severity: how many cited techniques MITRE attributes to it (◆)
        profileMatch: profile.actors.length ? { attributed: matched, of: r.ids.length } : null,
        filtered: r.filtered,
        mitigations: r.ids.map(aid => ({ technique: aid, items: mitigationsOf(index.get(aid)) })), mitigationNote: '',
        detections: r.ids.map(aid => Object.assign({ technique: aid }, detectionsOf(index.get(aid), models))), detectionNote: '',
      });
    }

    // ---- AI pass: MAESTRO layers, ATLAS techniques

    const aiEvents = [];
    const casesOf = new Map();   // 'template element' -> the case studies an AI event cites
    let aiProfile = [];
    const aiElements = model.elements.filter(e => facts.get(e.id).ai);
    const atlasUsed = new Set([...profile.used.keys()].filter(aid => aid.startsWith('AML.')));
    if (aiElements.length && !atlasModel) {
      warnings.push('AI elements were found, but MITRE ATLAS isn’t loaded: pull ATLAS on the Threat Library page to add the AI (MAESTRO / ATLAS) pass.');
    }
    if (aiElements.length && atlasModel) {
      const aiHits = [];
      // the external AI services each element sends data to (its C2 and exfiltration channel to the outside)
      const aiServicesOf = e => (e.type === 'entity' ? []
        : unique(flowsOut.get(e.id).map(fl => elById.get(fl.target)).filter(t => t.type === 'entity' && facts.get(t.id).ai).map(t => t.label)));
      for (const e of model.elements) {
        const f = facts.get(e.id);
        const aiServices = aiServicesOf(e);
        if (!f.ai && !aiServices.length) continue;
        const fitFacts = { type: e.type, layers: f.layers, text: f.text, aiServices };
        for (const th of AI_THREATS) {
          // only the element types a template is written for, within STRIDE-per-element (no exception); an element that
          // only calls an AI service, without being an AI element itself, gets only the AI-service C2 row
          if (!(th.types || ['process', 'cluster']).includes(e.type) || !APPLICABLE[e.type].has(th.code)
            || (!f.ai && th.key !== 'ai-api-c2') || !th.fit(fitFacts)) continue;
          const ids = th.techniques.filter(id => index.has(id) && index.get(id).model.domain === 'atlas').slice(0, 4);
          if (!ids.length) continue;
          aiHits.push({ e, f, th, ids, service: andList(aiServices.slice(0, 2)) });
        }
      }
      const aiOrder = model.elements.filter(e => aiHits.some(h => h.e.id === e.id)).sort((a, b) => orderOf(a) - orderOf(b));
      const aiDfd = new Map(aiOrder.map((e, i) => [e.id, attackLocations.length + i + 1]));
      aiHits.sort((a, b) => aiDfd.get(a.e.id) - aiDfd.get(b.e.id));
      for (const h of aiHits) {
        const { e, f, th } = h;
        const layers = th.layers.filter(l => f.layers.has(l)).length ? th.layers.filter(l => f.layers.has(l)) : [th.layers[0]];
        // 'L1/L6': the layers it touches, in layer order (an en dash would read as a range)
        const layerText = unique([...layers, ...th.layers]).sort(byAttackId).join('/');
        // the skill's score, the MAESTRO layer emphasising the category as a lens does (no point for attribution)
        const score = IMPACT[th.code] + (f.crownJewel ? 3 : f.sensitive ? 1 : 0) + (f.reachable ? 1 : 0) + 1;
        const sev = score >= 6 ? 'High' : score >= 4 ? 'Medium' : 'Low';
        const found = h.ids.flatMap(id => caseStudiesOf(index.get(id)));
        const cases = found.filter((c, i) => found.findIndex(x => x.id === c.id) === i).slice(0, 2).map(c => `${c.name} (${c.id})`);
        casesOf.set(th.key + ' ' + e.id, cases);
        aiEvents.push({
          sn: 0, ai: true, aiThreat: th.key, lens: layers[0], threat: `MAESTRO ${layerText} — AI threat`,
          element: e.id, dfd: aiDfd.get(e.id), category: CAT[th.code].name, code: th.code,
          stride: `${CAT[th.code].name} (${th.code}) — via MAESTRO ${layerText}`, maestro: layerText,
          actor: h.ids.some(id => atlasUsed.has(id)) ? `${th.actor}; per the profile: ${actorFor(h.ids)}` : th.actor,
          techniques: h.ids.map(aid => ({ id: aid, name: techLabel(aid), tactics: index.get(aid).tactics, attributed: atlasUsed.has(aid), atlas: true })),
          sequence: th.sequence.map(s => s.replace('{label}', e.label).replace('{service}', h.service)),
          event: th.event.replace('{label}', e.label).replace('{service}', h.service)
            + `  [AI extension — MAESTRO ${layerText}${cases.length ? '; example: ' + cases.join('; ') : ''}]`,
          title: th.title, severity: sev, score,
          profileMatch: profile.actors.length ? { attributed: h.ids.filter(id => atlasUsed.has(id)).length, of: h.ids.length } : null,
          mitigations: h.ids.map(aid => ({ technique: aid, items: mitigationsOf(index.get(aid)) })), mitigationNote: '',
          detections: [], detectionNote: `AI telemetry logging (ATLAS AML.M0024). ${th.detect}`,
        });
      }
      aiProfile = LAYERS.filter(l => aiEvents.some(ev => ev.maestro.split('/').includes(l.id)))
        .map(l => {
          const ids = unique(aiEvents.filter(ev => ev.maestro.split('/').includes(l.id)).flatMap(ev => ev.techniques.map(t => t.id))).sort(byAttackId);
          const cases = unique(ids.flatMap(id => caseStudiesOf(index.get(id), 1).map(c => `${c.name} (${c.id})`))).slice(0, 3);
          return { layer: l.id, layerName: l.name, lens: l.lens, summary: l.summary, techniques: ids, caseStudies: cases.join('; ') };
        });
    }
    const allEvents = events.concat(aiEvents);
    allEvents.forEach((ev, i) => { ev.sn = i + 1; });

    // ---- locations

    const locations = [];
    for (const pass of [false, true]) {
      const byDfd = new Map();
      for (const ev of allEvents.filter(x => x.ai === pass)) {
        if (!byDfd.has(ev.dfd)) byDfd.set(ev.dfd, []);
        byDfd.get(ev.dfd).push(ev);
      }
      for (const [dfd, evs] of [...byDfd].sort((a, b) => a[0] - b[0])) {
        locations.push({
          dfd, element: evs[0].element, ai: pass, events: evs.map(x => x.sn), titles: unique(evs.map(x => x.title)),
          severity: evs.reduce((s, x) => (rankSev[x.severity] > rankSev[s] ? x.severity : s), 'Low'),
          layers: pass ? unique(evs.flatMap(x => x.maestro.split('/'))).join('·') : null,
        });
      }
    }

    // ---- attack sequences (CSA Table of Attack)

    const lensShorts = new Map(lenses.filter(l => l.kind !== 'generic').map(l => [l.id, l.theme.short]));
    const attack = attackSequences({ model, facts, events, elById, profile, models, lensShorts, kev: ctx.kev || null });
    const sequences = attack.sequences;
    sequences.push(...aiSequences({ model, facts, locations, aiEvents, elById, casesOf }));

    // ---- coverage tables

    const coverageRows = model.elements.slice().sort((a, b) => (dfdOf.get(a.id) || 1e6) - (dfdOf.get(b.id) || 1e6) || orderOf(a) - orderOf(b))
      .map(e => {
        const cells = coverage.get(e.id);
        const notes = [];
        if (e.type === 'entity') notes.push('External entity: only spoofing and repudiation apply (STRIDE-per-element).');
        // the applicable cells not raised, with why, so the walk stays auditable
        const out = omitted.filter(o => o.element === e.id);
        const names = reason => out.filter(o => o.reason === reason).map(o => CAT[o.code].name);
        if (names('no-lens').length) notes.push(`No lens of the threat profile covers ${andList(names('no-lens'))} at this element.`);
        for (const o of out.filter(x => x.reason === 'gate')) notes.push(o.why);
        if (names('no-technique').length) notes.push(`${andList(names('no-technique'))} ${names('no-technique').length === 1 ? 'applies' : 'apply'}, but no technique in the local MITRE data suits this element.`);
        const cut = out.filter(o => o.reason === 'cap');
        if (cut.length) notes.push(`Left out by the shorter register: ${cut.map(o => `${CAT[o.code].name} (${o.severity})`).join(', ')}.`);
        const others = cutRows.get(e.id);
        if (others) notes.push(`The shorter register keeps one lens per category: ${plural(others.length, 'threat')} from other lenses left out.`);
        return { element: e.id, dfd: dfdOf.get(e.id) || null, cells, raised: Object.values(cells).filter(v => v === 'X').length,
          rows: events.filter(ev => ev.element === e.id).length, notes: notes.join(' ') };
      });
    const maestroCoverage = locations.filter(l => l.ai).map(l => ({
      element: l.element, dfd: l.dfd,
      layers: Object.fromEntries(LAYERS.map(x => [x.id, l.layers.split('·').includes(x.id)])),
      events: l.events.length,
    }));

    // ---- result

    const count = (list, s) => list.filter(x => x.severity === s).length;
    const knowledge = Object.values(models).filter(Boolean).filter(m => m.meta)
      .map(m => ({ domain: m.domain, name: ((global.AttackDB && AttackDB.DOMAINS || []).find(d => d.id === m.domain) || {}).title || m.domain,
        version: m.meta.version || '' }))
      .filter(k => k.domain !== 'atlas' || aiEvents.length || atlasUsed.size);
    // a crown jewel with no High row: the context may understate it, or no lens bears on what it holds (SKILL.md's review)
    const noHigh = model.elements.filter(e => facts.get(e.id).crownJewel
      && !allEvents.some(ev => ev.element === e.id && ev.severity === 'High'));
    if (noHigh.length) warnings.push(crownWarning(noHigh.map(e => e.label)));
    const short = profile.actors.length || !stp.length ? profile.short : 'STP';
    const resolved = Object.assign({}, model, {
      elements: model.elements.map(e => Object.assign({}, e, { crownJewel: facts.get(e.id).crownJewel, ai: facts.get(e.id).ai })),
    });
    return {
      version: 1,
      system: ctx.system || model.name || 'the system',
      generatedAt: new Date().toISOString(),
      model: resolved,
      profile: {
        label: profile.actors.length || !stp.length ? profile.label
          : `Sectorial Threat Profile written for this model (${plural(stp.length, 'threat')})`,
        short,
        actors: profile.actors.map(a => ({ attackId: a.attackId, name: a.name, kind: a.kind, domain: a.domain })),
        knowledge,
        software: profile.software, campaigns: profile.campaigns,   // [{ id, name }], for the Claude enrichment
        used: [...profile.used.keys()].sort(byAttackId),   // the techniques MITRE records for it (◆), for Claude's review
      },
      // what the engine knew of each element, for Claude's review (its technique catalogue, an added row's score)
      elementFacts: Object.fromEntries(model.elements.map(e => {
        const f = facts.get(e.id);
        return [e.id, { platforms: [...f.platforms], cloud: !!f.cloudHosted, ot: f.tags.has('ot'), crownJewel: !!f.crownJewel,
          sensitive: !!f.sensitive, reachable: !!f.reachable, crossesOut: !!f.crossesOut }];
      })),
      // where the lenses come from ('stp', 'profile' or 'generic'), and the STP as read, one threat per line
      lensSource, stp,
      lenses: lenses.map(l => ({ id: l.id, name: l.name, evidence: l.evidence, techniques: l.techniques, status: l.status,
        categories: l.theme.categories, kind: l.kind, short: l.theme.short, emphasises: [...l.emph],
        actor: l.kind === 'stp' ? l.def.actor : null })),
      options: { shorter: !!ctx.shorter },
      // the applicable cells no row is raised for: reason 'gate', 'no-lens', 'no-technique' or 'cap' (the shorter register)
      omitted: omitted.map(o => Object.assign({ category: CAT[o.code].name }, o)),
      crownWithoutHigh: noHigh.map(e => e.id),
      aiProfile,
      events: allEvents,
      locations,
      sequences,
      // the shared attack surface (exposure points, crown jewels, valid hops, step techniques, KEV examples, coverage):
      // what the Cyber Simulation reads back for its routes (js/attack-surface.js)
      surface: attack.surface,
      coverage: coverageRows,
      maestroCoverage,
      stats: {
        elements: model.elements.length, flows: model.flows.length,
        zones: model.zones.length,   // every trust zone of the decomposition, a zone that only holds other zones too
        locations: locations.filter(l => !l.ai).length, aiLocations: locations.filter(l => l.ai).length,
        events: events.length, high: count(events, 'High'), medium: count(events, 'Medium'), low: count(events, 'Low'),
        aiEvents: aiEvents.length, aiHigh: count(aiEvents, 'High'), aiMedium: count(aiEvents, 'Medium'), aiLow: count(aiEvents, 'Low'),
        techniques: unique(allEvents.flatMap(ev => ev.techniques.map(t => t.id))).length,
        attributed: unique(allEvents.flatMap(ev => ev.techniques.filter(t => t.attributed).map(t => t.id))).length,
        omitted: omitted.length,   // applicable cells not raised
        capped: cappedRows,        // rows the shorter register left out
      },
      method: { decomposition: (model.source && model.source.method) || 'manual', enrichment: 'offline' },
      warnings: unique([...(model.warnings || []), ...warnings]),
    };
  }

  /** The warning for crown jewels with no High row (SKILL.md's review: the context may understate them). */
  function crownWarning(labels) {
    const one = labels.length === 1;
    const names = andList(labels.map(l => `"${l}"`));
    return `${one ? `The crown jewel ${names} has` : `The crown jewels ${names} have`} no High threat event. `
      + `If ${one ? 'its' : 'their'} context understates what ${one ? 'it holds' : 'they hold'}, say so in the sensitivity; `
      + 'otherwise check whether the Sectorial Threat Profile names the threats that bear on it.';
  }
  const CROWN_WARNING = /^The crown jewels? .* no High threat event\. /;

  /** Reading order for numbering: zones in rows (top to bottom, then left to right), then position in the zone. */
  function readingOrder(model) {
    const zoneOf = new Map(model.zones.map(z => [z.id, z]));
    const leaf = e => (e.zone ? zoneOf.get(e.zone) : null);
    const pos = new Map();
    const withGeo = model.elements.filter(e => e.geometry);
    if (withGeo.length === model.elements.length && withGeo.length) {
      // band rows by zone top, so a zone's elements stay together; an element outside every zone joins the row of
      // the zone level with its centre (a zone's top is always above its own elements)
      const zoned = model.zones.filter(z => z.geometry);
      const rowTop = e => {
        const cy = e.geometry.y + e.geometry.h / 2;
        const level = zoned.filter(z => z.geometry.y <= cy && cy <= z.geometry.y + z.geometry.h)
          .sort((a, b) => b.geometry.y - a.geometry.y)[0];
        return level ? level.geometry.y : e.geometry.y;
      };
      const top = e => { const z = leaf(e); return z && z.geometry ? z.geometry.y : rowTop(e); };
      const left = e => { const z = leaf(e); return z && z.geometry ? z.geometry.x : e.geometry.x; };
      const tops = unique(model.elements.map(top)).sort((a, b) => a - b);
      const h = Math.max(1, ...model.elements.map(e => e.geometry.h));
      const band = y => tops.filter(t => t <= y + h / 2).length;   // tops within half an element height share a row
      const sorted = model.elements.slice().sort((a, b) => band(top(a)) - band(top(b)) || left(a) - left(b)
        || (a.geometry.x + a.geometry.w / 2) - (b.geometry.x + b.geometry.w / 2) || a.geometry.y - b.geometry.y);
      // within a zone: columns left to right, top to bottom in each
      const zoneRank = new Map();
      sorted.forEach(e => { const k = e.zone || '-' + e.id; if (!zoneRank.has(k)) zoneRank.set(k, zoneRank.size); });
      const col = e => Math.round((e.geometry.x + e.geometry.w / 2) / (h * 1.5));
      const final = model.elements.slice().sort((a, b) => zoneRank.get(a.zone || '-' + a.id) - zoneRank.get(b.zone || '-' + b.id)
        || col(a) - col(b) || a.geometry.y - b.geometry.y);
      final.forEach((e, i) => pos.set(e.id, i));
    } else {
      const zoneIndex = new Map(model.zones.map((z, i) => [z.id, i]));
      model.elements.slice().sort((a, b) => (a.zone ? zoneIndex.get(a.zone) : -1) - (b.zone ? zoneIndex.get(b.zone) : -1)
        || model.elements.indexOf(a) - model.elements.indexOf(b)).forEach((e, i) => pos.set(e.id, i));
    }
    return e => pos.get(e.id);
  }

  /** A label without its bracketed detail or second half (before ' / ' or ' & '), at most four words. */
  function shortLabel(s) {
    const plain = String(s).replace(/\s*\([^)]*\)\s*/g, ' ').trim();
    let head = plain.split(/\s+[/&]\s+|,\s+/)[0].trim();
    if (!head.includes(' ')) head = plain;   // 'Storage & Backup', not 'Storage'
    const w = head.split(/\s+/).slice(0, 4);
    while (w.length > 1 && /^(&|\/|-|and|of|the|for|to)$/i.test(w[w.length - 1])) w.pop();
    return w.join(' ');
  }

  /** What an external entity is, singular: 'Third-Party Vendors' -> 'vendor', 'External AI Services' -> 'AI service'. */
  function entityNoun(label) {
    const plain = String(label).replace(/\s*\([^)]*\)\s*/g, ' ').trim();
    let words = plain.split(/\s+[/&]\s+|,\s+/)[0].trim().split(/\s+/);
    if (words.length === 1 && words[0].length <= 3) words = plain.split(/\s+/);
    words = words.filter(w => /[A-Za-z]/.test(w));
    if (!words.length) return '';
    // an all-capitals acronym is not a plural ('MPLS' stays 'MPLS', not 'MPL')
    const sing = w => (/^[A-Z0-9-]{2,}$/.test(w) ? w : /ies$/i.test(w) ? w.slice(0, -3) + 'y' : /ss$/i.test(w) ? w : w.replace(/s$/i, ''));
    const keepCase = w => (/[A-Z].*[A-Z]/.test(w) ? w : w.toLowerCase());
    const last = words[words.length - 1];
    // 'Partner B', 'Site 2': the identifier names the entity, so keep it with its noun as written
    if (words.length > 1 && /^([A-Za-z]|\d+)$/.test(last)) return `${keepCase(words[words.length - 2])} ${last}`;
    const out = [sing(last)];
    if (/^(sources?|systems?|services?|providers?|data|users?|clients?|devices?|support)$/i.test(last) && words.length > 1) out.unshift(words[words.length - 2]);
    return out.map(keepCase).join(' ');
  }

  // ---------------------------------------------------------------- attack sequences

  /** What a step's technique does, in the octagon's words: the event's own title when it is about this technique. */
  const techTitle = (ev, tid) => TITLES[tid] || TITLES[tid.split('.')[0]] || (ev.techniques.find(t => t.id === tid) || ev.techniques[0]).name;
  const stepTitle = (ev, tid) => {
    const aboutOne = ev.techniques.some(t => (TITLES[t.id] || TITLES[t.id.split('.')[0]]) === ev.title);
    return ev.code !== 'LM' && (aboutOne ? ev.title === techTitle(ev, tid) : tid === ev.techniques[0].id) ? ev.title : techTitle(ev, tid);
  };
  const ENTRY_NAMES = [['T1190', 'Edge exploitation'], ['T1133', 'Remote-access abuse'], ['T1199', 'Trusted-party abuse'],
    ['T1195', 'Supply-chain compromise'], ['T1566', 'Phishing'], ['T1210', 'Remote exploitation'],
    ['T1556', 'Authentication bypass'], ['T1078', 'Credential abuse'], ['T1599', 'Network boundary bridging']];
  const entryName = tid => (ENTRY_NAMES.find(([root]) => tid === root || tid.startsWith(root + '.')) || [])[1] || null;
  /**
   * 'Citizens … (The Internet) → Edge Security (WAF, DDoS, API) — DMZ': the origin, and where it gets in (the first
   * element of the system the path enters; a point's entry zone may hold several). An origin entering through a carrier
   * network: 'HCloud1 (outside defined zones) → WAN Router 1 (DC1) — Internal DMZ (DC1), via MPLS'.
   */
  function entryText(model, origin, path) {
    const els = new Map(model.elements.map(e => [e.id, e]));
    const first = path.find(id => id !== origin.element && id !== origin.via) || path[0];
    const e = els.get(first);
    const z = e && e.zone ? (model.zones.find(x => x.id === e.zone) || {}).label : '';
    const base = origin.base || origin.label;
    const via = origin.via && els.get(origin.via) ? `, via ${els.get(origin.via).label}` : '';
    return `${base} → ${e ? e.label : first} — ${z || 'outside defined zones'}${via}`;
  }
  /** What a sequence keeps of its exposure point (the origin, the entry zone it is a point of, primary / secondary). */
  const originOf = pt => Object.assign({ id: pt.id, kind: pt.kind, label: pt.label, element: pt.element },
    pt.base !== undefined ? { base: pt.base, tier: pt.tier || null, entryZone: pt.entryZone || null, entryLabel: pt.entryLabel || '', via: pt.via || null } : {},
    pt.network ? { network: true } : {});
  // a step that crosses a carrier / transit network between sites (an assumption, said wherever the step is told)
  const TRANSIT_NOTE = 'crosses an external carrier network — an assumption';
  /**
   * One walk record: the element, the technique the step cites, what the narrative calls the step, its part in the path
   * (origin | entry | pivot | action | objective), where a pivot goes, and (sequence/route consistency) the STRIDE-LM
   * category the step rests on, the register S/n of its event, the weakness it exploits, the CISA KEV catalogue
   * examples for the technique, whether MITRE records the technique for the profile, whether the hop INTO the step
   * runs against the data flow (or follows one whose direction wasn't drawn: assumedDir), and the category enabling
   * the hop out.
   */
  function walkRecord(w, ev, labelOf, network) {
    return {
      element: w.element, technique: w.technique,
      // (the Internet drawn as the origin — a network, not a user group — is told by its traffic, whatever its event's title)
      title: network ? 'Traffic indistinguishable from ordinary Internet sources' : w.pivotTo ? `Pivot to ${shortLabel(labelOf(w.pivotTo))}` : stepTitle(ev, w.technique),
      kind: w.role, pivotTo: w.pivotTo || null,
      category: w.category, sn: ev.sn, weakness: w.weakness, cves: (w.cves || []).map(c => Object.assign({}, c)),
      observed: !!w.observed, against: !!w.against, hop: w.hop || null,
      ...(w.role === 'transit' ? { transit: true, note: TRANSIT_NOTE } : {}),
      // the hop into the step follows a data flow whose direction wasn't drawn (only then: the record is as before)
      ...(w.assumedDir ? { assumedDir: true } : {}),
    };
  }
  /** The surface's coverage figures for a list of sequences (uncovered, convergence, which sequences each starts / ends). */
  function surfaceCoverage(surface, sequences, uncovered) {
    const AS = global.AttackSurface;
    surface.uncovered = uncovered;
    surface.convergence = AS.convergence(surface, sequences);
    surface.coverage = AS.coverage(surface, sequences, uncovered);
    return surface;
  }

  /**
   * The ATT&CK attack sequences over the shared attack surface (AttackSurface, js/attack-surface.js): each exposure
   * point is an origin with the zone it enters; each primary (internet) point to its best crown jewel, one per group of
   * secondary points whose paths converge, each primary point to its other crown jewels, then one for each crown jewel no
   * sequence ends at yet; at most 12 (AttackSurface.sequences). Every hop follows a data flow and rests on the
   * STRIDE-LM category raised at the element left (against a one-way flow only on Information Disclosure, flagged as an
   * assumption); every step cites the technique of the threat event it rests on. Returns { sequences, surface }.
   */
  function attackSequences({ model, facts, events, elById, profile, models, lensShorts, kev }) {
    const AS = global.AttackSurface;
    const surface = AS.build(model, events, { kev: kev || null });
    const picked = AS.sequences(surface);
    const evBySn = new Map(events.map(ev => [ev.sn, ev]));
    const labelOf = id => (elById.get(id) || { label: id }).label;
    const lensShort = ev => lensShorts.get(ev.lens) || 'Initial access';
    // which of the narrative's actors MITRE records using a step's technique
    const usersOf = (tid, who) => who.filter(a => profile.used.has(tid) && profile.used.get(tid).roots.has(a.id));
    // a step names who uses its technique when only some of the narrative's actors do, and on a path otherwise recorded
    // for them, says so when none does (a path with nothing recorded is marked extrapolated as a whole)
    const tell = (s, who, recorded) => {
      const by = usersOf(s.tid, who);
      const note = !who.length || by.length === who.length ? ''
        : by.length ? `, used by ${namesOf(by)}` : recorded ? `, not recorded for ${who.length === 1 ? who[0].name : 'any of them'}` : '';
      const cite = `${s.tid}${note}`;
      // the Internet drawn as the origin (a network, not a user group): its traffic, whatever its event is titled
      if (s.network) return `traffic indistinguishable from ordinary Internet sources (${cite})`;
      return s.pivot ? `pivot to ${shortLabel(elById.get(s.pivot).label)} (${cite})` : `${lcFirst(stepTitle(s.ev, s.tid))} (${cite})`;
    };
    /** A narrative's subject: the actors MITRE records using every step it cites, else any (all when none is). */
    const subjectOf = ids => {
      if (!profile.actors.length) return { name: 'The attacker', plural: false, list: [] };
      const recorded = actorsUsing(ids, profile);
      const list = recorded || profile.actors;
      return { name: namesOf(list), plural: list.length > 1, list, recorded: !!recorded };
    };
    // each actor's MITRE campaigns, with the techniques each campaign used
    const campaignsOf = new Map();
    for (const a of profile.actors) {
      const m = models[a.domain];
      if (!m || !global.SimEngine || !global.SimEngine.attributedTo) continue;
      campaignsOf.set(a.id, global.SimEngine.attributedTo(m, a.id).map(c => ({ name: c.name, attackId: c.attackId,
        uses: new Set(m.from(c.id, 'uses', 'technique').map(r => (m.byId.get(r.target) || {}).attackId).filter(Boolean)) })));
    }
    /** Real-world examples for a path: the campaigns of its own actors, those that used the path's techniques first. */
    const campaignNote = (who, ids) => {
      const own = who.flatMap(a => campaignsOf.get(a.id) || []).filter((c, k, all) => all.findIndex(x => x.attackId === c.attackId) === k);
      if (!own.length) return '';
      const names = namesOf(who);
      const used = own.map(c => ({ c, ids: ids.filter(id => c.uses.has(id)) })).filter(x => x.ids.length)
        .sort((x, y) => y.ids.length - x.ids.length);
      if (!used.length) {
        return `MITRE ATT&CK campaigns attributed to ${names}: ${own.slice(0, 3).map(c => `${c.name} (${c.attackId})`).join('; ')}; none of them is recorded using a technique on this path.`;
      }
      return `MITRE ATT&CK campaigns attributed to ${names} that used techniques on this path: `
        + `${used.slice(0, 3).map(x => `${x.c.name} (${x.c.attackId}), using ${andList(x.ids.slice(0, 4))}`).join('; ')}.`;
    };
    const ptOf = new Map(surface.exposurePoints.map(p => [p.id, p]));
    const sequences = picked.list.map((c, i) => {
      const pt = ptOf.get(c.origin);
      const last = c.path[c.path.length - 1];
      // the event that tells each step: the origin, the way in, movement to the next step, then the objective
      const stepEvents = c.walk.map((w, k) => ({ id: w.element, label: labelOf(w.element), ev: evBySn.get(w.sn), tid: w.technique,
        pivot: w.pivotTo || null, role: w.role, name: w.name, network: k === 0 && w.role === 'origin' && !!(pt && pt.network) }));
      // the way in: the entry step; with none (origin → objective), the origin step — the step whose technique the title
      // names — so the title's and actor's '(extrapolated)' judge the same technique the title names
      // A party entering through a carrier network (origin → carrier → …) gets in by its own way in — the origin's trusted-
      // party or credential technique — not by the step after the carrier.
      const viaCarrier = stepEvents[0].role === 'origin' && stepEvents.length > 1 && stepEvents[1].role === 'transit';
      const wayStep = (viaCarrier ? stepEvents[0] : null) || stepEvents.find(s => s.role === 'entry') || (stepEvents[0].role === 'origin' ? stepEvents[0] : null)
        || stepEvents.find(s => s.role !== 'origin') || stepEvents[0];
      const way = { tid: wayStep.tid, name: wayStep.name || entryName(wayStep.tid) || lensShort(wayStep.ev) };
      const cited = stepEvents.map(s => s.tid);
      const onPath = unique(stepEvents.flatMap(s => s.ev.techniques.filter(t => t.attributed).map(t => t.id)));
      const subj = subjectOf(cited.some(aid => profile.used.has(aid)) ? cited : onPath);
      const vb = (one, many) => (subj.plural ? many : one);
      const tellOf = x => tell(x, subj.list, subj.recorded);
      let narrative;
      if (stepEvents.length === 1) {
        narrative = `${subj.name} ${vb('reaches', 'reach')} ${stepEvents[0].label} directly — ${tellOf(stepEvents[0])}.`;
      } else {
        const [head, ...rest] = stepEvents;
        const tail = rest.pop();
        narrative = (head.role === 'origin' ? `${subj.name} ${vb('starts', 'start')} from ${head.label} — ${tellOf(head)}. `
          : `${subj.name} ${vb('gets', 'get')} in at ${head.label} — ${tellOf(head)}. `)
          + (rest.length ? `From there ${vb('it reaches', 'they reach')} ${rest.map(x => `${x.label}${x.role === 'transit' ? ` (it ${TRANSIT_NOTE})` : ''} — ${tellOf(x)}`).join('; then ')}. ` : '')
          + `${vb('It ends', 'They end')} at ${tail.label} — ${tellOf(tail)}.`;
      }
      const pathIds = unique(stepEvents.flatMap(s => [s.tid, ...s.ev.techniques.map(t => t.id)]));
      const examples = [campaignNote(subj.list, pathIds),
        onPath.length ? `ATT&CK techniques recorded for the profile on this path: ${onPath.slice(0, 8).join(', ')}.` : '',
        !onPath.length ? 'Path built from STRIDE-LM-derived techniques; not observed for the profile in MITRE ATT&CK.' : '']
        .filter(Boolean).join(' ');
      // 'Government Data theft', not 'Government Data data theft'
      const goal = (c.walk[c.walk.length - 1] || {}).goal || 'compromise';
      const where = shortLabel(labelOf(last));
      const what = goal === 'data theft' && /\bdata$/i.test(where) ? 'theft' : goal;
      // a way in MITRE doesn't record for the actors named (or a path with nothing recorded) is extrapolated, as in a
      // hand-built register
      const extrapolated = profile.actors.length > 0 && (!subj.recorded || !usersOf(way.tid, subj.list).length);
      const walk = c.walk.map((w, k) => walkRecord(w, evBySn.get(w.sn), labelOf, k === 0 && w.role === 'origin' && !!(pt && pt.network)));
      return {
        id: String(i + 1), ai: false,
        title: `${way.name} to ${where} ${what}${extrapolated ? ' (extrapolated)' : ''}`,
        entry: entryText(model, pt, c.path),
        // the threat actor is whom the narrative names
        actor: !profile.actors.length ? wayStep.ev.actor
          : `${subj.list.map(a => `${a.name} (${a.attackId})`).join(', ')}${extrapolated ? ' — extrapolated' : ''}`,
        steps: c.path.map(id => stepEvents.find(s => s.id === id).ev.dfd),
        path: c.path.slice(),
        narrative: sentence(narrative), examples, layers: null,
        // step by step, as the narrative tells it (for the Cyber Simulation's replay)
        walk,
        origin: originOf(pt),
        crownJewel: last,
        likelihood: AS.likelihood(walk, labelOf),
        coverage: !!c.coverage,
      };
    });
    surfaceCoverage(surface, sequences, picked.uncovered);
    return { sequences, surface };
  }

  /** The AI attack sequences that this architecture's AI elements make possible. */
  function aiSequences({ model, facts, locations, aiEvents, elById, casesOf }) {
    const locs = locations.filter(l => l.ai);
    const at = key => locs.filter(l => aiEvents.some(ev => ev.element === l.element && ev.aiThreat === key));
    const one = key => at(key)[0] || null;
    const patterns = [
      { title: 'Indirect prompt injection to agentic data exfiltration',
        roles: [['rag-poisoning'], ['indirect-injection', 'agent-abuse'], ['model-extraction', 'ai-dos'], ['ai-api-c2']], need: 2,
        entry: e => `${e} — attacker-controlled content retrieved into the application's context`,
        actor: 'Indirect-injection adversary (content author); no platform credentials required',
        narrative: 'The adversary plants instructions in content the retrieval pipeline indexes. A user query pulls the poisoned content into the model context; the injected instructions hijack the application or agent, which invokes tools and sends data out through an external AI service.' },
      { title: 'Data and model poisoning to backdoored decision support',
        roles: [['data-poisoning'], ['model-backdoor'], ['poisoned-model'], ['model-extraction', 'ai-dos'], ['direct-injection']], need: 2,
        entry: e => `${e} — poisoned training data or a compromised training step`,
        actor: 'Malicious insider or AI supply-chain adversary',
        narrative: 'Crafted samples or a manipulated training step plant a backdoor in the model. The backdoored version passes evaluation, is registered and promoted, and is then served to the applications whose decisions it quietly steers.' },
      { title: 'AI supply-chain compromise to production',
        roles: [['unsafe-artefact', 'supply-chain', 'poisoned-tool'], ['poisoned-model'], ['model-extraction', 'ai-dos']], need: 2,
        entry: e => `${e} — a poisoned model, package or agent tool from a supplier`,
        actor: 'AI supply-chain adversary',
        narrative: 'A poisoned model, package or agent tool enters through development or the MLOps pipeline, is promoted with the pipeline’s own trust, and runs in production with access to the data and tools of the serving platform.' },
      { title: 'Model extraction and training-data inference via the API',
        roles: [['direct-injection'], ['model-extraction', 'model-inversion']], need: 1,
        entry: e => `${e} — the inference API, with legitimate or stolen access`,
        actor: 'Model-extraction adversary (API consumer)',
        narrative: 'With legitimate or stolen API access, the adversary queries the model systematically to reconstruct it, infer whether given records were in its training data and recover its system prompts.' },
    ];
    const out = [];
    for (const p of patterns) {
      const steps = [], keys = [];   // each role's location, and the threat that puts it there
      for (const roles of p.roles) {
        const key = roles.find(k => one(k));
        const loc = key ? one(key) : null;
        if (loc && !steps.includes(loc)) { steps.push(loc); keys.push(key); }
      }
      if (steps.length < p.need || (p.need === 1 && !steps.some(s => s === one('model-extraction') || s === one('model-inversion')))) continue;
      // two real-world examples from the threats on the path, each once
      const examples = unique(steps.flatMap((s, i) => casesOf.get(keys[i] + ' ' + s.element) || [])).slice(0, 2);
      // the MAESTRO layers the path crosses, in path order: those of the threat that puts each step on it
      const layers = unique(steps.flatMap((s, i) => {
        const ev = aiEvents.find(x => x.element === s.element && x.aiThreat === keys[i]);
        return ev ? ev.maestro.split('/') : [];
      }));
      out.push({
        id: 'AI-' + (out.length + 1), ai: true, title: p.title,
        entry: p.entry(elById.get(steps[0].element).label), actor: p.actor,
        steps: steps.map(s => s.dfd), path: steps.map(s => s.element),
        narrative: p.narrative,
        examples: examples.join('; '),
        layers: layers.join(' → '),
        // step by step (for the Cyber Simulation's replay): the element, and the first technique and the title of the AI
        // threat event that puts it on the path
        walk: steps.map((s, k) => {
          const ev = aiEvents.find(x => x.element === s.element && x.aiThreat === keys[k]);
          return { element: s.element, technique: ev && ev.techniques.length ? ev.techniques[0].id : null, title: ev ? ev.title : '',
            kind: k === 0 ? 'entry' : k === steps.length - 1 ? 'objective' : 'action', pivotTo: null };
        }),
      });
    }
    return out;
  }

  // ---------------------------------------------------------------- Claude enrichment

  /**
   * What Claude needs to write richer, actor-specific text (no IDs it could change): the draft register, the profile's
   * MITRE-recorded software and campaigns (the only ones it may name), and each event's flows, so a sequence follows
   * the way the diagram connects the element (shared decision I7).
   */
  function enrichmentRequest(result) {
    const elById = new Map(result.model.elements.map(e => [e.id, e]));
    const zoneById = new Map(result.model.zones.map(z => [z.id, z]));
    const zone = id => (zoneById.has(id) ? zoneById.get(id).label : 'Outside defined zones');
    // dir 'in': from the peer to the element; 'out': from the element to the peer (a two-way flow is both)
    const flowsOf = new Map(result.model.elements.map(e => [e.id, []]));
    const side = (fl, at, peer, dir) => {
      const p = elById.get(peer);
      if (p && flowsOf.has(at)) flowsOf.get(at).push({ dir, peer: p.label, label: fl.label || '', zone: zone(p.zone) });
    };
    for (const fl of result.model.flows) {
      side(fl, fl.source, fl.target, 'out');
      side(fl, fl.target, fl.source, 'in');
      if (fl.bidirectional) { side(fl, fl.source, fl.target, 'in'); side(fl, fl.target, fl.source, 'out'); }
    }
    const named = list => (Array.isArray(list) ? list : []).map(x => ({ id: String(x.id), name: String(x.name || '') }));
    return {
      system: result.system,
      profile: result.profile.label,
      lenses: result.lenses.map(l => ({ id: l.id, name: l.name, evidence: l.evidence })),
      software: named(result.profile.software),
      campaigns: named(result.profile.campaigns),
      events: result.events.map(ev => {
        const e = elById.get(ev.element);
        return {
          sn: ev.sn, ai: ev.ai, element: e.label, type: e.type, zone: zone(e.zone),
          context: e.context, category: ev.stride, lens: ev.threat, actor: ev.actor,
          techniques: ev.techniques.map(t => `${t.id} ${t.name}${t.attributed ? ' (attributed to the profile)' : ''}`),
          title: ev.title, sequence: ev.sequence, event: ev.event,
          flows: flowsOf.get(ev.element) || [],
        };
      }),
      sequences: result.sequences.map(s => ({ id: s.id, title: s.title, entry: s.entry, actor: s.actor,
        path: s.path.map(id => elById.get(id).label), narrative: s.narrative })),
    };
  }

  /** Claude's text as it will be stored: compatibility forms folded (full-width digits), invisible characters gone. */
  const cleanText = s => String(s).normalize('NFKC').replace(/\p{Cc}/gu, ' ').replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, '');
  // Letters from other scripts (and small capitals) that look like Latin ones: 'Т1059' with a Cyrillic Т reads
  // as T1059, 'evіl.com' with a Cyrillic і as evil.com.
  const FOLD = {};
  for (const [to, from] of Object.entries({
    A: 'ΑАᎪꓮᴀ', B: 'ΒВᏴꓐʙ', C: 'ϹСᏟꓚᴄ', D: 'ᎠꓓԀᴅ', E: 'ΕЕᎬꓰᴇ', G: 'ᏀԌꓖɢ', H: 'ΗНᎻꓧʜ', I: 'ΙІӀꓲɪ', J: 'ЈᎫꓙᴊ',
    K: 'ΚКᏦꓗᴋ', L: 'ᏞꓡⳐʟ', M: 'ΜМᎷꓟᴍ', N: 'Νꓠɴ', O: 'ΟОՕꓳᴏ', P: 'ΡРᏢꓑᴘ', R: 'Ꮢꓣʀ', S: 'ЅᏚꓢꜱ', T: 'ΤТᎢꓔⲦᴛ',
    U: 'ꓴᴜ', V: 'Ꮩꓦᴠ', W: 'Ꮃꓪᴡ', X: 'ΧХꓫ', Y: 'ΥҮꓬʏ', Z: 'ΖᏃꓜᴢ',
    a: 'аɑα', c: 'сϲ', d: 'ԁ', e: 'еҽ', g: 'ɡց', h: 'һ', i: 'іιɩ', j: 'ј', k: 'κ', l: 'ӏ', m: 'м', o: 'оοօ',
    p: 'рρ', q: 'ԛ', s: 'ѕ', t: 'тτ', u: 'υս', v: 'νѵ', w: 'ԝ', x: 'хχ', y: 'уγ',
  })) for (const ch of from) FOLD[ch] = to;
  const FOLDABLE = new RegExp(`[${Object.keys(FOLD).join('')}]`, 'gu');
  /**
   * A text as its reader sees it, for the checks only: accents, other combining marks and invisible characters
   * gone, look-alike letters folded to Latin, and O / l between digits read as 0 / 1 ('T1O59').
   */
  const shown = s => s.normalize('NFKD').replace(/[\p{M}\p{Default_Ignorable_Code_Point}]/gu, '').replace(FOLDABLE, ch => FOLD[ch])
    .replace(/[Oo](?=\d)|(?<=\d)[Oo]/g, '0').replace(/[Il|](?=\d)|(?<=\d)[Il|]/g, '1').normalize('NFKC');
  // Every identifier shape Claude could write: ATT&CK techniques, tactics, mitigations, groups, software,
  // campaigns, data sources, detection strategies and analytics; ATLAS techniques, mitigations and case studies;
  // CVEs. With blanks, dashes or underscores inside ('T 1059', 'T‑1059', 'T 1 0 5 9', 'AML . T0051'), a slash or a dot
  // after the letter ('T/1059', 'T.1059'), wrapped in markdown ('_T1059_') or glued to a word ('viaT1059',
  // 'throughCVE-2024-3400'); but a possessive or a contraction before a year isn't one ('the vendor's 2024 advisory').
  // Numbers follow MITRE's: groups G0001-G1999, software S0001-S1999 and S9001- (ATT&CK v20), campaigns C0001-C0999,
  // so a 'Catalyst C9300' switch or an 'S3000' array is a product. Every family is read in any case when the digits
  // follow at once or after a dash or underscore ('ds0017', 'Ta-0001'); after a blank, tactics, data sources, detection
  // strategies and analytics only in capitals ('an 8443 port' is no analytic).
  const SEP = String.raw`[\s\p{Pd}_·⠀]{0,3}`;
  const TIGHT = String.raw`[\p{Pd}_·⠀]{0,3}`;   // no blank
  const DIGITS = String.raw`(?:[\s\p{Pd}_·⠀]?\d){3}(?:${SEP}\.${SEP}\d{3})?(?!\d)`;   // after the first digit
  // which families may be in lower case: the one-letter ones (T, M, G, S, C), the longer ones (TA, DS, DET, AN)
  const family = (sep, single, longer) => {
    const c = (l, any) => (any ? [...l].map(x => `[${x}${x.toLowerCase()}]`).join('') : l);
    return `(?:(?:${['TA', 'DS', 'DET', 'AN'].map(l => c(l, longer)).join('|')}|${c('T', single)}|${c('M', single)})${sep}\\d`
      + `|${c('G', single)}${sep}[01]|${c('S', single)}${sep}[019]|${c('C', single)}${sep}0)${DIGITS}`;
  };
  const START = String.raw`(?<![\p{L}\p{N}])`;   // '(T1059)' and '_T1059_' start an identifier; 'XT1059' doesn't
  const ID_SHAPES = new RegExp(String.raw`[Aa][Mm][Ll]${SEP}\.${SEP}(?:[Tt]|[Mm]|[Cc][Ss])${SEP}\d{4}(?:${SEP}\.${SEP}\d{3})?(?!\d)`
    + String.raw`|[Cc][Vv][Ee]${SEP}\d{4}${SEP}\d{4,7}(?!\d)`
    + `|${START}${family(TIGHT, true, true)}|(?<=\\p{Ll})${family('', false, false)}`
    + `|(?<!\\p{L}['’ʼ])${START}${family(SEP, true, false)}|${START}${family('[./]', false, false)}`, 'gu');
  const normId = id => id.toUpperCase().replace(/[^A-Z0-9.]/g, '').replace(/^(AML\.)?([A-Z]+)\.(?=\d)/, '$1$2');
  const idsIn = text => (shown(cleanText(text || '')).match(ID_SHAPES) || []).map(normId);
  // an ID-like token (one to three letters before four digits) with a letter that is still not Latin after
  // folding: a look-alike the fold doesn't know ('Ƭ1059')
  const LOOKALIKE = new RegExp(String.raw`(?<![\p{L}\p{N}])(?=\p{L}{0,2}(?![A-Za-z])\p{L})\p{L}{1,3}(?:\.\p{L}{1,2})?${SEP}\d{4}`, 'u');
  // Links and addresses: nothing in a register sends its reader anywhere. A dotted name is a host when it ends in a
  // top-level domain: a country code (but not .py, .sh, .md, .rs, .so, .tf or .id, which name files and fields far
  // more often) or a generic one in common use. Code ('pickle.load', 'user.id'), files ('setup.py') and products
  // ('Node.js', 'ASP.NET') look like hosts but aren't addresses.
  const TLDS = new Set(('ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo bq br bs bt '
    + 'bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo '
    + 'fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu ie il im in io iq ir is it je jm jo jp ke '
    + 'kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw '
    + 'mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw qa re ro ru rw sa sb sc sd se '
    + 'sg si sk sl sm sn sr ss st su sv sx sy sz tc td tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg '
    + 'vi vn vu wf ws ye yt za zm zw '
    + 'com net org info biz pro mobi int gov edu mil aero arpa asia cat coop jobs museum post tel travel xxx onion example '
    + 'test invalid local localdomain internal corp lan intranet xyz top online site shop store club vip icu fun live link '
    + 'click page website blog news app dev tech cloud space digital agency services solutions support systems software '
    + 'center company group global world today life work works one plus zone team help wiki guide fyi codes download review '
    + 'trade ltd llc inc bar rest buzz monster cyou sbs cfd bond quest uno ninja rocks cool guru expert win bid loan loans '
    + 'men racing party science accountant cricket faith webcam gdn kim country best cam ink press pics mom beauty hair skin '
    + 'makeup autos homes boats yachts lol wtf fail sucks art design studio media social events video games bet casino '
    + 'academy institute foundation community education university school finance bank money credit insurance legal law '
    + 'health care energy city market business ventures partners management consulting marketing technology engineering '
    + 'computer hosting domains tips kiwi tokyo nyc london paris berlin moscow amsterdam africa lat').split(' '));
  const PRODUCT = /^(?:asp|vb|ado|ml|ext|system|microsoft|[cfj]#)\.net$|^(?:socket|draw)\.io$|^diagrams\.net$/i;
  // what ends a file name rather than a host ('docker-compose.yml', 'app.py:12')
  const FILE_TYPE = /^(?:txt|log|md|json|ya?ml|xml|html?|css|[cm]?js|jsx|tsx?|py[cw]?|ipynb|sh|bash|zsh|ps1|psm1|psd1|bat|cmd|vbs|hta|exe|dll|sys|msi|jar|war|apk|dmg|pkg|deb|rpm|iso|img|vmdk|vhdx?|ova|ovf|qcow2|bin|dat|db|sqlite|sql|bak|tmp|cfg|conf|config|ini|toml|env|properties|lock|pem|crt|cer|der|key|pfx|p12|jks|csr|pub|gpg|asc|sig|zip|gz|tgz|tar|bz2|xz|7z|rar|cab|zst|pdf|docx?|xlsx?|xlsm|pptx?|csv|tsv|rtf|png|jpe?g|gif|svg|bmp|ico|tiff?|webp|mp[34]|mov|avi|wav|eml|msg|pst|evtx|pcap|pcapng|har|onnx|pth?|pkl|pickle|joblib|h5|ckpt|safetensors|gguf|tflite|pb|npz|npy|parquet|c|h|cpp|hpp|cc|cs|java|go|rb|rs|php|aspx?|jsp|pl|pm|lua|r|swift|kt|scala|tf|tfvars|hcl|drawio|vsdx|so|dylib|ko|efi|rom|elf)$/i;
  const HOST = /^((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+)([a-z]{2,24})\.?(:\d{1,5})?(?:[/?#]\S*)?$/i;
  const IDN_HOST = /^(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]*[\p{L}\p{N}])?\.)+(\p{L}{2,24})\.?(?:[/?#]\S*)?$/u;
  const FETCHED = /^[a-z0-9.-]+\.[a-z]{2,24}(?::\d{1,5})?\/\S*\.(?:exe|dll|msi|ps1|bat|cmd|scr|hta|vbs|jar|apk|dmg|iso|pkg|deb|rpm|bin|zip|rar|7z|sh|py|js)$/i;
  const IPV6 = /^\[?((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4})(?:%[\w.-]+)?\]?(?::\d{1,5})?(?:[/?#]\S*)?$/i;
  /** Whether one token names a host: a known top-level domain, or any name with a hyphenated label or a port. */
  function isHost(tok) {
    if (/(?:^|\.)xn--[a-z0-9]/i.test(tok) && /^[a-z0-9-]+(?:\.[a-z0-9-]+)+\.?(?:[:/?#]\S*)?$/i.test(tok)) return true;   // punycode
    const idn = IDN_HOST.exec(tok);
    if (idn && /[^\x00-\x7f]/.test(idn[1])) return true;   // a name in another script ('пример.рф')
    const m = HOST.exec(tok);
    if (!m || !/[a-z]/i.test(m[1]) || PRODUCT.test(tok.split(/[/?#:]/)[0])) return false;   // ('5.0.GA' is a version)
    return TLDS.has(m[2].toLowerCase()) || (!FILE_TYPE.test(m[2]) && (m[1].includes('-') || !!m[3]));
  }
  /** Whether one token is an IPv6 address: compressed ('fe80::1%eth0', '[2001:db8::1]:8443') or all eight groups. */
  function isIPv6(tok) {
    if (tok.includes('::') && /^[0-9a-f:.]+$/i.test(tok) && /[0-9a-f]:|:[0-9a-f]/i.test(tok)) return true;   // '::ffff:192.0.2.1'
    const m = IPV6.exec(tok);
    return !!m && (m[1].includes('::') ? /[0-9a-f]/i.test(m[1]) : m[1].split(':').length === 8);
  }
  /** Whether one token, without the punctuation around it, is a URL, e-mail address, host or IP address. */
  function isAddress(raw) {
    const tok = raw.replace(/^[("'‘“<[{]+/, '').replace(/[)"'’”>\]},.;:!?]+$/, '');
    if (!tok) return false;
    if (/^(?:mailto|javascript|vbscript|tel|sms|callto|magnet):\S|^data:[a-z]+\/[\w.+-]+[;,]|^www\.\S|^h[x*]{2}ps?:/i.test(tok)) return true;
    if (/^[^@]+@[^@]+\.[a-z]{2,}$/i.test(tok)) return true;
    if (/^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?(?:[/?#]\S*)?$/.test(tok) && tok.split(/[.:/?#]/, 4).every(n => Number(n) <= 255)) return true;
    return isIPv6(tok) || isHost(tok) || FETCHED.test(tok);
  }
  // a dot written out, or spaced, before a common top-level domain ('evil dot com', 'evil . com')
  const SPELLED_DOT = /[\p{L}\p{N}](?:\s+dot\s+|\s+\.\s+)(?:com|net|org|info|biz|io|ru|cn|xyz|top|online|site)\b/iu;
  /** Whether a text holds a URL (defanged too), e-mail address, host, IP address, UNC path or phone number. Linear. */
  function hasLink(text) {
    if (/\+\d[\d\s().-]{6,}\d/.test(text)) return true;
    // (an ideographic full stop or a middle dot between Latin letters reads as a dot: 'evil。com', 'evil·com')
    const t = text.replace(/(?<=[a-z0-9])[。｡·‧・∙⋅](?=[a-z0-9])/gi, '.');
    if (SPELLED_DOT.test(t)) return true;
    for (const raw of t.split(/\s+/)) {
      if (/:\/\/|:\\\\|^\\\\\w|^\/\/\w|\[[.:@]\]|\((?:\.|dot|at)\)|\[(?:dot|at)\]|\{(?:\.|dot)\}/i.test(raw)) return true;
      // a scheme with one slash or a backslash ('https:/evil.com/fix.exe', 'https:\evil.com')
      if (/(?:^|[^a-z])(?:https?|ftps?|sftp|file|smb|wss?|ssh|ldaps?):[/\\]/i.test(raw)) return true;
      if (isAddress(raw)) return true;
      // Markdown, quotes, brackets, dashes, arrows and possessives glued to an address aren't part of it ('**evil.com**',
      // '`ops@evil.com`', 'mirror—evil.com—today', 'evil.com’s', '_evil.com_'), nor is a word before a ':' or '/'
      // ('via:evil.com/fix.exe'): each piece is tested, and again from each ':' or '/' where a dotted name starts
      // (the first twelve; past them the dotted name alone, so a long token stays linear).
      for (const part of raw.replace(/[^\p{L}\p{N}.@:/_-]+/gu, ' ').split(' ')) {
        const piece = part.replace(/^_+|_+$/g, '');
        if (!piece) continue;
        if (piece !== raw && isAddress(piece)) return true;
        let tried = 0;
        const at = /[:/]/g, head = /[^:/]*/y;
        for (let m = at.exec(piece); m; m = at.exec(piece)) {
          head.lastIndex = m.index + 1;
          const name = head.exec(piece)[0];
          if (!/[.@]/.test(name)) continue;
          if (tried++ < 12 ? isAddress(piece.slice(m.index + 1)) : isAddress(name)) return true;
        }
      }
    }
    return false;
  }
  const clip = (s, n) => String(s || '').replace(/\s+/g, ' ').trim().slice(0, n).replace(/[\uD800-\uDBFF]$/, '').trim();
  /**
   * One field of Claude's text, cleaned and clipped, or null when it can't be used: not a string, without a
   * letter, a link or address, a look-alike ID, or an identifier that `own` (what the event already carries)
   * doesn't hold. The checks read the text as it will be stored and shown.
   */
  function vetted(text, own, max) {
    if (typeof text !== 'string') return null;
    const t = clip(cleanText(text), max);
    if (!/\p{L}/u.test(t)) return null;
    const seen = shown(t);
    if (hasLink(seen) || LOOKALIKE.test(seen)) return null;
    // an identifier is written plainly: one that appears only once marks and look-alikes are read is disguised
    const ids = seen.match(ID_SHAPES) || [];
    if (ids.length !== (t.match(ID_SHAPES) || []).length) return null;
    return ids.every(id => own.has(normId(id))) ? t : null;
  }
  // an AI event's note, as the engine writes it; any imitation in Claude's text (another dash, unclosed) goes
  const AI_SUFFIX = /\[AI extension —[^\]]*\]/;
  const AI_NOTE_LIKE = /\[\s*AI extension\b[^\]]*(?:\]|$)/gi;

  /**
   * Merge Claude's text into the result. Only event titles, sequences and texts, and sequence titles and
   * narratives, change; technique IDs, mitigations, detections and severities never come from Claude. A field
   * is used only when every MITRE or CVE identifier in it is one the event already carries (its techniques,
   * mitigations, the case studies and IDs of its offline text), one of the profile's actors, or software or a campaign
   * the request listed for the profile, and it has no link or address; otherwise it keeps the offline text. An AI
   * event keeps its '[AI extension — …]' note.
   */
  function applyEnrichment(result, reply) {
    let changed = 0, refused = 0, offWalk = 0;
    // the profile's actors, and the software and campaigns the request listed for it (I7)
    const actors = [...(result.profile.actors || []).map(a => a.attackId),
      ...[...(result.profile.software || []), ...(result.profile.campaigns || [])].map(x => x && x.id)]
      .map(id => normId(String(id || ''))).filter(Boolean);
    const carried = ev => new Set([...actors, ...ev.techniques.map(t => normId(t.id)),
      ...(ev.mitigations || []).flatMap(m => (m.items || []).map(x => normId(x.id))),
      ...[ev.title, ev.event, ev.mitigationNote, ev.detectionNote, ev.actor, ...(ev.sequence || [])].flatMap(idsIn)]);
    const take = (obj, key, value) => {
      if (value === null) { refused++; return; }
      if (JSON.stringify(obj[key]) !== JSON.stringify(value)) { obj[key] = value; changed++; }
    };
    const bySn = new Map(result.events.map(ev => [ev.sn, ev]));
    const seen = new Set();   // an event or sequence answered twice counts once, as first answered
    for (const r of (reply && Array.isArray(reply.events) ? reply.events : [])) {
      const ev = r && bySn.get(Number(r.sn));
      if (!ev || seen.has(ev)) continue;
      seen.add(ev);
      const own = carried(ev);
      if (r.title !== undefined) take(ev, 'title', vetted(r.title, own, 40));
      if (r.sequence !== undefined) {
        const steps = Array.isArray(r.sequence) && r.sequence.length >= 2 && r.sequence.length <= 6
          ? r.sequence.map(x => vetted(x, own, 240)) : [null];
        take(ev, 'sequence', steps.every(x => x !== null) ? steps : null);
      }
      if (r.event !== undefined) {
        // an AI event's note (its MAESTRO layers and real-world examples) is the engine's, whatever Claude wrote
        const note = ev.ai ? (ev.event.match(AI_SUFFIX) || [''])[0] : '';
        const body = typeof r.event === 'string' ? cleanText(r.event).replace(AI_NOTE_LIKE, ' ') : r.event;
        const text = vetted(body, own, note ? Math.max(300, 900 - note.length - 2) : 900);
        take(ev, 'event', text === null ? null : note ? `${text}  ${note}` : text);
      }
    }
    const seqById = new Map(result.sequences.map(s => [s.id, s]));
    for (const r of (reply && Array.isArray(reply.sequences) ? reply.sequences : [])) {
      const s = r && seqById.get(String(r.id));
      if (!s || seen.has(s)) continue;
      seen.add(s);
      const own = new Set([...actors, ...idsIn(s.narrative), ...idsIn(s.examples), ...idsIn(s.actor),
        ...result.events.filter(ev => s.path.includes(ev.element) && ev.ai === s.ai).flatMap(ev => [...carried(ev)])]);
      if (r.title !== undefined) take(s, 'title', vetted(r.title, own, 90));
      if (r.narrative !== undefined) {
        let text = vetted(r.narrative, own, 1200);
        // the narrative must tell the steps as the sequence's walk replays them (the Cyber Simulation's sequence mode):
        // when it cites techniques at all, its cites, in order, are the walk's (one per step) — otherwise it keeps the
        // engine's narrative (step 14). A narrative that cites none (e.g. an AI sequence's) contradicts no step.
        if (text !== null && text !== undefined && Array.isArray(s.walk)) {
          const want = s.walk.map(w => w.technique).filter(Boolean).map(normId);
          const got = idsIn(text).filter(isTechId);
          if (got.length && (want.length !== got.length || want.some((id, k) => id !== got[k]))) { text = undefined; offWalk++; }
        }
        if (text !== undefined) take(s, 'narrative', text);
      }
    }
    for (const l of result.locations) {
      l.titles = unique(l.events.map(sn => bySn.get(sn).title));
    }
    if (refused) {
      result.warnings.push(`${refused} of Claude’s text field${refused === 1 ? '' : 's'} ${refused === 1 ? 'was' : 'were'} not used (blank, a link or address, or an identifier the event doesn’t carry): ${refused === 1 ? 'it keeps' : 'they keep'} the offline engine’s text.`);
    }
    if (offWalk) {
      result.warnings.push(`${offWalk} of Claude’s attack-sequence narrative${offWalk === 1 ? '' : 's'} ${offWalk === 1 ? 'was' : 'were'} not used: ${offWalk === 1 ? 'it doesn’t' : 'they don’t'} cite the steps’ techniques in the path’s order, so ${offWalk === 1 ? 'it keeps' : 'they keep'} the offline engine’s narrative.`);
    }
    if (changed) result.method = Object.assign({}, result.method, { enrichment: 'claude' });
    return changed;
  }

  // ---------------------------------------------------------------- Claude's review

  const SEVERITIES = ['High', 'Medium', 'Low'];
  const REVIEW_CATALOGUE = 1200;   // the most techniques the catalogue sent for review holds (the server's limit)
  const isAtlasId = id => /^AML\./.test(id);
  const indexes = new WeakMap();
  const indexFor = models => {
    if (!models || typeof models !== 'object') return new Map();
    if (!indexes.has(models)) indexes.set(models, techniqueIndex(models));
    return indexes.get(models);
  };

  /**
   * The techniques Claude may propose for this result (IDs and names from the local MITRE data), most relevant
   * first: those the rows cite, the STRIDE-LM candidates for the element types and categories in the model, the
   * profile's, then ATT&CK techniques (not sub-techniques) whose tactics serve a category that applies to an element
   * and whose platforms suit it; and, when there are AI elements, ATLAS's. Revoked and deprecated ones are left out.
   */
  function reviewCatalogue(result, models) {
    const index = indexFor(models);
    const facts = result.elementFacts || {};
    const elements = result.model.elements;
    const rank = new Map();
    const put = (aid, r) => {
      const entry = index.get(aid);
      if (!entry || (entry.obj.active === false && r > 0) || (rank.has(aid) && rank.get(aid) <= r)) return;
      rank.set(aid, r);
    };
    for (const ev of result.events) for (const t of ev.techniques) put(t.id, 0);
    const kinds = unique(elements.map(e => e.type));
    for (const code of CODES) for (const k of kinds) if (APPLICABLE[k].has(code)) for (const aid of CANDIDATES[code][k] || []) put(aid, 1);
    if (elements.some(e => (facts[e.id] || {}).cloud)) for (const code of CODES) for (const aid of CLOUD_CANDIDATES[code]) put(aid, 1);
    for (const aid of [...GUARD_CANDIDATES, 'T1199']) put(aid, 1);
    const suits = (entry, f) => {
      const ps = (entry.obj.platforms || []).filter(p => p !== 'PRE' && p !== 'None');
      return !ps.length || !f.platforms || !f.platforms.length || ps.some(p => f.platforms.includes(p));
    };
    const domainFits = (entry, f) => entry.model.domain === 'enterprise-attack' || (/ics/.test(entry.model.domain) && f.ot);
    for (const aid of (result.profile && result.profile.used) || []) {
      const entry = index.get(aid);
      if (entry && (isAtlasId(aid) || elements.some(e => domainFits(entry, facts[e.id] || {}) && suits(entry, facts[e.id] || {})))) put(aid, 2);
    }
    for (const [aid, entry] of index) {
      if (aid.includes('.') || isAtlasId(aid)) continue;
      const tactics = entry.obj.tactics || [];
      if (elements.some(e => {
        const f = facts[e.id] || {};
        return domainFits(entry, f) && suits(entry, f) && CODES.some(c => APPLICABLE[e.type].has(c) && tactics.some(t => CATEGORY_TACTICS[c].includes(t)));
      })) put(aid, 3);
    }
    if (elements.some(e => e.ai === true)) for (const [aid, entry] of index) if (entry.model.domain === 'atlas') put(aid, 2);
    return [...rank].sort((a, b) => a[1] - b[1] || byAttackId(a[0], b[0])).slice(0, REVIEW_CATALOGUE)
      .map(([aid]) => aid).sort(byAttackId)
      .map(aid => ({ id: aid, name: index.get(aid).obj.name, tactics: index.get(aid).tactics.join(', ') }));
  }

  /**
   * What Claude needs to review the threat model (shared decision 5): the system, the STP, every element with its
   * context, zone and crown-jewel flag, the flows, every row, the omitted cells with why, and the catalogue of
   * techniques it may propose. Elements and rows are referred to by id and S/n.
   */
  function reviewRequest(result, models) {
    const zoneById = new Map(result.model.zones.map(z => [z.id, z]));
    const ctxOf = e => Object.fromEntries(['purpose', 'sensitivity', 'auth', 'trust'].map(k => [k, String((e.context || {})[k] || '')]));
    return {
      system: result.system,
      stp: Array.isArray(result.stp) ? result.stp : [],
      lenses: result.lenses.map(l => ({ id: l.id, name: l.name, actor: l.actor || '',
        emphasises: (l.emphasises || []).map(c => (CAT[c] ? `${CAT[c].name} (${c})` : c)).join(', ') })),
      elements: result.model.elements.map(e => ({ id: e.id, label: e.label, type: e.type,
        zone: e.zone && zoneById.has(e.zone) ? zoneById.get(e.zone).label : 'Outside defined zones',
        crownJewel: e.crownJewel === true, ai: e.ai === true, context: ctxOf(e) })),
      flows: result.model.flows.map(f => ({ source: f.source, target: f.target, label: f.label || '', bidirectional: !!f.bidirectional })),
      rows: result.events.map(ev => ({ sn: ev.sn, ai: !!ev.ai, element: ev.element, category: ev.code, lens: ev.lens,
        severity: ev.severity, techniques: ev.techniques.map(t => t.id), title: ev.title, event: ev.event })),
      omitted: (result.omitted || []).map(o => ({ element: o.element, category: o.code, reason: o.reason, why: o.why })),
      catalogue: reviewCatalogue(result, models),
    };
  }

  /**
   * Claude's review answer as the analyst may see it: each proposal and note checked against this result, the
   * catalogue that was sent and the local MITRE data. A technique ID that isn't in both is dropped (never shown); a
   * proposal left with no technique it needs, or whose text holds a link or an ID it doesn't cite, is set aside.
   * Returns { proposals, notes, setAside: [{ id, why }], droppedIds }.
   */
  function vetReview(result, reply, { models, catalogue }) {
    const index = indexFor(models);
    const allowed = new Set((catalogue || []).map(t => (typeof t === 'string' ? t : t && t.id)).filter(Boolean));
    const bySn = new Map(result.events.map(ev => [ev.sn, ev]));
    const elById = new Map(result.model.elements.map(e => [e.id, e]));
    const lenses = new Set(result.lenses.map(l => l.id));
    const actors = (result.profile.actors || []).map(a => normId(String(a.attackId || '')));
    // what a reason or note may cite: the catalogue's techniques and those the register cites, all in the local data
    const citable = new Set([...actors, ...[...allowed].filter(aid => index.has(aid)),
      ...result.events.flatMap(ev => ev.techniques.map(t => t.id))].map(normId));
    let droppedIds = 0;
    const setAside = [];
    const ids = (list, ai) => {
      const out = [];
      for (const raw of Array.isArray(list) ? list : []) {
        const aid = typeof raw === 'string' ? raw.trim() : '';
        const entry = index.get(aid);
        if (!allowed.has(aid) || !entry || isAtlasId(aid) !== ai || (entry.model.domain === 'atlas') !== ai) { droppedIds++; continue; }
        if (!out.includes(aid)) out.push(aid);
      }
      return out.slice(0, 5);
    };
    const proposals = [], seen = new Set();
    for (const p of reply && Array.isArray(reply.proposals) ? reply.proposals : []) {
      if (!p || typeof p !== 'object') continue;
      const id = typeof p.id === 'string' && p.id ? p.id.slice(0, 20) : `p${proposals.length + setAside.length + 1}`;
      const aside = why => setAside.push({ id, action: String(p.action || ''), why });
      const reason = vetted(p.reason, citable, 600);
      if (reason === null) { aside('its reason holds a link or address, or an identifier the local MITRE data doesn’t have'); continue; }
      if (p.action === 'add') {
        const e = elById.get(p.element);
        const code = String(p.category || '');
        if (!e || !CAT[code] || !APPLICABLE[e.type].has(code) || !lenses.has(p.lens) || !SEVERITIES.includes(p.severity)) {
          aside('it names an element, category, lens or severity this threat model doesn’t have');
          continue;
        }
        const techniques = ids(p.techniques, false);
        if (!techniques.length) { aside('none of its techniques is in the catalogue and the local MITRE data'); continue; }
        const own = new Set([...actors, ...techniques.map(normId)]);
        const title = vetted(p.title, own, 40), event = vetted(p.event, own, 900);
        const steps = Array.isArray(p.sequence) && p.sequence.length >= 2 ? p.sequence.slice(0, 6).map(x => vetted(x, own, 240)) : [null];
        if (title === null || event === null || steps.some(x => x === null)) {
          aside('its text holds a link or address, or an identifier its techniques don’t include');
          continue;
        }
        const key = `add ${e.id} ${code} ${p.lens}`;
        if (seen.has(key) || result.events.some(ev => !ev.ai && ev.element === e.id && ev.code === code && ev.lens === p.lens)) {
          aside('the register already has that threat event');
          continue;
        }
        seen.add(key);
        proposals.push({ id, action: 'add', element: e.id, category: code, lens: p.lens, severity: p.severity, techniques, title,
          sequence: steps, event, reason });
        continue;
      }
      const ev = bySn.get(Number(p.sn));
      if (!ev || !['drop', 'rerate', 'techniques'].includes(p.action)) { aside('it names a threat event this register doesn’t have'); continue; }
      const key = `${p.action} ${ev.sn}`;
      if (seen.has(key)) { aside('Claude proposed it twice'); continue; }
      if (p.action === 'drop') proposals.push({ id, action: 'drop', sn: ev.sn, reason });
      else if (p.action === 'rerate') {
        if (!SEVERITIES.includes(p.severity) || p.severity === ev.severity) { aside('its severity isn’t High, Medium or Low, or is the row’s own'); continue; }
        proposals.push({ id, action: 'rerate', sn: ev.sn, severity: p.severity, reason });
      } else {
        const techniques = ids(p.techniques, !!ev.ai);
        if (!techniques.length) { aside('none of its techniques is in the catalogue and the local MITRE data'); continue; }
        if (techniques.slice().sort().join() === ev.techniques.map(t => t.id).sort().join()) { aside('its techniques are the row’s own'); continue; }
        proposals.push({ id, action: 'techniques', sn: ev.sn, techniques, reason });
      }
      seen.add(key);
    }
    const notes = [];
    for (const n of reply && Array.isArray(reply.notes) ? reply.notes : []) {
      if (!n || typeof n !== 'object') continue;
      const id = typeof n.id === 'string' && n.id ? n.id.slice(0, 20) : `n${notes.length + 1}`;
      const note = vetted(n.note, citable, 600);
      if (note === null) { setAside.push({ id, action: 'note', why: 'it holds a link or address, or an identifier the local MITRE data doesn’t have' }); continue; }
      notes.push({ id, element: elById.has(n.element) ? n.element : '', note });
    }
    return { proposals, notes, setAside, droppedIds };
  }

  const bandOf = score => (score >= 6 ? 'High' : score >= 4 ? 'Medium' : 'Low');

  /**
   * The engine's own severity for a row Claude's review would add (the skill's score, StrideLM._severity), kept apart
   * from the severity Claude proposed. The page and the register show both, so an added row never reads a band above
   * the engine's rubric without the reader seeing the engine's view.
   */
  function engineSeverityForAdd(result, p) {
    const f = (result.elementFacts || {})[p.element] || {};
    const lens = (result.lenses || []).find(l => l.id === p.lens) || {};
    const code = p.category;
    const score = (IMPACT[code] || 0) + (f.crownJewel ? 3 : f.sensitive ? 1 : 0) + (f.reachable ? 1 : 0)
      + ((lens.emphasises || []).includes(code) ? 1 : 0) + (code === 'LM' && f.crossesOut ? 1 : 0);
    return { score, severity: bandOf(score) };
  }

  // a technique's ID shape (ATT&CK T#### or ATLAS AML.T####), not a mitigation, group, software, tactic or case study
  const isTechId = id => /^T\d/.test(id) || /^AML\.T/.test(id);
  // the leading actor name of an actor phrase, for the subject of rebuilt text ('UNC3886 (G1006)' -> 'UNC3886')
  const leadName = actor => {
    const lead = String(actor || '').split(/\s+\(|;| — |,\s/)[0].trim();
    return !lead || /^generic\b/i.test(lead) ? 'An external attacker' : lead;
  };

  /**
   * After a review changes a row's techniques (or a drop orphans a technique a surviving sequence narrative cited),
   * the prose can still name a technique the row — or the path — no longer carries, while the Techniques column shows
   * the new one: a self-contradictory row, and the About sheet's guarantee that every technique ID in the text is one
   * the row (or an event on the path) carries would be false. This brings each text field back into agreement: a field
   * that cites only carried techniques is kept (Claude's or the offline engine's); one that cites a technique the row
   * no longer carries is rebuilt from the offline template for the row's current techniques. Only technique IDs are
   * checked (a mitigation, group, software, case-study or CVE ID is left alone), and no ID the row doesn't carry is
   * ever introduced.
   */
  function realign(result, models) {
    const index = indexFor(models);
    const elById = new Map(result.model.elements.map(e => [e.id, e]));
    const zoneById = new Map(result.model.zones.map(z => [z.id, z]));
    const rankSev = { High: 3, Medium: 2, Low: 1 };
    const nameOf = aid => { const e = index.get(aid); return e ? `${e.obj.name} (${aid})` : aid; };
    const zoneOf = e => {
      const z = e.zone && zoneById.has(e.zone) ? zoneById.get(e.zone).label : '';
      return !z ? '' : /\b(zone|layer|plane|environment|tier|network|segment|dmz|internet|cloud)\)?$/i.test(z) ? ` (${z})` : ` (${z} zone)`;
    };
    const orphans = (text, carried) => idsIn(text).some(id => isTechId(id) && !carried.has(id));
    // a rebuilt walk step keeps the step's other fields; on a surface-era walk (it has a category) its category, S/n,
    // observed flag and KEV examples follow the event it now cites (the KEV examples the surface found for that
    // technique at that element, else none)
    const surfaceCves = (result.surface && result.surface.cves) || {};
    const stepOf = (s, k, ev, tid, fields) => {
      const w = Object.assign({}, (s.walk && s.walk[k]) || {}, fields, { technique: tid });
      if (s.walk && s.walk[k] && 'category' in s.walk[k]) {
        Object.assign(w, { category: ev.code, sn: ev.sn, observed: !!(ev.techniques.find(t => t.id === tid) || {}).attributed,
          cves: (surfaceCves[`${w.element}|${tid}`] || []).map(c => Object.assign({}, c)) });
      }
      return w;
    };

    const rebuiltEvent = ev => {
      const e = elById.get(ev.element) || { label: ev.element, type: '' };
      const label = e.label, zone = zoneOf(e), A = leadName(ev.actor), primary = nameOf(ev.techniques[0].id);
      const store = e.type === 'datastore';
      switch (ev.code) {
        case 'S': return `${A} impersonates ${label}${zone} through ${primary}, undermining trust in its identity.`;
        case 'T': return store
          ? `${A} tampers with the data held in ${label}${zone} through ${primary}; what depends on it now runs on tampered ground.`
          : `${A} alters the code, configuration or data of ${label}${zone} through ${primary}; what depends on it now runs on tampered ground.`;
        case 'R': return `${A} covers its tracks on ${label}${zone} through ${primary}, so its actions cannot be attributed afterwards.`;
        case 'I': return `${A} obtains sensitive data from ${label}${zone} through ${primary}.`;
        case 'D': return `${A} makes ${label}${zone} unavailable through ${primary}.`;
        case 'E': return `${A} gains administrative control of ${label}${zone} through ${primary}, removing the authorisation limits that contained the intrusion.`;
        case 'LM': return `${A} pivots from ${label}${zone} toward adjacent systems through ${primary}.`;
        default: return `${A} compromises ${label}${zone} through ${primary}.`;
      }
    };
    const rebuiltSteps = ev => {
      const label = (elById.get(ev.element) || { label: ev.element }).label, primary = nameOf(ev.techniques[0].id);
      const act = { S: 'impersonate it to the elements that trust it', T: 'tamper with its data, code or configuration',
        R: 'erase the traces of the activity', I: 'read and exfiltrate the data', D: 'deny the service',
        E: 'gain administrative rights', LM: 'pivot onward' }[ev.code] || 'carry out the attack';
      return [`Gain the access needed at ${label}`, `${primary} to ${act}`, `Act on ${label} toward the objective`];
    };

    for (const ev of result.events) {
      if (!ev.techniques || !ev.techniques.length) continue;
      const carried = new Set(ev.techniques.map(t => normId(t.id)));
      if (orphans(ev.event, carried)) {
        const note = ev.ai ? (String(ev.event).match(AI_SUFFIX) || [''])[0] : '';
        const body = rebuiltEvent(ev);
        ev.event = note ? `${body}  ${note}` : body;
      }
      if (Array.isArray(ev.sequence) && ev.sequence.some(s => orphans(s, carried))) ev.sequence = rebuiltSteps(ev);
    }

    // attack-sequence narratives: every technique a surviving narrative cites must be carried by an event on its path
    for (const s of result.sequences || []) {
      const onPath = result.events.filter(ev => !!ev.ai === !!s.ai && s.path.includes(ev.element));
      const carried = new Set(onPath.flatMap(ev => ev.techniques.map(t => normId(t.id))));
      const steps = s.path.map(id => ({ label: (elById.get(id) || { label: id }).label,
        ev: onPath.filter(ev => ev.element === id).sort((a, b) => rankSev[b.severity] - rankSev[a.severity])[0] }))
        .filter(x => x.ev && x.ev.techniques.length);
      if (steps.length >= 2) {
        const tellOf = x => `${lcFirst(x.ev.title)} (${x.ev.techniques[0].id})`;
        if (orphans(s.narrative, carried)) {
          const subj = leadName(s.actor);
          const [head, ...rest] = steps;
          const tail = rest.pop();
          s.narrative = sentence(`${subj} gets in at ${head.label} — ${tellOf(head)}. `
            + (rest.length ? `From there it reaches ${rest.map(x => `${x.label} — ${tellOf(x)}`).join('; then ')}. ` : '')
            + `It ends at ${tail.label} — ${tellOf(tail)}.`);
          // the step-by-step walk follows the rebuilt narrative: each step's event and the technique it now cites
          if (Array.isArray(s.walk) && steps.length === s.path.length) {
            s.walk = steps.map((x, k) => stepOf(s, k, x.ev, x.ev.techniques[0].id, { element: s.path[k], title: x.ev.title, pivotTo: null,
              kind: k === 0 ? (s.walk[0] && s.walk[0].kind === 'origin' ? 'origin' : 'entry') : k === steps.length - 1 ? 'objective'
                : s.walk[k] && s.walk[k].kind === 'transit' ? 'transit' : 'action' }));
          }
        }
        if (orphans(s.title, carried)) s.title = `${steps[0].label} to ${steps[steps.length - 1].label}`;
      }
      // a walk step whose technique no event on the path carries any more (the narrative's own test) takes its element's
      // leading event's
      if (Array.isArray(s.walk)) {
        s.walk = s.walk.map(w => {
          if (!w.technique || carried.has(normId(w.technique))) return w;
          const ev = onPath.filter(x => x.element === w.element && x.techniques.length).sort((a, b) => rankSev[b.severity] - rankSev[a.severity])[0];
          return ev ? stepOf(s, s.walk.indexOf(w), ev, ev.techniques[0].id, { title: ev.title,
            kind: w.kind === 'pivot' ? 'action' : w.kind, pivotTo: null }) : w;
        });
      }
      if (orphans(s.examples, carried)) {
        const attributed = unique(onPath.flatMap(ev => ev.techniques.filter(t => t.attributed).map(t => t.id))).sort(byAttackId);
        s.examples = attributed.length
          ? `ATT&CK techniques recorded for the profile on this path: ${attributed.slice(0, 8).join(', ')}.`
          : 'Path built from STRIDE-LM-derived techniques; not observed for the profile in MITRE ATT&CK.';
      }
    }
  }

  /**
   * Keep a reviewed attack sequence on the rebuilt surface (applyReview): true when its path still walks it — the origin
   * still starts sequences, the end is still a crown jewel with a threat event, every hop is still valid, and every step's
   * technique is still carried by a threat event at its element — and then its walk's category, S/n, observed flag, KEV
   * examples and hop flags are refreshed from the reviewed rows. The techniques (and so the narrative) are unchanged.
   * Returns true (kept), false (lost: the path no longer walks the surface), or — when the path still walks it but is no
   * longer the surface's own route for that exposure point and crown jewel (AttackSurface.bestPath / walkOf: another
   * path, or another technique at a step, e.g. a re-rated row of the same category) — the surface's route { origin,
   * crownJewel, path, walk, coverage } to redraw the sequence from, so the Cyber Simulation's route under None (which
   * reads the same surface) still equals the threat-model sequence step for step.
   */
  function refreshWalk(s, surface, events, kev, elById) {
    const AS = global.AttackSurface;
    if (!Array.isArray(s.walk) || s.walk.length !== s.path.length) return false;
    const pt = surface.exposurePoints.find(p => p.id === s.origin.id);
    if (!pt || pt.why) return false;
    if (!surface.crownJewels.some(c => c.target && c.id === s.path[s.path.length - 1])) return false;
    if (pt.step ? s.path[0] !== pt.element : !pt.sources.includes(s.path[0])) return false;
    for (let k = 1; k < s.path.length; k++) if (!AS.hopOk(surface, s.path[k - 1], s.path[k]).ok) return false;
    const last = s.path[s.path.length - 1];
    const best = AS.bestPath(surface, s.origin.id, last);
    const fresh = best && AS.walkOf(surface, s.origin.id, best.path);
    if (!best || !fresh) return false;
    if (best.path.join('>') !== s.path.join('>') || fresh.some((w, k) => w.technique !== s.walk[k].technique)) {
      return { origin: s.origin.id, crownJewel: last, path: best.path.slice(), walk: fresh, coverage: !!s.coverage };
    }
    // the techniques agree with the surface's walk: each step's category, S/n, observed flag, weakness, KEV examples and
    // hop flags are the surface's own (the same records the Cyber Simulation reads)
    const next = s.walk.map((w, k) => {
      const f = fresh[k];
      const x = Object.assign({}, w, { category: f.category, sn: f.sn, observed: !!f.observed, weakness: f.weakness || w.weakness,
        against: !!f.against, hop: f.hop || null, cves: (f.cves || []).map(c => Object.assign({}, c)) });
      if (f.assumedDir) x.assumedDir = true; else delete x.assumedDir;
      return x;
    });
    s.walk = next;
    return true;
  }

  /** A sequence the offline engine draws after a review (applyReview), told plainly: no Claude wording to keep. */
  function offlineSequence(result, surface, c, events, dfdOf) {
    const AS = global.AttackSurface;
    const elById = new Map(result.model.elements.map(e => [e.id, e]));
    const labelOf = id => (elById.get(id) || { label: id }).label;
    const evBySn = new Map(events.map(ev => [ev.sn, ev]));
    const ptNet = !!(surface.exposurePoints.find(p => p.id === c.origin) || {}).network;
    const walk = c.walk.map((w, k) => walkRecord(w, evBySn.get(w.sn), labelOf, k === 0 && w.role === 'origin' && ptNet));
    const actors = (result.profile && result.profile.actors) || [];
    const plural = actors.length > 1;
    const subj = actors.length ? namesOf(actors) : 'The attacker';
    const vb = (one, many) => (plural ? many : one);
    const tellOf = w => (w.pivotTo ? `pivot to ${shortLabel(labelOf(w.pivotTo))} (${w.technique})` : `${lcFirst(w.title)} (${w.technique})`);
    let narrative;
    if (walk.length === 1) narrative = `${subj} ${vb('reaches', 'reach')} ${labelOf(walk[0].element)} directly — ${tellOf(walk[0])}.`;
    else {
      const [head, ...rest] = walk;
      const tail = rest.pop();
      narrative = (head.kind === 'origin' ? `${subj} ${vb('starts', 'start')} from ${labelOf(head.element)} — ${tellOf(head)}. `
        : `${subj} ${vb('gets', 'get')} in at ${labelOf(head.element)} — ${tellOf(head)}. `)
        + (rest.length ? `From there ${vb('it reaches', 'they reach')} ${rest.map(x => `${labelOf(x.element)}${x.kind === 'transit' ? ` (it ${TRANSIT_NOTE})` : ''} — ${tellOf(x)}`).join('; then ')}. ` : '')
        + `${vb('It ends', 'They end')} at ${labelOf(tail.element)} — ${tellOf(tail)}.`;
    }
    // (a party entering through a carrier network: its own way in at the origin step, as attackSequences names it)
    const viaCarrier = c.walk[0].role === 'origin' && c.walk.length > 1 && c.walk[1].role === 'transit';
    const way = (viaCarrier ? c.walk[0] : null) || c.walk.find(w => w.role === 'entry') || (c.walk[0].role === 'origin' ? c.walk[0] : null) || c.walk.find(w => w.role !== 'origin') || c.walk[0];
    const wayEv = evBySn.get(way.sn);
    const pt = surface.exposurePoints.find(p => p.id === c.origin);
    const attributed = unique(walk.flatMap(w => evBySn.get(w.sn).techniques.filter(t => t.attributed).map(t => t.id))).sort(byAttackId);
    const goal = (c.walk[c.walk.length - 1] || {}).goal || 'compromise';
    const last = c.path[c.path.length - 1];
    const where = shortLabel(labelOf(last));
    const what = goal === 'data theft' && /\bdata$/i.test(where) ? 'theft' : goal;
    const extrapolated = actors.length > 0 && !way.observed;
    return {
      id: '', ai: false, regenerated: true,
      title: `${way.name || entryName(way.technique) || 'Initial access'} to ${where} ${what}${extrapolated ? ' (extrapolated)' : ''}`,
      entry: entryText(result.model, pt, c.path),
      actor: actors.length ? `${actors.map(a => `${a.name} (${a.attackId})`).join(', ')}${extrapolated ? ' — extrapolated' : ''}` : wayEv.actor,
      steps: c.path.map(id => dfdOf.get(`false ${id}`)), path: c.path.slice(),
      narrative: sentence(narrative),
      examples: attributed.length ? `ATT&CK techniques recorded for the profile on this path: ${attributed.slice(0, 8).join(', ')}.`
        : 'Path built from STRIDE-LM-derived techniques; not observed for the profile in MITRE ATT&CK.',
      layers: null, walk,
      origin: originOf(pt),
      crownJewel: last, likelihood: AS.likelihood(walk, labelOf), coverage: !!c.coverage,
    };
  }

  /**
   * Apply the proposals and notes the analyst accepted (decisions: { proposals, notes, proposed, rejected }) to a
   * result, in place: drops first, then re-ratings and technique replacements, then added rows. Each is checked again
   * (vetReview); a technique's name, tactics, mitigations and detections come from the local MITRE data, never from
   * Claude; severity is only ever High, Medium or Low. The rows are numbered again (S/n and DFD), the locations,
   * coverage, omitted cells, attack sequences and figures follow, and result.review says what changed, with snMap
   * (S/n before -> after) and seqMap (attack sequence id before -> after) for the page's own marks.
   */
  function applyReview(result, decisions, { models, catalogue, kev }) {
    const index = indexFor(models);
    const { proposals, notes, setAside } = vetReview(result, { proposals: decisions.proposals, notes: decisions.notes }, { models, catalogue });
    const used = new Set((result.profile && result.profile.used) || []);
    const facts = result.elementFacts || {};
    const elById = new Map(result.model.elements.map(e => [e.id, e]));
    const lensById = new Map(result.lenses.map(l => [l.id, l]));
    const refused = setAside.map(x => ({ id: x.id, why: x.why }));
    const base = result.events.slice();
    base.forEach((ev, i) => { ev.origin = ev.sn; ev.pos = i; });
    const techOf = (aid, atlas) => ({ id: aid, name: index.get(aid).obj.name, tactics: index.get(aid).tactics, attributed: used.has(aid), atlas });
    const lookUp = (ev, ids) => {
      ev.techniques = ids.map(aid => techOf(aid, !!ev.ai));
      ev.mitigations = ids.map(aid => ({ technique: aid, items: mitigationsOf(index.get(aid)) }));
      if (!ev.ai) ev.detections = ids.map(aid => Object.assign({ technique: aid }, detectionsOf(index.get(aid), models)));
      if (ev.profileMatch) ev.profileMatch = { attributed: ids.filter(aid => used.has(aid)).length, of: ids.length };
      ev.filtered = [];
    };
    const note = (ev, change) => { (ev.review = ev.review || []).push(change); };
    const changes = { added: [], dropped: [], rerated: [], techniques: [] };
    const bySn = new Map(base.map(ev => [ev.sn, ev]));
    const dropped = new Set();
    for (const p of proposals.filter(x => x.action === 'drop')) {
      const ev = bySn.get(p.sn);
      dropped.add(ev);
      changes.dropped.push({ id: p.id, was: ev.sn, element: ev.element, code: ev.code, category: ev.category, ai: !!ev.ai, lens: ev.lens,
        title: ev.title, severity: ev.severity, reason: p.reason });
    }
    for (const p of proposals.filter(x => x.action === 'rerate' || x.action === 'techniques')) {
      const ev = bySn.get(p.sn);
      if (dropped.has(ev)) { refused.push({ id: p.id, why: 'its threat event was dropped' }); continue; }
      if (p.action === 'rerate') {
        note(ev, { action: 'rerate', from: ev.severity, to: p.severity, reason: p.reason });
        changes.rerated.push({ id: p.id, ev, from: ev.severity, to: p.severity, reason: p.reason });
        ev.severity = p.severity;
      } else {
        const from = ev.techniques.map(t => t.id);
        lookUp(ev, p.techniques);
        note(ev, { action: 'techniques', from, to: p.techniques.slice(), reason: p.reason });
        changes.techniques.push({ id: p.id, ev, from, to: p.techniques.slice(), reason: p.reason });
      }
    }
    let events = base.filter(ev => !dropped.has(ev));
    const actorNames = (result.profile.actors || []).map(a => `${a.name} (${a.attackId})`).join(', ');
    for (const p of proposals.filter(x => x.action === 'add')) {
      const e = elById.get(p.element), lens = lensById.get(p.lens), code = p.category, f = facts[e.id] || {};
      // the skill's score for the cell (what the engine would have scored), kept apart from the accepted severity
      const score = IMPACT[code] + (f.crownJewel ? 3 : f.sensitive ? 1 : 0) + (f.reachable ? 1 : 0)
        + ((lens.emphasises || []).includes(code) ? 1 : 0) + (code === 'LM' && f.crossesOut ? 1 : 0);
      const ev = { sn: 0, ai: false, lens: lens.id, threat: `${lens.id} ${lens.name}`, element: e.id, dfd: 0, category: CAT[code].name, code,
        stride: `${CAT[code].name} (${code})`, maestro: null,
        actor: lens.actor || actorNames || 'Generic external attacker (opportunistic)',
        sequence: p.sequence.slice(), event: p.event, title: p.title, severity: p.severity, score,
        profileMatch: (result.profile.actors || []).length ? { attributed: 0, of: 0 } : null,
        mitigationNote: '', detectionNote: '', origin: null };
      lookUp(ev, p.techniques);
      // after the element's rows of the same category, else after its last row
      const same = events.filter(x => !x.ai && x.element === e.id && x.origin != null);
      const after = same.filter(x => x.code === code).pop() || same.pop();
      ev.pos = after ? after.pos + 0.5 + changes.added.length * 1e-4 : -1 + changes.added.length * 1e-4;
      note(ev, { action: 'add', reason: p.reason });
      changes.added.push({ id: p.id, ev, reason: p.reason, engineSeverity: bandOf(score) });
      events.push(ev);
    }

    // numbering: threat-event locations in reading order (ATT&CK, then AI), then S/n
    const orderOf = readingOrder(result.model);
    const oldDfd = new Map(result.locations.map(l => [`${l.ai} ${l.element}`, l.dfd]));
    const locs = pass => result.model.elements.filter(e => events.some(ev => !!ev.ai === pass && ev.element === e.id))
      .sort((a, b) => orderOf(a) - orderOf(b) || (oldDfd.get(`${pass} ${a.id}`) || 0) - (oldDfd.get(`${pass} ${b.id}`) || 0));
    const attackLocs = locs(false), aiLocs = locs(true);
    const dfdOf = new Map([...attackLocs.map((e, i) => [`false ${e.id}`, i + 1]), ...aiLocs.map((e, i) => [`true ${e.id}`, attackLocs.length + i + 1])]);
    for (const ev of events) ev.dfd = dfdOf.get(`${!!ev.ai} ${ev.element}`);
    events.sort((a, b) => Number(!!a.ai) - Number(!!b.ai) || a.dfd - b.dfd || a.pos - b.pos);
    const snMap = {};
    events.forEach((ev, i) => {
      ev.sn = i + 1;
      if (ev.origin != null) snMap[ev.origin] = ev.sn;
      delete ev.pos;
    });
    result.events = events;
    const rankSev = { High: 3, Medium: 2, Low: 1 };
    result.locations = [false, true].flatMap(pass => (pass ? aiLocs : attackLocs).map(e => {
      const evs = events.filter(ev => !!ev.ai === pass && ev.element === e.id);
      return { dfd: dfdOf.get(`${pass} ${e.id}`), element: e.id, ai: pass, events: evs.map(x => x.sn), titles: unique(evs.map(x => x.title)),
        severity: evs.reduce((s, x) => (rankSev[x.severity] > rankSev[s] ? x.severity : s), 'Low'),
        layers: pass ? unique(evs.flatMap(x => x.maestro.split('/'))).join('·') : null };
    }));

    // attack sequences: a step needs a threat event at its element; a sequence that lost one is left out. With the
    // shared attack surface (runs since the sequence/route consistency work), the surface is rebuilt from the reviewed
    // rows: a sequence is kept only while its path still walks the new surface (every hop still follows a flow and rests
    // on a raised category, every step's technique still carried at its element); an exposure point or crown jewel whose
    // sequences were all lost gets the new surface's offline sequence instead (coverage holds; Claude's wording for that
    // one is lost).
    const AS = global.AttackSurface;
    const before = result.sequences.slice();
    const surfaced = !!(result.surface && AS);
    const surface = surfaced ? AS.build(result.model, events.filter(ev => !ev.ai), { kev: kev || null, priorCves: kev ? null : result.surface.cves }) : null;
    if (surfaced) {
      // the crown jewels' why as the run found it (the resolved model holds every element's flag as a boolean)
      const was = new Map((result.surface.crownJewels || []).map(c => [c.id, c.why]));
      for (const c of surface.crownJewels) if (was.has(c.id)) c.why = was.get(c.id);
      surface.kev = Object.assign({}, surface.kev, kev ? {} : { status: (result.surface.kev || {}).status === 'ok' ? 'carried' : (result.surface.kev || {}).status || 'not-loaded' });
    }
    const labelAt = id => (elById.get(id) || { label: id }).label;
    const seqMap = {};
    const keptSeqs = [];
    const redrawn = [];
    for (const s of before) {
      const steps = s.path.map(id => dfdOf.get(`${!!s.ai} ${id}`));
      if (steps.some(x => x === undefined)) { seqMap[s.id] = null; continue; }
      if (surfaced && !s.ai && s.origin) {
        const r = refreshWalk(s, surface, events, kev, elById);
        if (r === false) { seqMap[s.id] = null; continue; }
        if (r !== true) {
          // still a valid path, but the reviewed rows make the surface's route another one (or cite another technique):
          // redrawn in place from the surface, so the Cyber Simulation's route under None still equals it
          seqMap[s.id] = null;
          const again = offlineSequence(result, surface, r, events, dfdOf);
          redrawn.push(again);
          keptSeqs.push(again);
          continue;
        }
      }
      keptSeqs.push(Object.assign(s, { steps }));
    }
    const regenerated = [];
    let picked = null;
    if (surfaced) {
      picked = AS.sequences(surface);
      const live = keptSeqs.filter(s => !s.ai);
      const lost = before.filter(s => !s.ai && s.origin && seqMap[s.id] === null);
      const lostOrigins = unique(lost.map(s => s.origin.id)).filter(o => !live.some(s => s.origin && s.origin.id === o));
      const lostCrowns = unique(lost.map(s => s.crownJewel)).filter(c => !live.some(s => s.path[s.path.length - 1] === c));
      const cands = [];
      for (const o of lostOrigins) {
        const c = picked.list.find(x => x.origin === o && !x.coverage) || picked.list.find(x => x.origin === o);
        if (c) cands.push(c);
      }
      for (const cj of lostCrowns) {
        if (cands.some(c => c.crownJewel === cj)) continue;
        const c = picked.list.find(x => x.crownJewel === cj);
        if (c) cands.push(c);
      }
      for (const c of cands) {
        if (live.length + regenerated.length >= AS.CAP) break;
        if (regenerated.some(r => r.origin.id === c.origin && r.path.join('>') === c.path.join('>'))) continue;
        regenerated.push(offlineSequence(result, surface, c, events, dfdOf));
      }
    }
    const ordered = [...keptSeqs.filter(s => !s.ai), ...regenerated, ...keptSeqs.filter(s => s.ai)];
    let nAttack = 0, nAi = 0;
    for (const s of ordered) {
      const id = s.ai ? `AI-${++nAi}` : String(++nAttack);
      if (s.regenerated) { s.id = id; continue; }
      seqMap[s.id] = id;
      s.id = id;
    }
    const lostSeqs = Object.values(seqMap).filter(x => x === null).length - redrawn.length;
    result.sequences = ordered;

    // bring event and attack-sequence text back into agreement with the techniques the review left each row carrying
    realign(result, models);
    if (surfaced) {
      for (const s of result.sequences) if (!s.ai && Array.isArray(s.walk) && s.origin) s.likelihood = AS.likelihood(s.walk, labelAt);
      // what each exposure point starts and each crown jewel ends now, and why not
      const final = result.sequences.filter(s => !s.ai);
      const whyOf = (list, id) => ((list || []).find(x => x.id === id) || {}).why;
      const codeOf = (list, id) => ((list || []).find(x => x.id === id) || {}).whyCode;
      const uncovered = {
        exposurePoints: surface.exposurePoints.filter(p => !final.some(s => s.origin && s.origin.id === p.id))
          .map(p => Object.assign({ id: p.id, why: whyOf(picked.uncovered.exposurePoints, p.id) || p.why || `over the cap of ${AS.CAP} sequences`,
            whyCode: codeOf(picked.uncovered.exposurePoints, p.id) || p.whyCode || (whyOf(picked.uncovered.exposurePoints, p.id) ? null : 'over-cap') },
          // a point covered by another's path keeps the path it shares (the coverage names that sequence's id now)
          ((picked.uncovered.exposurePoints || []).find(x => x.id === p.id && x.sameAs) || {}).sameAs
            ? { sameAs: picked.uncovered.exposurePoints.find(x => x.id === p.id).sameAs } : {})),
        crownJewels: surface.crownJewels.filter(c => !final.some(s => s.path[s.path.length - 1] === c.id))
          .map(c => ({ id: c.id, why: whyOf(picked.uncovered.crownJewels, c.id) || c.whyNot || `over the cap of ${AS.CAP} sequences`,
            whyCode: codeOf(picked.uncovered.crownJewels, c.id) || c.whyNotCode || (whyOf(picked.uncovered.crownJewels, c.id) ? null : 'over-cap') })),
      };
      result.surface = surfaceCoverage(surface, final, uncovered);
    }

    // coverage: a cell with a row is raised; one whose rows were all dropped is an omission the review made
    const attackAt = (id, code) => events.some(ev => !ev.ai && ev.element === id && ev.code === code);
    const omitted = (result.omitted || []).filter(o => !attackAt(o.element, o.code));
    for (const d of changes.dropped) {
      if (d.ai || attackAt(d.element, d.code) || omitted.some(o => o.element === d.element && o.code === d.code)) continue;
      omitted.push({ category: d.category, element: d.element, code: d.code, reason: 'review',
        why: `${d.category} was raised, but every row for it here was dropped when Claude’s review was accepted: ${d.reason}` });
    }
    result.omitted = omitted;
    for (const c of result.coverage) {
      for (const code of CODES) {
        if (c.cells[code] === 'n/a') continue;
        c.cells[code] = attackAt(c.element, code) ? 'X' : 'o';
      }
      c.raised = Object.values(c.cells).filter(v => v === 'X').length;
      c.rows = events.filter(ev => !ev.ai && ev.element === c.element).length;
      c.dfd = dfdOf.get(`false ${c.element}`) || null;
      const added = changes.added.filter(a => a.ev.element === c.element).map(a => a.ev.category);
      const gone = changes.dropped.filter(d => !d.ai && d.element === c.element).map(d => d.category);
      const said = [added.length ? `${plural(added.length, 'row')} added on review (${andList(unique(added))})` : '',
        gone.length ? `${plural(gone.length, 'row')} dropped on review (${andList(unique(gone))})` : ''].filter(Boolean);
      if (said.length) c.notes = `${c.notes ? c.notes + ' ' : ''}Claude’s review, as accepted: ${said.join('; ')}.`;
    }
    const pos = new Map(result.coverage.map((c, i) => [c.element, i]));
    result.coverage.sort((a, b) => (a.dfd || 1e6) - (b.dfd || 1e6) || pos.get(a.element) - pos.get(b.element));
    result.maestroCoverage = (result.maestroCoverage || []).filter(m => dfdOf.has(`true ${m.element}`))
      .map(m => Object.assign(m, { dfd: dfdOf.get(`true ${m.element}`), events: events.filter(ev => ev.ai && ev.element === m.element).length }));
    const aiEvents = events.filter(ev => ev.ai);
    result.aiProfile = (result.aiProfile || []).map(l => Object.assign(l, {
      techniques: unique(aiEvents.filter(ev => ev.maestro.split('/').includes(l.layer)).flatMap(ev => ev.techniques.map(t => t.id))).sort(byAttackId),
    })).filter(l => l.techniques.length);

    // figures, and the crown-jewel warning as it now stands
    const attack = events.filter(ev => !ev.ai);
    const count = (list, s) => list.filter(x => x.severity === s).length;
    Object.assign(result.stats, {
      locations: attackLocs.length, aiLocations: aiLocs.length,
      events: attack.length, high: count(attack, 'High'), medium: count(attack, 'Medium'), low: count(attack, 'Low'),
      aiEvents: aiEvents.length, aiHigh: count(aiEvents, 'High'), aiMedium: count(aiEvents, 'Medium'), aiLow: count(aiEvents, 'Low'),
      techniques: unique(events.flatMap(ev => ev.techniques.map(t => t.id))).length,
      attributed: unique(events.flatMap(ev => ev.techniques.filter(t => t.attributed).map(t => t.id))).length,
      omitted: omitted.length,
    });
    const noHigh = result.model.elements.filter(e => e.crownJewel === true && !events.some(ev => ev.element === e.id && ev.severity === 'High'));
    result.crownWithoutHigh = noHigh.map(e => e.id);
    result.warnings = result.warnings.filter(w => !CROWN_WARNING.test(w));
    if (noHigh.length) result.warnings.push(crownWarning(noHigh.map(e => e.label)));
    if (lostSeqs) {
      result.warnings.push(`${plural(lostSeqs, 'attack sequence')} ${lostSeqs === 1 ? 'was' : 'were'} left out: the review dropped every threat event at one of ${lostSeqs === 1 ? 'its' : 'their'} steps`
        + (surfaced ? ', or a hop no longer rests on a threat the review left raised' : '') + '.'
        + (regenerated.length ? ` The offline engine drew ${plural(regenerated.length, 'new sequence')} for the exposure points or crown jewels that lost theirs (${regenerated.map(s => s.id).join(', ')}).` : ''));
    }
    if (redrawn.length) {
      result.warnings.push(`${plural(redrawn.length, 'attack sequence')} (${redrawn.map(s => s.id).join(', ')}) ${redrawn.length === 1 ? 'was' : 'were'} drawn again by the offline engine: `
        + 'the reviewed rows change the path or the technique the attack surface gives for that exposure point and crown jewel, so Claude’s wording for '
        + `${redrawn.length === 1 ? 'it' : 'them'} is not kept (the Cyber Simulation’s route under None reads the same surface).`);
    }

    const row = ev => ({ sn: ev.sn, was: ev.origin, element: ev.element, category: ev.category, code: ev.code, ai: !!ev.ai, lens: ev.lens, title: ev.title });
    result.review = {
      proposed: decisions.proposed != null ? decisions.proposed : proposals.length,
      rejected: decisions.rejected || 0,
      undecided: decisions.undecided || 0,
      notesProposed: decisions.notesProposed != null ? decisions.notesProposed : notes.length,
      partial: !!decisions.partial,   // a part of the review failed, or it was stopped before it finished
      added: changes.added.map(a => Object.assign(row(a.ev), { severity: a.ev.severity, engineSeverity: a.engineSeverity, reason: a.reason })),
      dropped: changes.dropped.map(d => ({ was: d.was, element: d.element, category: d.category, code: d.code, ai: d.ai, lens: d.lens,
        title: d.title, severity: d.severity, reason: d.reason })),
      rerated: changes.rerated.map(c => Object.assign(row(c.ev), { from: c.from, to: c.to, reason: c.reason })),
      techniques: changes.techniques.map(c => Object.assign(row(c.ev), { from: c.from, to: c.to, reason: c.reason })),
      notes: notes.map(n => ({ element: n.element, note: n.note })),
      refused, lostSequences: lostSeqs, snMap, seqMap, regenerated: [...redrawn, ...regenerated].map(s => s.id), redrawn: redrawn.map(s => s.id),
    };
    for (const ev of events) delete ev.origin;
    result.method = Object.assign({}, result.method, { review: 'claude' });
    return result.review;
  }

  /**
   * A written STP as the engine reads it: each threat (at most every line; the engine uses the first STP_MAX) with the
   * lens it selects, for the page to show under the box.
   */
  function stpLenses(text) {
    return stpThreats(text).map(threat => {
      const l = stpLens(threat);
      return { threat, key: l.key, short: l.short, actor: l.actor, emphasises: l.emphasise.map(c => CAT[c].name) };
    });
  }

  global.TMEngine = {
    run, CATEGORIES, THEMES, LAYERS, AI_THREATS, APPLICABLE, enrichmentRequest, applyEnrichment, readingOrder,
    stpLenses, STP_MAX, reviewRequest, reviewCatalogue, vetReview, applyReview, engineSeverityForAdd,
  };
})(window);
