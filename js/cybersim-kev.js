/*
 * cybersim-kev.js — ASSET-SPECIFIC CISA KEVs for the Cyber Simulation (step 12, option 2). Global `CyberKev`. Pure:
 * no DOM, no fetch, no randomness.
 *
 * ARTEX shows each compromised node with a CVE that fits the KIND of asset (a VPN gateway → an Ivanti / SSL-VPN CVE,
 * a hypervisor → an ESXi CVE …), distinct within a layer. This does the same from REAL data only:
 *   • an element's PRODUCT CLASSES come from its label (the user's own words) first, then its icon;
 *   • each class has vetted vendor/product patterns, matched (case-insensitive) against the CISA KEV name text
 *     ("Vendor Product … Vulnerability") of the CVEs in the pulled CTID KEV↔ATT&CK mapping — never an invented CVE;
 *     attacker tooling (Cobalt Strike) is excluded — it is not a victim asset;
 *   • ranking per element: (a) CTID maps it to THIS element's assigned technique AND CISA names a product of the
 *     class; (b) names a product of the class and CTID maps it to a technique your adversaries use; (c) names a product
 *     of the class (CTID maps it elsewhere — a product-class example only). No class row at all → (d) a CVE CTID maps
 *     to the element's technique, labelled as NOT product-specific;
 *   • if the label names a vendor (Fortinet, Cisco, VMware …) only that vendor's rows are used.
 * Always a CATALOGUE example — not checked against the user's asset (the diagram does not say which vendor/version).
 */
(function (global) {
  'use strict';

  const EXCLUDE = /Cobalt Strike/i;
  // class → { label, re }. Patterns vetted against the CTID KEV mapping's CISA names (design critique, step 12).
  const CLASSES = {
    firewall:        { label: 'firewalls', re: /FortiOS(?! SSL[- ]?VPN)|FortiWeb|Fortinet Multiple Products|PAN-OS|Cisco (ASA|Adaptive Security Appliance)|Firepower|Check Point Quantum|SonicOS|Sophos Firewall|CyberoamOS|Junos OS (EX Series and )?SRX/i },
    vpn:             { label: 'VPN / remote-access gateways', re: /Connect Secure|Policy Secure|ZTA Gateways|SSL[- ]?VPN|SonicWall SMA|NetScaler (ADC and )?(NetScaler )?Gateway|ADC, Gateway|Ivanti Sentry|IPVPN|Group Encrypted Transport VPN|Check Point Quantum Security Gateways|FortiProxy/i },
    'load-balancer': { label: 'load balancers / ADCs', re: /F5 BIG-IP|NetScaler ADC|Citrix ADC/i },
    network:         { label: 'routers / switches', re: /Cisco IOS|NX-OS|Small Business RV|Junos OS (EX|Improper Isolation)|ASUS (RT-|Routers)|D-Link (DIR|Multiple Routers)|DrayTek Vigor|TP-Link|Zyxel DSL|Brocade Fabric OS|Realtek Jungle|FatPipe WARP/i },
    identity:        { label: 'identity / directory services', re: /Netlogon|ADSelfService|ForgeRock Access Management|Atlassian Crowd|Identity Services Engine|Workspace ONE Access|BioTime/i },
    // honest label: the mapping holds no secrets-store / HSM product KEV — these are products with hard-coded keys
    secrets:         { label: 'products with hard-coded keys / credentials (no secrets-store KEV in the mapping)', re: /Hard-coded Cryptographic Key|Hard-coded Credentials|Static Credential/i },
    backup:          { label: 'backup / storage products', re: /Veeam Backup|NAKIVO Backup|Commvault|DNS-320/i },
    database:        { label: 'SQL-injection-exposed data access (no database-engine KEV in the mapping)', re: /SQL Injection/i },
    hypervisor:      { label: 'hypervisors / virtualisation', re: /ESXi|vCenter|Hyper-V|HyperFlex|VMware Tools|Workstation, and Fusion|Cloud Foundation/i },
    'server-app':    { label: 'application servers / frameworks', re: /Apache HTTP Server|PHP-CGI|Struts|Spring Framework|Spring Cloud|Log4j|OFBiz|Shiro|XStream|WSO2|SAP NetWeaver|Oracle Agile|HTTP Protocol Stack|HTTP\/2 Rapid Reset|Remote Desktop Services|Bourne-Again Shell|\.NET Framework|PaperCut|BlazeDS|MegaRAC/i },
    'web-app':       { label: 'web applications / CMS', re: /Drupal|DotNetNuke|Craft CMS|Sitecore|ColdFusion|Magento|Telerik|Laravel|Yii|SugarCRM|GLPI|Cityworks|Novi Survey|BillQuick|VeraCore|ServiceNow|StoreFront/i },
    'data-pipeline': { label: 'data pipelines / BI / messaging', re: /ActiveMQ|RocketMQ|Superset|Pentaho|Qlik Sense|Solr|ParseExcel|ExifTool/i },
    collaboration:   { label: 'email / collaboration servers', re: /Exchange Server|SharePoint|Confluence|Zimbra|Roundcube|MDaemon|Outlook|Openfire|MiCollab|Active! Mail|Exim|PHPMailer|TeleMessage|Barracuda Networks ESG/i },
    'file-transfer': { label: 'file-transfer / B2B exchange', re: /MOVEit|GoAnywhere|Accellion FTA|CrushFTP|WS_FTP|Wing FTP|CentreStack|Triofox|HTTP File Server|ownCloud/i },
    endpoint:        { label: 'user workstations / client software', re: /Microsoft Windows|Microsoft Office|DWM\)? Core|Acrobat|Adobe Reader|Flash Player|Google Chrom|Apple Multiple|WinRAR|7-Zip|Citrix Workspace|FreeType|Polkit|Linux Kernel|JAVS|Qualcomm|Mediatek|Arm Mali/i },
    monitoring:      { label: 'monitoring / security tooling', re: /Wazuh|Apex One|Zabbix|Grafana|EyesOfNetwork|WhatsUp Gold|Aria Operations|vRealize Operations/i },
    rmm:             { label: 'remote-support / endpoint-management tools', re: /Endpoint Manager|FortiClient EMS|MobileIron|Desktop Central|BeyondTrust|ScreenConnect|SimpleHelp|ServiceDesk|ManageEngine Multiple/i },
    'ci-cd':         { label: 'CI/CD / developer platforms', re: /TeamCity|GitLab|Bitbucket/i },
    iot:             { label: 'IoT / embedded devices (no ICS / PLC / HMI KEV in the mapping)', re: /Amcrest|IP Camera|GeoVision|VioStor NVR|Dante Discovery|SolarView|Hikvision|Dahua|MagicINFO|Sunhillo|DSL CPE/i },
    ai:              { label: 'AI / ML platforms', re: /Langflow/i },
    // honest label: the mapping holds no Kubernetes / container-platform KEV (Spring Cloud Function is a framework → server-app)
    cloud:           { label: 'cloud-management products (no Kubernetes / container-platform KEV in the mapping)', re: /Kubernetes|Docker|OpenShift|Cloud Foundation/i },
  };
  // label word → the vendor string in CISA names. Generic English words need a product context ('oracle database', not
  // a blockchain 'price oracle'; MOVEit / Telerik, not a 'progress tracker').
  const VENDORS = [['palo alto', 'palo alto', 'Palo Alto Networks'], ['fortinet', 'fortinet', 'Fortinet'], ['fortigate', 'fortinet', 'Fortinet'],
    ['cisco', 'cisco', 'Cisco'], ['ivanti', 'ivanti', 'Ivanti'], ['citrix', 'citrix', 'Citrix'], ['netscaler', 'netscaler', 'NetScaler'],
    ['vmware', 'vmware', 'VMware'], ['esxi', 'vmware', 'VMware'], ['microsoft', 'microsoft', 'Microsoft'], ['f5', 'f5', 'F5'],
    ['big-ip', 'f5', 'F5'], ['sonicwall', 'sonicwall', 'SonicWall'], ['juniper', 'juniper', 'Juniper'], ['atlassian', 'atlassian', 'Atlassian'],
    ['confluence', 'confluence', 'Confluence'], ['veeam', 'veeam', 'Veeam'], ['oracle database', 'oracle', 'Oracle'],
    ['oracle weblogic', 'oracle', 'Oracle'], ['weblogic', 'oracle', 'Oracle'], ['sap netweaver', 'sap', 'SAP'], ['apache', 'apache', 'Apache'],
    ['adobe', 'adobe', 'Adobe'], ['google chrome', 'google', 'Google'], ['chromium', 'google', 'Google'], ['apple', 'apple', 'Apple'],
    ['sophos', 'sophos', 'Sophos'], ['check point', 'check point', 'Check Point'], ['zyxel', 'zyxel', 'Zyxel'], ['moveit', 'moveit', 'MOVEit'],
    ['telerik', 'telerik', 'Telerik'], ['ws_ftp', 'ws_ftp', 'WS_FTP']];
  // distinctive product words a label may name → the token to prefer in CISA names (the lead follows the named product)
  const PRODUCT_TOKENS = [['domain controller', 'netlogon'], ['active directory', 'netlogon'], ['exchange', 'exchange server'],
    ['sharepoint', 'sharepoint'], ['confluence', 'confluence'], ['esxi', 'esxi'], ['vcenter', 'vcenter'], ['moveit', 'moveit'],
    ['goanywhere', 'goanywhere'], ['citrix', 'citrix'], ['netscaler', 'netscaler'], ['fortigate', 'fortios'], ['globalprotect', 'pan-os'],
    ['big-ip', 'big-ip'], ['log4j', 'log4j'], ['spring', 'spring'], ['struts', 'struts'], ['jenkins', 'jenkins'], ['gitlab', 'gitlab'],
    ['teamcity', 'teamcity'], ['veeam', 'veeam'], ['screenconnect', 'screenconnect'], ['outlook', 'outlook'], ['zimbra', 'zimbra'],
    ['grafana', 'grafana'], ['barracuda', 'barracuda'], ['email security gateway', 'esg'], ['esg', 'esg'], ['forticlient', 'forticlient'],
    ['fortiweb', 'fortiweb'], ['citrix adc', 'adc'], ['netscaler adc', 'adc'], ['crushftp', 'crushftp'], ['wazuh', 'wazuh'],
    ['zabbix', 'zabbix'], ['sitecore', 'sitecore'], ['drupal', 'drupal'], ['coldfusion', 'coldfusion'], ['papercut', 'papercut']];
  // classes that describe a VULNERABILITY TYPE or a catch-all rather than a product kind — adopted last
  const CATCH_ALL = ['database', 'secrets', 'endpoint'];

  const hasAny = (low, words) => words.some(w => low.indexOf(w) !== -1);
  // whole-word match for short / ambiguous tokens ('edge' must not fire inside 'knowledge', 'log' inside 'catalog')
  const hasWord = (low, words) => words.some(w => new RegExp('(^|[^a-z0-9])' + w.replace(/[-/\\^$*+?.()|[\]{}]/g, '\\$&') + '([^a-z0-9]|$)').test(low));

  /** An element's product classes, most specific first, from its label (the user's words) then its icon. */
  function assetClassesOf(node, opts) {
    const low = String((node && node.label) || '').toLowerCase();
    const icon = (node && !node.iconCosmetic && !(opts && opts.ignoreIcon)) ? String(node.iconType || '') : '';
    const out = [];
    const add = (...c) => c.forEach(x => { if (CLASSES[x] && out.indexOf(x) === -1) out.push(x); });
    const aiCtx = hasWord(low, ['ai', 'ml', 'llm', 'mlops', 'llmops']) || hasAny(low, ['machine learning', 'inference', 'model serving', 'model training', 'foundation model']);
    // most specific words first (the user's own label), then the icon
    if (hasAny(low, ['hypervisor', 'virtualis', 'virtualiz', 'vmware', 'esxi', 'vcenter'])) add('hypervisor');
    if (hasAny(low, ['backup', 'storage', 'archive'])) add('backup', 'file-transfer');
    if (hasAny(low, ['secret', 'vault', 'key mgmt', 'key management', 'certificate']) || hasWord(low, ['kms', 'hsm', 'pki'])) add('secrets');
    if (hasAny(low, ['remote access software', 'remote access tool', 'remote support', 'rmm', 'endpoint management'])) add('rmm');
    if (hasAny(low, ['security operations', 'secops']) || hasWord(low, ['siem', 'soc'])) add('monitoring', 'identity');
    if (hasAny(low, ['identity', 'directory', 'domain controller']) || hasWord(low, ['iam', 'sso', 'idp', 'ad'])) add('identity');
    if (hasAny(low, ['monitor', 'observab', 'audit']) || hasWord(low, ['log', 'logs', 'logging'])) add('monitoring');
    if (hasAny(low, ['email', 'mail', 'collaboration', 'sharepoint', 'confluence', 'exchange server'])) add('collaboration');
    const netDevice = hasAny(low, ['router', 'switch', 'sd-wan', 'backbone']);
    if (hasAny(low, ['remote access', 'remote-access']) || hasWord(low, ['vpn'])) add('vpn');
    if (hasWord(low, ['waf', 'ddos', 'firewall', 'ngfw']) || (hasWord(low, ['edge']) && !netDevice)) add('firewall', 'vpn', 'load-balancer');
    if (hasAny(low, ['api gateway', 'api management', 'apim']) || hasWord(low, ['api'])) add('web-app', 'server-app');
    if (hasAny(low, ['gateway', 'ingress']) && !hasAny(low, ['api', 'email', 'mail', 'payment', 'iot'])) add('vpn', 'load-balancer');
    if (hasAny(low, ['file transfer', 'sftp', 'transfer']) || hasWord(low, ['mft', 'ftp'])) add('file-transfer');
    if (hasAny(low, ['partner', 'vendor', 'third-party', 'third party', 'supplier', 'collaborator', 'external data'])) add('file-transfer', 'rmm');
    if (hasAny(low, ['mlops', 'llmops', 'devops', 'ci/cd', 'cicd', 'pipeline', 'registry', 'development']) || hasWord(low, ['build'])) add('ci-cd');
    if (hasAny(low, ['ingest', 'processing', 'lake', 'feature store', 'warehouse', 'analytics', 'stream']) || hasWord(low, ['etl', 'bi'])) add('data-pipeline');
    if (netDevice || hasAny(low, ['network', 'connectivity'])) add('network');
    if (hasAny(low, ['cloud', 'kubernetes', 'container'])) add('cloud');
    if (hasAny(low, ['sensor', 'scada', 'camera']) || hasWord(low, ['iot', 'ot', 'plc', 'ics'])) add('iot');
    if (aiCtx) add('ai', 'server-app');
    if (hasAny(low, ['gpu', 'accelerator', 'compute', 'server']) || hasWord(low, ['host', 'hosts'])) add('server-app');
    if (hasAny(low, ['application', 'portal', 'web'])) add('web-app', 'server-app');
    if (hasAny(low, ['database', 'record', 'data store', 'datastore']) || hasWord(low, ['data', 'db'])) add('database');
    const byIcon = {
      firewall: ['firewall', 'vpn'], gateway: ['vpn', 'load-balancer'], 'load-balancer': ['load-balancer'],
      router: ['network'], switch: ['network'], network: ['network'], identity: ['identity'], soc: ['monitoring'],
      data: ['database'], 'data-center': ['secrets', 'database'], 'server-infrastructure': ['hypervisor', 'server-app'],
      components: ['server-app'], application: ['server-app', 'web-app'], 'public-cloud': ['cloud'], endpoint: ['endpoint'],
      user: ['endpoint'], partners: ['file-transfer', 'rmm'], iot: ['iot'], model: ['ai', 'server-app'], ai: ['ai', 'server-app'],
      internet: ['web-app', 'vpn'], 'attack-surface': ['web-app', 'vpn'], cicd: ['ci-cd'], 'remote-access': ['vpn', 'rmm'],
      'cloud-infrastructure': ['cloud'],
    };
    // the gateway ICON follows the same exclusion as the label words (a payment / API / SMS gateway is not a VPN)
    const gatewayNotVpn = icon === 'gateway' && hasAny(low, ['api', 'email', 'mail', 'payment', 'iot', 'sms', 'proxy']);
    if (icon && !gatewayNotVpn) add(...(byIcon[icon] || []));
    // nothing in the label or icon names a kind of product → no class (never assume one): technique-mapped fallback
    return out;
  }

  /** The vendor the element label names, if any ('Cisco core switch' → 'cisco'). */
  function vendorOf(node) {
    const low = String((node && node.label) || '').toLowerCase();
    const hit = VENDORS.find(([w]) => hasWord(low, [w]));
    return hit ? hit[1] : null;
  }
  function vendorDisplay(v) { const hit = VENDORS.find(x => x[1] === v); return hit ? hit[2] : v; }

  /** Does a CISA name belong to a class? The SQL-injection class excludes products of a more specific kind (a WAF or
   *  an endpoint manager with an SQLi is not a data store). */
  function inClass(k, name) {
    if (!CLASSES[k].re.test(name)) return false;
    if (k === 'database') return !Object.keys(CLASSES).some(o => CATCH_ALL.indexOf(o) === -1 && CLASSES[o].re.test(name));
    return true;
  }
  const productFirst = keys => keys.filter(k => CATCH_ALL.indexOf(k) === -1).concat(keys.filter(k => CATCH_ALL.indexOf(k) !== -1));
  const num = new Intl.Collator(undefined, { numeric: true });
  const newestFirst = (a, b) => num.compare(b, a);   // CVE-2024-… before CVE-2019-…

  /**
   * The ranked KEVs for one element.
   *   node   { label, iconType, techId }
   *   r      the domain result: r.kev.cves Map(CVE → {obj{name}, roles Map(techId → Set)}); r.techniques (in scope)
   * Returns { classes, classLabel, vendor, vendorMissing, noClassMatch, cves:[{id, name, tier, techIds, exploit}] }.
   */
  function rankFor(node, r, opts) {
    const techniqueOnly = !!(opts && opts.techniqueOnly);
    const classes = techniqueOnly ? [] : assetClassesOf(node);
    const vendor = techniqueOnly ? null : vendorOf(node);
    const out = { classes, classLabel: '', vendor, vendorMissing: false, vendorNoFit: false, noClassMatch: false, techniqueOnly, cves: [] };
    if (!r || !r.kev || !r.kev.cves || typeof r.kev.cves.forEach !== 'function') return out;
    const techId = node && node.techId;
    const inScope = r.techniques && typeof r.techniques.has === 'function' ? r.techniques : null;
    // the whole CTID KEV mapping (r.kev.index), so a product-class example outside the adversaries' scope can show;
    // r.kev.cves holds only the CVEs mapped to in-scope techniques (with their roles)
    const all = new Map();
    const idx = r.kev.index && r.kev.index.capabilities && typeof r.kev.index.capabilities.forEach === 'function' ? r.kev.index.capabilities : null;
    if (idx) idx.forEach((cap, id) => all.set(id, { name: cap.name || '', techIds: cap.techniques ? [...cap.techniques] : [], roles: null }));
    r.kev.cves.forEach((c, id) => all.set(id, { name: (c && c.obj && c.obj.name) || '', techIds: c && c.roles ? [...c.roles.keys()] : [], roles: c && c.roles }));
    const build = useVendor => {
      const rows = [];
      all.forEach((c, id) => {
        const name = c.name;
        if (!name || EXCLUDE.test(name)) return;
        if (useVendor && name.toLowerCase().indexOf(useVendor) === -1) return;
        const classIdx = classes.findIndex(k => inClass(k, name));
        const onTech = techId != null && c.techIds.indexOf(techId) !== -1;
        let tier = null;
        if (classIdx >= 0 && onTech) tier = 1;
        else if (classIdx >= 0 && inScope && c.techIds.some(t => inScope.has(t))) tier = 2;
        else if (classIdx >= 0) tier = 3;
        else if (onTech) tier = 4;
        if (tier == null) return;
        const roleSet = onTech && c.roles && c.roles.get(techId);
        rows.push({ id, name, tier, techIds: c.techIds, exploit: !!(roleSet instanceof Set && roleSet.has('exploitation_technique')),
          classIdx: classIdx < 0 ? 99 : classIdx, cls: classIdx < 0 ? null : classes[classIdx] });
      });
      return rows;
    };
    const low = String((node && node.label) || '').toLowerCase();
    const tokens = techniqueOnly ? [] : PRODUCT_TOKENS.filter(([w]) => hasWord(low, [w])).map(([, t]) => t);
    // the PRODUCT the label names (Exchange, MOVEit, GoAnywhere …): adopt the classes its own CISA names belong to,
    // product classes first, ahead of the label's generic words — so the named product leads
    if (tokens.length) {
      const named = [...all.values()].filter(c => tokens.some(t => c.name.toLowerCase().indexOf(t) !== -1)).map(c => c.name);
      const adopt = productFirst(Object.keys(CLASSES).filter(k => named.some(n => inClass(k, n))));
      for (let i = adopt.length - 1; i >= 0; i--) { const at = classes.indexOf(adopt[i]); if (at !== -1) classes.splice(at, 1); classes.unshift(adopt[i]); }
    }
    let rows = build(vendor);
    if (vendor) {
      const vendorNames = [...all.values()].filter(c => c.name.toLowerCase().indexOf(vendor) !== -1).map(c => c.name);
      out.vendorMissing = !vendorNames.length;              // the mapping names this vendor nowhere
      if (vendorNames.length && !tokens.length && !rows.some(x => x.tier <= 3)) {
        // a vendor with no product of the label's kind: adopt its own product classes (never a catch-all class)
        Object.keys(CLASSES).forEach(k => { if (CATCH_ALL.indexOf(k) === -1 && classes.indexOf(k) === -1 && vendorNames.some(n => inClass(k, n))) classes.push(k); });
        rows = build(vendor);
      }
      if (!rows.length) {                                   // nothing from that vendor at all → other vendors, said so
        out.vendorNoFit = vendorNames.length > 0;
        rows = build(null);
      }
    }
    out.vendorName = vendor ? vendorDisplay(vendor) : '';
    rows.forEach(x => { x.affinity = tokens.some(t => x.name.toLowerCase().indexOf(t) !== -1) ? 0 : 1; });
    const hasClass = rows.some(x => x.tier <= 3);
    const kept = rows.filter(x => hasClass ? x.tier <= 3 : x.tier === 4);
    // the label's most specific product class first, then how closely CTID ties it to this element's technique
    // the product the label names first, then the label's most specific class, then how closely CTID ties it to the
    // element's technique
    kept.sort((a, b) => a.affinity - b.affinity || a.classIdx - b.classIdx || a.tier - b.tier || (b.exploit - a.exploit) || newestFirst(a.id, b.id));
    out.noClassMatch = !hasClass;
    out.cves = kept.map(x => ({ id: x.id, name: x.name, techIds: x.techIds, exploit: x.exploit, cls: x.cls, affinity: x.affinity,
      tier: x.tier === 1 ? 'technique+asset' : x.tier === 2 ? 'asset-in-scope' : x.tier === 3 ? 'asset' : 'technique' }));
    out.classLabel = out.cves.length && out.cves[0].cls ? CLASSES[out.cves[0].cls].label : '';
    return out;
  }

  /**
   * Layer diversity (ARTEX): within one stage, give each element a DISTINCT lead CVE where possible — but NEVER by
   * demoting across tiers (a better-tier CVE is never swapped for a weaker one). Deterministic: ascending node id.
   * Returns Map(nodeId → ranked result, with `varied: true` when the lead was changed for variety).
   */
  function diversify(nodes, rankOf) {
    const out = new Map();
    const used = new Set();
    const sorted = nodes.slice().sort((a, b) => num.compare(String(a.id), String(b.id)));
    for (const n of sorted) {
      const ranked = rankOf(n);
      const list = ranked.cves.slice();
      let varied = false;
      if (list.length) {
        const top = list[0];
        // vary only among equally good examples: same product class AND same tier (never a weaker match)
        const i = list.findIndex(c => c.tier === top.tier && c.cls === top.cls && c.affinity === top.affinity && !used.has(c.id));
        if (i > 0) { list.unshift(list.splice(i, 1)[0]); varied = true; }
        used.add(list[0].id);
      }
      out.set(n.id, Object.assign({}, ranked, { cves: list, varied, classLabel: list.length && list[0].cls ? CLASSES[list[0].cls].label : ranked.classLabel }));
    }
    return out;
  }

  /** The why-text for one CVE (attackIdOf(techId) → 'T1190' or ''). */
  function whyText(cve, ranked, node, attackIdOf) {
    const A = id => (attackIdOf && attackIdOf(id)) || '';
    ranked = Object.assign({}, ranked, { classLabel: cve.cls && CLASSES[cve.cls] ? CLASSES[cve.cls].label : ranked.classLabel });
    const own = node && node.techId ? A(node.techId) : '';
    const others = (cve.techIds || []).filter(t => t !== (node && node.techId)).map(A).filter(Boolean);
    const list = others.slice(0, 2).join(', ') + (others.length > 2 ? ' +' + (others.length - 2) : '');
    switch (cve.tier) {
      case 'technique+asset': return 'CTID maps it to ' + (own || 'the technique') + ' (the technique this tool assigned to this element); CISA names a product among ' + ranked.classLabel;
      case 'asset-in-scope': return 'CISA names a product among ' + ranked.classLabel + '; CTID maps it to ' + (list || 'another technique') + ' (in your adversaries’ scope, not this element’s technique)';
      case 'asset': return 'CISA names a product among ' + ranked.classLabel + '; CTID maps it to ' + (list || 'a technique') + ', outside your selected adversaries’ techniques — a product-class example only';
      default: return (ranked.techniqueOnly ? 'CTID maps it to ' + (own || 'this technique')
        : (ranked.classes && ranked.classes.length
          ? 'no KEV in the mapping names a product of this kind — CTID maps this one to ' + (own || 'the element’s technique') + ' (not product-specific)'
          : 'your label does not name a kind of product — CTID maps this one to ' + (own || 'the element’s technique') + ' (not product-specific)'));
    }
  }

  /**
   * The KEV examples for ONE STEP of an attack sequence or route — the same function for Threat Modeling and the Cyber
   * Simulation (AttackSurface.hopCves). Only CVEs CTID maps to THIS step's technique (exact ID): first those whose
   * CISA name is a product of one of the element's classes (tier 1, from the label's words only, so both tabs see the
   * same classes; a vendor the label names narrows them when it has any); if none, the technique-mapped ones (tier 4,
   * "not product-specific"). Never a CVE mapped to another technique. At most 3, newest first.
   *   node     { label }
   *   attackId 'T1190'
   *   kev      { cves: Map CVE → { name, techniques: Set(attackId) } }   (AttackSurface.kevIndexFrom…)
   * Returns { classes, vendor, tier: 1 | 4 | null, cves: [{ id, name, tier, match: 'product' | 'technique', cls }] }.
   */
  function hopRank(node, attackId, kev) {
    const classes = assetClassesOf({ label: node && node.label }, { ignoreIcon: true });
    const vendor = vendorOf(node);
    const out = { classes, vendor, tier: null, cves: [] };
    if (!attackId || !kev || !kev.cves || typeof kev.cves.forEach !== 'function') return out;
    const product = [], technique = [];
    kev.cves.forEach((c, id) => {
      const name = (c && c.name) || '';
      if (!name || EXCLUDE.test(name) || !c.techniques || !c.techniques.has(attackId)) return;
      const cls = classes.find(k => inClass(k, name));
      (cls ? product : technique).push({ id, name, cls: cls || null });
    });
    let pick = product;
    if (vendor && product.length) { const own = product.filter(x => x.name.toLowerCase().indexOf(vendor) !== -1); if (own.length) pick = own; }
    const tier = pick.length ? 1 : technique.length ? 4 : null;
    if (!pick.length) pick = technique;
    pick.sort((a, b) => newestFirst(a.id, b.id));
    out.tier = tier;
    out.cves = pick.slice(0, 3).map(x => ({ id: x.id, name: x.name, tier, match: tier === 1 ? 'product' : 'technique', cls: x.cls }));
    return out;
  }

  const NOT_CHECKED = 'Not checked against your asset — your diagram does not say which vendor or version you run.';

  global.CyberKev = { CLASSES, EXCLUDE, assetClassesOf, vendorOf, vendorDisplay, rankFor, hopRank, diversify, whyText, NOT_CHECKED };
})(typeof window !== 'undefined' ? window : this);
