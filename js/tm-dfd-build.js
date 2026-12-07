/*
 * tm-dfd-build.js — the rules that turn a diagram's geometry (a Scene, see tm-scene.js) into the
 * architecture-to-drawio-dfd skill's model.json (skill steps 1-3), with a decision record (rule, confidence, evidence,
 * the other readings) for every element, zone, flow, direction, type, label, context value and crown-jewel decision.
 *
 * Global `DfdBuild` (pure: no DOM, no eval, no network), so it runs in the build worker (js/tm-build-worker.js) and
 * in Node. A port of the prototype rules engine, unchanged in behaviour except for:
 *   - accounting: every shape, line and text of the Scene ends with exactly one fate (result.accounted);
 *   - the file's own statements win (type, crown_jewel yes/no, ai, purpose, sensitivity, auth, trust, direction=assumed:
 *     rule FILE-PROPERTY, confidence 1);
 *   - context hints fill only empty fields, always "(assumed …)";
 *   - crown-jewel proposals scored (proposeCrownJewels), at most 2 pre-ticked;
 *   - directionAssumed on every flow whose direction was assumed, with a question;
 *   - a line ending on a zone is joined to its most plausible member and asked, never dropped (F-ZONE-END-BEST);
 *   - the analyst's overrides (opts.overrides, keyed by scene id) are replayed as rule ANALYST, confidence 1.
 * Text in a diagram is data: no rule acts on what it asks; instruction-like text is an annotation.
 *
 * API:
 *   build(scene, opts) → {model, decisions, uncertainties, ignored, accounted, counts, stats}
 *       opts: {picture, overrides: {container, flowEnds, notFlow, direction, type, label, context, crownJewel, ai,
 *              addZoneAroundSystem}, busCap}. Throws (err.code 'too-large') for a scene too large to build here.
 *   toTM(skill, meta)                → the page's model (TMParse shape) from a skill model.json
 *   proposeCrownJewels(tmModel)      → [{id, label, score, why, tier, preticked}]
 *   contextHints(el, zoneLabel, flows) → {purpose?, sensitivity?, why}
 *   isDfdScene(scene, tmModel)       → {dfd, why, whyNot}: is it already a CSA/OWASP DFD (read it as drawn)?
 *   RULES, LEX (read-only)
 */
(function (global) {
  'use strict';


  // ------------------------------------------------------------------------------------------- lexicons
  // Each list is matched as whole words (with an optional plural s) against lower-cased text.
  const LEX = {
    // a container that marks a change in trust (skill §2 Zones)
    trust: ['dmz', 'demilitari[sz]ed', 'perimeter', 'vpc', 'vnet', 'virtual network', 'subnet', 'vlan', 'segment', 'enclave',
      'trust(ed)? zone', 'security zone', 'zone', 'boundary', 'internal', 'intranet', 'corporate', 'corp', 'enterprise network',
      'on-?prem(ise|ises)?', 'data ?cent(er|re)', 'ot', 'it', 'it/ot', 'ics', 'scada', 'operational technology', 'level \\d(\\.\\d)?',
      'purdue', 'cde', 'cardholder data environment', 'pci', 'in scope', 'out of scope', 'connected-to', 'third[- ]part(y|ies)',
      'partner', 'vendor', 'supplier', 'customer premises', 'tenant', 'tenancy', 'account', 'subscription', 'project',
      'sovereign', 'government', 'classified', 'restricted', 'secure', 'management network', 'mgmt', 'oob', 'out-of-band',
      'internet', 'public', 'private', 'external', 'edge', 'branch', 'head office', 'hq', 'office', 'site', 'plant', 'network',
      'lan', 'wan', 'cloud tenancy', 'landing zone', 'hub', 'spoke', 'saas', 'customer', 'bank', 'tier', 'layer', 'mesh'],
    // a container that only groups (skill §2: region, AZ, auto-scaling group, cluster of identical nodes, provider box)
    grouping: ['region', 'availability zone', 'az', 'auto ?scaling group', 'asg', 'scale ?set', 'vmss', 'node ?group', 'node ?pool',
      'placement group', 'kubernetes cluster', 'k8s cluster', 'eks cluster', 'aks cluster', 'gke cluster', 'cluster', 'replica ?set',
      'production line', 'line \\d+', 'rack', 'farm', 'pool', 'data lake', 'lakehouse', 'bronze', 'silver', 'gold'],
    provider: ['aws', 'aws cloud', 'amazon web services', 'azure', 'microsoft azure', 'google cloud', 'google cloud platform', 'gcp',
      'oracle cloud', 'oci', 'ibm cloud', 'alibaba cloud', 'cloud'],
    datastore: ['database', 'db', 'data ?base', 'data ?store', 'datastore', 'storage', 'bucket', 'blob', 'repository', 'repo',
      'registry', 'archive', 'data ?lake', 'lakehouse', 'warehouse', 'dwh', 'historian', 'file ?share', 'nas', 'san', 'sql',
      'postgres(ql)?', 'mysql', 'mariadb', 'oracle db', 'mongo(db)?', 'cosmos( db)?', 'dynamo(db)?', 'redis', 'cache', 'memcached',
      'elasticsearch', 'opensearch', 'index', 'queue', 'topic', 'kafka', 'event hub', 'pub/?sub', 'kinesis', 'stream', 'log', 'logs',
      'logging', 'siem', 'vault', 'key ?vault', 'kms', 'secrets?', 'backup', 'snapshot', 'ledger', 'records', 'table', 'tables',
      'feature store', 'vector (db|store|index)', 'bigquery', 'bigtable', 's3', 'gcs', 'efs', 'ebs', 'glacier', 'timestream',
      'sharepoint', 'onedrive', 'file server', 'fileserver', 'drive', 'tape', 'hsm'],
    entity: ['users?', 'customers?', 'clients?', 'shoppers?', 'patients?', 'citizens?', 'members?', 'staff', 'employees?',
      'admins?', 'administrators?', 'operators?', 'engineers?', 'analysts?', 'developers?', 'auditors?', 'clinicians?', 'actors?',
      'people', 'public', 'internet', 'partners?', 'vendors?', 'suppliers?', 'third[- ]part(y|ies)',
      'issuers?', 'card schemes?', 'agenc(y|ies)', 'regulators?', 'government', 'contractors?', 'browsers?', 'workers?',
      'mobile app', 'devices?', 'laptops?', 'pcs?', 'visitors?', 'guests?', 'consumers?', 'subscribers?', 'tenants?', 'residents?'],
    // ownership / outsideness: a component someone else runs
    outside: ['third[- ]part(y|ies)', 'external', 'partner', 'vendor', 'supplier', 'provider', 'saas', 'agency', 'regulator', 'bank',
      'scheme', 'acquirer', 'issuer', 'carrier', 'isp', 'internet', 'mssp', 'msp', 'managed service', 'outsourced', 'cloud provider',
      'apple', 'google', 'microsoft 365', 'salesforce', 'stripe', 'paypal', 'twilio', 'sendgrid', 'okta', 'merchants?',
      'payment processor', 'card processor', 'psp', 'card schemes?', 'clearing house'],
    // end-user devices in someone else's hands: entities, but less surely
    device: ['terminals?', 'pos', 'kiosks?', 'atms?', 'handsets?', 'smartphones?', 'phones?', 'tablets?'],
    // what a component does to data: a head noun from this list makes it a process
    process: ['server', 'service', 'services', 'app', 'application', 'api', 'gateway', 'portal', 'backend', 'frontend', 'bff', 'proxy',
      'load ?balancer', 'lb', 'alb', 'nlb', 'firewall', 'fw', 'waf', 'router', 'switch', 'cdn', 'front ?door', 'cloudfront', 'nat',
      'bastion', 'jump ?(host|box)', 'host', 'vm', 'engine', 'worker', 'function', 'lambda', 'controller', 'plc', 'rtu', 'hmi', 'scada server',
      'middleware', 'broker', 'bus', 'esb', 'scheduler', 'batch', 'etl', 'pipeline', 'dashboard', 'console', 'endpoint', 'agent',
      'sensor', 'edge', 'appliance', 'system', 'manager', 'directory', 'idp', 'identity provider', 'sso', 'hub', 'switchboard', 'processor',
      'tokeni[sz]ation', 'orchestrator', 'workstation', 'vpn', 'concentrator', 'ids', 'ips', 'siem server', 'relay', 'erp', 'crm'],
    cluster: ['platform', 'farm', 'pool', 'cluster', 'fleet', 'nodes', 'replicas', 'microservices', 'grid', 'swarm', 'x ?\\d+',
      '×\\s?\\d+'],
    ai: ['ai', 'ml', 'llm', 'genai', 'gen ai', 'model', 'models', 'inference', 'training', 'fine-?tuning', 'embedding', 'embeddings',
      'vector', 'feature store', 'mlops', 'agent', 'agents', 'copilot', 'gpt', 'openai', 'bedrock', 'sagemaker', 'vertex( ai)?',
      'azure ml', 'notebook', 'workbench', 'rag', 'prompt', 'machine learning', 'neural', 'classifier', 'recommendation engine'],
    sensitive: ['pii', 'personal data', 'personal', 'phi', 'health', 'patient', 'medical', 'clinical', 'pci', 'card', 'cardholder',
      'pan', 'payment', 'financial', 'account', 'credentials?', 'passwords?', 'secrets?', 'keys?', 'tokens?', 'certificates?',
      'hsm', 'classified', 'confidential', 'restricted', 'secret', 'sensitive', 'highly sensitive', 'biometric', 'identity',
      'customer data', 'records', 'gdpr', 'hipaa', 'salary', 'hr', 'ledger', 'transactions?'],
    auth: ['oauth ?2?(\\.0)?', 'oidc', 'openid connect', 'saml', 'sso', 'mfa', '2fa', 'mtls', 'mutual tls', 'client cert(ificate)?s?',
      'kerberos', 'ldap', 'active directory', 'ad', 'entra( id)?', 'aad', 'azure ad', 'iam', 'api ?keys?', 'jwt', 'cert pinning',
      'ssh keys?', 'vpn', 'radius', 'tacacs', 'pki'],
    crown: ['crown[- ]jewels?', 'highly sensitive', 'most sensitive', 'critical asset', 'key asset', 'mission[- ]critical'],
    legend: ['legend', 'key', 'diagram key', 'notation', 'symbols'],
    titleblock: ['rev(ision)?', 'version', 'v\\d+(\\.\\d+)*', 'owner', 'author', 'drawn by', 'approved( by)?', 'date', 'classification',
      'sheet', 'page \\d+', 'doc(ument)? (no|number|id)', 'status', 'confidential', 'internal', 'draft', 'reviewed'],
  };
  const RE = {};
  for (const [k, list] of Object.entries(LEX)) RE[k] = new RegExp('(^|[^a-z0-9])(' + list.join('|') + ')s?(?=[^a-z0-9]|$)', 'i');
  const hits = (k, text) => { const m = RE[k].exec(String(text || '').toLowerCase()); return m ? m[2] : null; };
  const allHits = (k, text) => {
    const re = new RegExp(RE[k].source, 'gi'), out = [];
    let m; const s = String(text || '').toLowerCase();
    while ((m = re.exec(s))) { out.push(m[2]); re.lastIndex = m.index + m[0].length; }
    return [...new Set(out)];
  };

  // Vendor stencil / image names (draw.io shape=mxgraph.aws4.*, azure2 image paths, gcp2, cisco, office, kubernetes; pptx
  // picture names and alt text use the same words). First match wins; tested on the lower-cased name.
  const ICON_RULES = [
    { re: /actor|umlactor|stickman|person|people|\busers?\b|standing_man|user_?alt|customer|employee|client(?!_vpn)|mobile_client|traditional_server_user/, type: 'entity', why: 'person icon' },
    { re: /internet(_alt\d?)?\b|\bcloud(_alt)?$|storage\.cloud|generic_building|building|office_building|corporate_data_center_external|third_party/, type: 'entity', why: 'internet / organisation icon' },
    { re: /\b(pc|laptop|workstation_user|mobile_device|smartphone|tablet|desktop)\b|computers_and_peripherals\.pc/, type: 'entity', why: 'end-user device icon' },
    { re: /\b(rds|aurora|dynamodb|documentdb|neptune|redshift|timestream|keyspaces|elasticache|memorydb|qldb|s3|glacier|efs|ebs|fsx|backup|kinesis(_data_streams)?|msk|sqs|sns|eventbridge_?bus|secrets_manager|kms|cloudhsm|ecr|lake_formation|opensearch|cloudtrail|cloudwatch_logs?)\b/, type: 'datastore', why: 'AWS storage / database / queue / key-store service' },
    { re: /sql_database|sql_server|sql_managed|cosmos|storage_accounts?|blob|data_lake|synapse|key_vaults?|recovery_services_vaults?|log_analytics|event_hubs?|service_bus|cache_redis|managed_hsm|container_registr/, type: 'datastore', why: 'Azure storage / database / key-store service' },
    { re: /cloud_storage|bigquery|bigtable|cloud_sql|spanner|firestore|datastore|memorystore|pubsub|container_registry|artifact_registry|logging|secret_manager|cloud_kms|filestore/, type: 'datastore', why: 'Google Cloud storage / database / queue service' },
    { re: /relational_database|storage\.|database|\bdb\b|disk|tape|file_?server|fileserver|nas\b|san\b|sharepoint|onedrive|historian|repository|registry/, type: 'datastore', why: 'storage icon' },
    { re: /lambda|ec2|ecs|eks|fargate|elastic_beanstalk|api_gateway|cloudfront|elastic_load_balancing|alb|nlb|waf|shield|nat_gateway|transit_gateway|vpn_gateway|direct_connect|route_53|cognito|iot_core|greengrass|sagemaker|bedrock|step_functions|glue|emr|athena|managed_service_for_grafana/, type: 'process', why: 'AWS compute / network / security service' },
    { re: /app_services?|function_apps?|virtual_machines?|kubernetes|aks|front_doors?|application_gateway|firewalls?|virtual_network_gateways?|entra|active_directory|api_management|logic_apps|machine_learning|teams|exchange/, type: 'process', why: 'Azure compute / network / identity service' },
    { re: /cloud_dataflow|cloud_functions|cloud_run|compute_engine|app_engine|gke|kubernetes_engine|cloud_endpoints|apigee|cloud_load_balancing|cloud_armor|machine_learning|vertex|datalab|cloud_composer|dataproc/, type: 'process', why: 'Google Cloud compute / network service' },
    { re: /firewall|router|switch|access_point|wireless|load_balancer|proxy|gateway|server|workstation|programmable_logic_controller|plc|hmi|printer|lock|vpn|controller|sensor/, type: 'process', why: 'network / compute / OT device icon' },
  ];
  const ICON_AI = /sagemaker|bedrock|machine_learning|vertex|datalab|cloud_machine_learning|ai_platform|cognitive|openai|comprehend|rekognition|textract/;

  // ------------------------------------------------------------------------------------------- geometry
  const TS = global.TMScene || (typeof require === 'function' ? require('./tm-scene.js') : null);
  if (!TS) throw new Error('tm-dfd-build.js needs tm-scene.js loaded first');
  const { polyDist, boxPolyDist, rayHit, bboxOf, union } = TS;
  const C = b => ({ x: b.x + b.w / 2, y: b.y + b.h / 2 });
  const area = b => b.w * b.h;
  const inside = (b, p, pad = 0) => p.x >= b.x - pad && p.x <= b.x + b.w + pad && p.y >= b.y - pad && p.y <= b.y + b.h + pad;
  const encloses = (a, b, pad = 1) => b.x >= a.x - pad && b.y >= a.y - pad && b.x + b.w <= a.x + a.w + pad && b.y + b.h <= a.y + a.h + pad;
  const boxDist = (b, p) => Math.hypot(Math.max(b.x - p.x, 0, p.x - b.x - b.w), Math.max(b.y - p.y, 0, p.y - b.y - b.h));
  const borderDist = (b, p) => (inside(b, p) ? Math.min(p.x - b.x, b.x + b.w - p.x, p.y - b.y, b.y + b.h - p.y) : boxDist(b, p));
  const P = a => ({ x: a[0], y: a[1] });

  const median = a => { const s = a.slice().sort((x, y) => x - y); return s.length ? s[Math.floor(s.length / 2)] : 0; };
  const clean = s => String(s || '').replace(/\s+/g, ' ').trim();
  const NUMBER = /^\s*[(#]?[A-Z]?\d{1,3}[.)]?\s*$/i;
  const STAR = /[★☆⭐✪✯✭]|\(\s*cj\s*\)|^\*|\*\s*$/;
  const STAR_STRIP = /\s*([★☆⭐✪✯✭]|\(\s*cj\s*\)|\*)\s*/g;
  // in a picture only a real star glyph or "(CJ)" marks; '*' and '☆' are what OCR makes of a drawn star (asked)
  const STAR_PICTURE = /[★⭐✪✯✭]|\(\s*cj\s*\)/;
  const STAR_PICTURE_STRIP = /\s*([★⭐✪✯✭]|\(\s*cj\s*\))\s*/g;
  const pct = c => (c <= 1 ? c * 100 : c);
  // the members a line from outside a zone most plausibly enters through
  const EDGE_DEVICE = /(^|[^a-z])(gateways?|firewalls?|fw|ngfw|wafs?|load ?balancers?|load_balancers?|lb|alb|nlb|elb|prox(y|ies)|vpns?|ingress)([^a-z]|$)/;

  // ------------------------------------------------------------------------------------------- the rules
  const LIMIT = { shapes: 600, lines: 500, texts: 1500, cvShapes: 300, ocrTexts: 3 };
  const now = () => (typeof performance !== 'undefined' && performance.now ? performance.now() : Date.now());
  /** Too large or too noisy to build in the browser: a message, or null. */
  function tooLarge(scene) {
    const n = k => ((scene && scene[k]) || []).length;
    const ocr = ((scene && scene.texts) || []).filter(t => /^o/.test(String(t.id))).length;
    const cv = ((scene && scene.shapes) || []).filter(s => /^c/.test(String(s.id))).length;
    if (n('shapes') > LIMIT.shapes || n('lines') > LIMIT.lines || n('texts') > LIMIT.texts || (ocr < LIMIT.ocrTexts && cv > LIMIT.cvShapes)) {
      return `This diagram is too large or too noisy to rebuild in the browser (${n('shapes')} shapes, ${n('lines')} lines). `
        + 'Decompose it by hand, export it as .drawio, or read it with Claude.';
    }
    return null;
  }

  function build(sceneIn, opts = {}) {
    const started = now();
    const big = tooLarge(sceneIn);
    if (big) { const e = new Error(big); e.code = 'too-large'; throw e; }
    const scene = JSON.parse(JSON.stringify(sceneIn));
    const OV = sanitizeOverrides(opts.overrides);
    const decisions = [];
    let dn = 0;
    /** One decision: what was decided, by which rule, on what evidence, how sure, and the other readings. */
    const decide = (subject, field, value, rule, conf, evidence, alternatives = [], ask = null) => {
      // tier: what answering it changes — the threat model's structure, text to fill in, or an OCR spelling to check
      const tier = field === 'spelling' || field === 'ocrReading' ? 'spelling'
        : (field === 'label' && (subject.kind !== 'element' || rule === 'E-UNNAMED')) || /^context/.test(field) ? 'fill' : 'model';
      const d = { id: 'd' + (++dn), subject, field, value, rule, conf: Math.round(conf * 100) / 100, evidence, alternatives, ask, tier, refs: { scene: [] } };
      decisions.push(d);
      return d;
    };
    const ignored = [];
    const ignore = (kind, ref, why, rule, conf = 0.9) => { ignored.push({ kind, ref, what: kind, rule, why }); decide({ kind, ref }, 'ignored', true, rule, conf, [why]); };

    const textsAll = scene.texts || [];
    const shapes = scene.shapes || [], texts = textsAll.filter(t => clean(t.text)), lines = scene.lines || [];
    for (const t of texts) t.text = clean(t.text);
    // the file may attach text to a shape (draw.io value, pptx txBody): split it into lines kept on the shape
    for (const s of shapes) s.lines = String(s.text || '').split(/\n/).map(clean).filter(Boolean);
    for (const l of lines) l.label = clean(l.text);
    const page = scene.page || { w: Math.max(...shapes.map(s => s.x + s.w), 1), h: Math.max(...shapes.map(s => s.y + s.h), 1) };
    const pageArea = page.w * page.h;

    // Scale: the typical node size sets every tolerance, so the rules work in px, EMU or points alike.
    const smallish = shapes.filter(s => !s.container && area(s) < pageArea / 40 && s.w > 4 && s.h > 4);
    const unit = Math.max(8, median(smallish.map(s => Math.min(s.w, s.h))) || 40);   // ≈ an icon's side
    const fontPx = median(texts.map(t => t.size || t.h / 1.25)) || unit / 4;
    const TOL = {
      glue: Math.max(6, 0.3 * unit),          // a line end this close to a node's box is on it
      gluePicture: Math.max(10, 0.45 * unit), // … looser for pictures (OCR/CV: strokes under arrowheads, halos)
      junction: Math.max(3, 0.12 * unit),     // a line end this close to another line is a T-junction (bus); ×2 for pictures
      captionGap: Math.max(1.0 * unit, 3 * fontPx), // a caption's top within this below an icon
      labelNear: Math.max(1.6 * fontPx, 0.45 * unit), // a flow label's box within this of its line
      zoneTitleBand: Math.max(2.2 * fontPx, 0.5 * unit),
      badge: 0.6 * unit,                       // filled square this small at a container's corner is its badge
    };
    const isPicture = !!opts.picture || (scene.source || {}).kind === 'raster';
    const glueTol = isPicture ? TOL.gluePicture : TOL.glue;
    const isFileGeom = ['drawio', 'pptx'].includes((scene.source || {}).kind);   // icons are their cells' boxes
    // a PowerPoint slide's flow badges, legends of flows and zones, and zone sub-titles (SPEC4 R2-R4)
    const isPptx = (scene.source || {}).kind === 'pptx';
    if (isPicture) TOL.junction *= 2;

    // OCR slips ("Fcature Store", "ModeI Registry") would hide lexicon words: for a picture, words are matched against
    // the lexicons' own words allowing one character's difference (words of five letters or more)
    const VOCAB = [...new Set(Object.values(LEX).flat().flatMap(w => w.split(/[^a-z]+/)).filter(w => w.length >= 5))];
    const ocrFix = text => (!isPicture ? text : String(text).replace(/[A-Za-z0-9]{5,}/g, w => {
      const lw = w.toLowerCase().replace(/0/g, 'o').replace(/1/g, 'l').replace(/5/g, 's');
      if (VOCAB.includes(lw)) return lw;
      const near = VOCAB.filter(v => Math.abs(v.length - lw.length) <= 1 && lev(v, lw) <= 1);
      return near.length === 1 ? near[0] : w;
    }));
    // ---- 1. regions to ignore: legends, title blocks, the page title, free annotations
    const textUsed = new Map();   // text id -> what took it
    const shapeRole = new Map();  // shape id -> 'legend' | 'titleblock' | 'badge' | 'header' | 'node' | 'container' | 'frame' | 'decoration'
    const lineRole = new Map();   // line id -> 'legend' | 'leader' | 'boundary' | 'flow'
    const legends = [];
    // A slide's heading that only names what a legend explains ("Data Flows", "Trust Zones", "Connectors") is also a
    // diagram's title, a zone's or a component's name: it makes a legend only when the region holds rows of samples
    // (a short line, a small shape or a badge, then its text) for at least half its text, two rows when no box is drawn
    // round it, and no component (SPEC4 R3).
    const headingOnly = text => isPptx && !isLegendTitle(text) && isLegendHeading(text);
    // a row's sample shape: a flow badge, or a swatch with no text of its own, small or flat (about the row's height,
    // a few times as wide). A component's icon (a can, a picture, a cloud, a person) is a sample only beside a notation
    // word ("Data store"): beside a name it is a component listed with its name.
    const SWATCH = ['rect', 'roundrect', 'ellipse', 'doubleellipse', 'star', 'other'];
    const sampleShape = (o, t) => (o.lines.length ? BADGE.test(clean(o.text)) : !o.group && (SWATCH.includes(o.kind) || PARSE_NOTATION.test(t.text)))
      && (Math.max(o.w, o.h) <= Math.max(2.5 * t.h, 0.75 * unit) || (o.h <= 1.6 * t.h && o.w <= 5 * t.h));
    // a line joining two shapes of the region is a flow between them, never a sample
    const joinsTwo = (l, inS) => {
      const at = q => inS.find(o => !(o.lines.length && BADGE.test(clean(o.text))) && inside(o, P(q), TOL.glue));
      const a = at(l.pts[0]), b = at(l.pts[l.pts.length - 1]);
      return !!a && !!b && a !== b;
    };
    // a row of the flows legend written as text: "3  Web → App  orders" (its number in its own text) or "Web → App"
    const arrowRow = t => ARROW_RE.test(t.text) && /\w/.test(t.text.split(ARROW_SPLIT)[0] || '');
    const legendShown = (region, titleId, boxId) => {
      const inR = o => inside(region, C(o));
      if (shapes.some(o => o.id !== boxId && inR(o) && ((o.group && !o.group.captionless) || (o.lines.length && !BADGE.test(clean(o.text)))))) return false;
      const inT = texts.filter(t => t.id !== titleId && inR(t));
      const inS = shapes.filter(o => o.id !== boxId && inR(o));
      const inL = lines.filter(l => l.pts.every(q => inside(region, P(q), 2)));
      // a legend joins nothing: a line between two of its shapes is a flow inside a zone
      if (inL.some(l => joinsTwo(l, inS))) return false;
      const rows = inT.filter(t => {
        const cy = C(t).y, row = o => Math.abs(C(o).y - cy) <= Math.max(t.h, 0.3 * unit) && C(o).x < t.x;
        return inL.some(l => row(bboxOf(l.pts))) || inS.some(o => row(o) && sampleShape(o, t))
          || inT.some(g => g !== t && row(g) && g.text.length <= 3) || arrowRow(t);
      });
      return rows.length >= (boxId ? 1 : 2) && rows.length >= 0.5 * inT.length;
    };
    for (const t of texts) {
      if (!isLegendTitle(t.text) && !headingOnly(t.text)) continue;
      // the legend's box: the smallest shape round the title under a quarter of the page; else the text and samples
      // stacked under it, up to a gap of three lines
      const crossing = region => lines.some(l => { const a = P(l.pts[0]), b = P(l.pts[l.pts.length - 1]); return inside(region, a) !== inside(region, b); });
      const boxes = shapes.filter(s => inside(s, C(t)) && area(s) < pageArea / 4 && area(s) > area(t)).sort((a, b) => area(a) - area(b));
      // in a picture, a small box the reader made from the samples can hold the title's centre: the legend's frame holds
      // the whole title, and no line leaves it (the next larger box is tried)
      let box = !isPicture ? boxes[0] : boxes.filter(s => encloses(s, t, Math.max(3, 0.3 * t.h))).find(s => !crossing(s)) || boxes[0];
      let region = box ? { x: box.x, y: box.y, w: box.w, h: box.h } : null;
      if (!region) {
        region = { x: t.x - t.h, y: t.y, w: t.w + t.h, h: t.h };
        for (let grown = true; grown;) {
          grown = false;
          for (const o of [...texts, ...lines.map(l => ({ id: l.id, ...bboxOf(l.pts) }))]) {
            if (o.id === t.id || encloses(region, o)) continue;
            const near = o.y >= region.y && o.y <= region.y + region.h + 3 * t.h && o.x <= region.x + Math.max(region.w, 6 * unit) && o.x + o.w >= region.x - t.h;
            if (near && o.w < page.w / 3) { region = union(region, o); grown = true; }
          }
        }
      }
      // a legend joins nothing: no line crosses its edge with one end in it and one far out
      if (crossing(region)) { decide({ kind: 'text', ref: t.id }, 'legend', false, 'L-LEGEND-CROSSED', 0.6, [`"${t.text}" looks like a legend title but a line leaves its box`]); continue; }
      if (headingOnly(t.text) && !legendShown(region, t.id, box ? box.id : null)) continue;
      legends.push({ title: t, region, box, entries: [] });
      textUsed.set(t.id, 'legend');
      if (box) shapeRole.set(box.id, 'legend');
    }
    for (const s of shapes) {   // a box whose own text is the title (draw.io / pptx: the legend container's label)
      if (!s.lines.length || !(isLegendTitle(s.lines[0]) || headingOnly(s.lines[0])) || area(s) > pageArea / 4) continue;
      // (a grouped icon's caption names a component: "Dataflow", "Connectors")
      if (s.group && !s.group.captionless) continue;
      const region = { x: s.x, y: s.y, w: s.w, h: s.h };
      const crosses = lines.some(l => { const a = P(l.pts[0]), b = P(l.pts[l.pts.length - 1]); return inside(region, a) !== inside(region, b); });
      if (crosses) continue;
      if (headingOnly(s.lines[0]) && !legendShown(region, s.id, s.id)) continue;
      legends.push({ title: { id: s.id, text: s.lines[0] }, region, box: s, entries: [] });
      shapeRole.set(s.id, 'legend');
    }
    // a slide's legend with no heading (SPEC4 R3): a box holding three or more rows, each a sample (a short line, a small
    // shape or a badge) followed by its text, nearly all its text in such rows, no component in it and no line leaving it
    if (isPptx) {
      for (const box of shapes) {
        if (shapeRole.has(box.id) || box.group || box.lines.length || area(box) >= pageArea / 4 || legends.some(L => encloses(L.region, box, 2))) continue;
        const inT = texts.filter(t => !textUsed.has(t.id) && encloses(box, t, 2));
        if (inT.length < 3) continue;
        const inS = shapes.filter(o => o !== box && encloses(box, o, 2));
        if (inS.some(o => (o.group && !o.group.captionless) || area(o) > area(box) / 4)) continue;
        const inL = lines.filter(l => l.pts.every(q => inside(box, P(q), 2)));
        if (inL.some(l => joinsTwo(l, inS))) continue;
        const rowed = t => {
          const cy = C(t).y, row = o => Math.abs(C(o).y - cy) <= Math.max(t.h, 0.3 * unit) && C(o).x < t.x;
          return inL.some(l => row(bboxOf(l.pts))) || inS.some(o => row(o) && sampleShape(o, t));
        };
        const rows = inT.filter(rowed);
        if (rows.length < 3 || rows.length < 0.8 * inT.length) continue;
        if (lines.some(l => { const a = P(l.pts[0]), b = P(l.pts[l.pts.length - 1]); return inside(box, a) !== inside(box, b); })) continue;
        legends.push({ title: { id: box.id, text: '(a legend with no heading)' }, region: { x: box.x, y: box.y, w: box.w, h: box.h }, box, entries: [] });
        shapeRole.set(box.id, 'legend');
      }
    }
    const inLegend = b => legends.some(L => encloses(L.region, b, 2) || inside(L.region, C(b)));
    for (const L of legends) {
      // entries: a sample (line, swatch shape, star/number glyph) followed by its text on the same row
      const rowTexts = texts.filter(t => t !== L.title && inside(L.region, C(t)));
      for (const t of rowTexts) {
        textUsed.set(t.id, 'legend');
        const cy = C(t).y, row = o => Math.abs(C(o).y - cy) <= Math.max(t.h, unit * 0.3) && C(o).x < t.x;
        // the sample on the row's own line: the nearest to its middle (rows close together share the tolerance), then
        // the nearest before the text
        const dy = o => Math.round(Math.abs(C(o).y - cy) / Math.max(1, 0.25 * t.h));
        const ln = lines.filter(l => inside(L.region, P(l.pts[0])) && row(bboxOf(l.pts))).sort((a, b) => dy(bboxOf(a.pts)) - dy(bboxOf(b.pts)) || bboxOf(b.pts).x - bboxOf(a.pts).x)[0];
        const sw = shapes.filter(s => s.id !== (L.box || {}).id && inside(L.region, C(s)) && row(s)).sort((a, b) => dy(a) - dy(b) || b.x - a.x)[0];
        const glyph = rowTexts.filter(g => g !== t && row(g) && g.text.length <= 3).sort((a, b) => dy(a) - dy(b) || b.x - a.x)[0];
        const e = { text: t.text, ref: t.id };
        if (ln) e.line = { dashed: !!ln.dashed, arrow: !!(ln.arrowStart || ln.arrowEnd), color: ln.color, width: ln.width, ref: ln.id };
        else if (glyph) e.glyph = glyph.text;
        else if (isPptx && sw && BADGE.test(clean(sw.text))) { e.glyph = clean(sw.text); e.badge = true; e.parts = t.parts; }   // a flow badge's sample: the row says what that flow is
        else if (sw && sw.kind === 'star') e.glyph = '★';   // a drawn star (a picture's): the sample of a mark, not a box's
        else if (sw) e.swatch = { dashed: !!sw.dashed, fill: sw.fill, stroke: sw.stroke, kind: sw.kind, ref: sw.id };
        if (e.line || e.glyph || e.swatch) L.entries.push(e);
        else if (/^\s*(F|#)?\d{1,3}\b/.test(t.text)) L.entries.push(Object.assign(e, { number: +/\d+/.exec(t.text)[0] }));
      }
      for (const s of shapes) if (s !== L.box && inside(L.region, C(s))) shapeRole.set(s.id, 'legend');
      for (const l of lines) if (l.pts.every(p => inside(L.region, P(p), 2))) lineRole.set(l.id, 'legend');
      ignore('legend', L.title.id, `legend "${L.title.text}" with ${L.entries.length} entries: its samples are not part of the system`, 'L-LEGEND', 0.9);
    }
    const legendSays = { dashedLine: null, plainLine: null, arrowLine: null, star: false, zoneSwatches: [], groupSwatches: [], numbers: new Map(), marks: new Map() };
    for (const L of legends) for (const e of L.entries) {
      if (isPptx && ((e.glyph && BADGE.test(e.glyph)) || e.number != null)) {
        const mark = e.glyph || String(e.number);
        const text = e.glyph ? e.text : e.text.replace(/^\s*(F|#)?\d{1,3}\s*[-–:.)]?\s*/, '');
        if (!legendSays.marks.has(markKey(mark))) legendSays.marks.set(markKey(mark), Object.assign(legendRow(text, e.glyph ? e.parts : null), { mark, ref: e.ref }));
        if (e.badge) continue;
      }
      if (e.line && e.line.dashed) legendSays.dashedLine = e.text;
      else if (e.line && !e.line.arrow) legendSays.plainLine = e.text;
      else if (e.line) legendSays.arrowLine = e.text;
      if (e.glyph && STAR.test(e.glyph) && hits('crown', e.text)) legendSays.star = true;
      if (e.swatch) (hits('grouping', e.text) && !hits('trust', e.text) ? legendSays.groupSwatches : legendSays.zoneSwatches).push(e);
      if (e.number != null) legendSays.numbers.set(e.number, e.text.replace(/^\s*(F|#)?\d{1,3}\s*[-–:.)]?\s*/, ''));
    }

    // title blocks: boxes in the page's outer band whose texts read like revision / owner / classification rows. A filled
    // strip along a container's top edge is that container's header, never a title block ("Internal Zone (Prod VPC)")
    const band = (b) => b.y > page.h * 0.75 || b.y + b.h < page.h * 0.2 || b.x > page.w * 0.7;
    const headerStrip = (s) => {
      const near = Math.max(3, 0.15 * unit);
      return s.h <= 2.5 * unit && shapes.some(o => o !== s && Math.abs(o.x - s.x) <= near && Math.abs(o.y - s.y) <= near && Math.abs(o.w - s.w) <= near && o.h > 3 * s.h);
    };
    const inHeader = (t) => shapes.some(s => inside(s, C(t)) && headerStrip(s));
    const tbTexts = texts.filter(t => !textUsed.has(t.id) && band(t) && hits('titleblock', t.text) && !inHeader(t));
    for (const t of tbTexts) {
      const box = shapes.find(s => inside(s, C(t)) && area(s) < pageArea / 8 && !hasNodeInside(s));
      // the whole stack of boxes / lines it sits in
      const tol = Math.max(3, 0.15 * unit);
      const stack = [];
      if (box) {   // the boxes stacked edge to edge with it, same left edge and width
        stack.push(box);
        for (let grown = true; grown;) {
          grown = false;
          for (const s of shapes) {
            if (stack.includes(s) || shapeRole.has(s.id) || Math.abs(s.x - box.x) > tol || Math.abs(s.w - box.w) > tol) continue;
            if (stack.some(b => Math.abs(s.y - (b.y + b.h)) <= tol || Math.abs(b.y - (s.y + s.h)) <= tol)) { stack.push(s); grown = true; }
          }
        }
      }
      if (!box && !(t.size && t.size <= fontPx * 1.05)) continue;
      for (const s of stack) {
        shapeRole.set(s.id, 'titleblock');
        for (const u of texts) if (inside(s, C(u)) && !textUsed.has(u.id)) textUsed.set(u.id, 'titleblock');
      }
      if (!box) textUsed.set(t.id, 'titleblock');
    }
    const tbShapes = shapes.filter(s => !shapeRole.has(s.id) && band(s) && s.lines.some(l => hits('titleblock', l)) && area(s) < pageArea / 8 && !headerStrip(s));
    for (const box of tbShapes) {
      const tol = Math.max(3, 0.15 * unit);
      const stack = [box];
      for (let grown = true; grown;) {
        grown = false;
        for (const s of shapes) {
          if (stack.includes(s) || shapeRole.has(s.id) || Math.abs(s.x - box.x) > tol || Math.abs(s.w - box.w) > tol) continue;
          if (stack.some(b => Math.abs(s.y - (b.y + b.h)) <= tol || Math.abs(b.y - (s.y + s.h)) <= tol)) { stack.push(s); grown = true; }
        }
      }
      for (const s of stack) shapeRole.set(s.id, 'titleblock');
      tbTexts.push({ id: box.id, text: box.lines.join(' / ') });
    }
    if (tbTexts.length) ignore('titleblock', tbTexts.map(t => t.id).join(','), `title block (${tbTexts.slice(0, 3).map(t => `"${t.text}"`).join(', ')}…)`, 'L-TITLEBLOCK', 0.8);

    // the page title: the biggest text in the top band, outside every large box
    const bigs = texts.filter(t => !textUsed.has(t.id) && (t.size || t.h) >= 1.4 * fontPx && t.y < page.h * 0.15
      && !shapes.some(s => area(s) > 4 * unit * unit && inside(s, C(t))));
    const title = bigs.sort((a, b) => (b.size || b.h) - (a.size || a.h))[0];
    if (title) { textUsed.set(title.id, 'title'); decide({ kind: 'model', ref: 'name' }, 'name', title.text, 'L-TITLE', 0.8, [`largest text at the top: "${title.text}"`]); }

    function hasNodeInside(s) { return shapes.some(o => o !== s && area(o) < area(s) / 4 && encloses(s, o) && o.kind === 'image'); }

    // ---- 2. shapes: decorations, containers, nodes
    const live = shapes.filter(s => !shapeRole.has(s.id) && s.w > 2 && s.h > 2);
    // a container: the file says so, or it is drawn round other shapes (icons / boxes) and is much bigger than a node
    const holdsShapes = s => live.some(o => o !== s && area(o) < area(s) * 0.6 && inside(s, C(o)) && !(o.kind === 'rect' && !o.lines.length && o.filled && area(o) < TOL.badge * TOL.badge * 1.5));
    for (const s of live) {
      // a container's badge: a small filled square at its top-left corner with nothing on it
      const near = Math.max(3, 0.15 * unit);
      const host = live.find(o => o !== s && area(o) > 16 * area(s) && Math.abs(o.x - s.x) <= near && Math.abs(o.y - s.y) <= near);
      if (host && s.filled && !s.lines.length && !s.icon && Math.max(s.w, s.h) <= TOL.badge * 1.2) { shapeRole.set(s.id, 'badge'); continue; }
      // a swimlane header: a filled strip along a container's top edge, as wide as it
      const lane = live.find(o => o !== s && Math.abs(o.x - s.x) <= near && Math.abs(o.y - s.y) <= near && Math.abs(o.w - s.w) <= near && o.h > 3 * s.h);
      if (lane && s.h <= 2.5 * unit) { shapeRole.set(s.id, 'header'); lane.header = s; continue; }
    }
    for (const s of live) {
      if (shapeRole.has(s.id)) continue;
      const fileSays = !!s.container;
      const big = area(s) >= 6 * unit * unit;
      if (fileSays || (big && !s.group && holdsShapes(s) && ['rect', 'roundrect', 'other'].includes(s.kind))) shapeRole.set(s.id, 'container');
      else shapeRole.set(s.id, 'node');
    }
    const containers = live.filter(s => shapeRole.get(s.id) === 'container');
    let nodes = live.filter(s => shapeRole.get(s.id) === 'node');

    // numbered markers and stars: small shapes carrying only a number or a star are markers, not components
    const markers = [];
    for (const s of nodes.slice()) {
      const txt = s.lines.join(' ') || clean(texts.filter(t => !textUsed.has(t.id) && inside(s, C(t))).map(t => t.text).join(' '));
      const small = Math.max(s.w, s.h) <= 0.75 * unit;
      // (a slide's flow badge: a small round or rounded shape with a short mark, "1", "6a", "B", on a line or where line
      // ends meet: never a component)
      // (the slide reader marks the badges it joined lines through, by the same test; a letter and a number, "R1",
      // "S3", is a badge only when it marked it: the slide lists that mark)
      const badge = isPptx && !s.group && (s.badge || (BADGE.test(txt) && !WEAK_MARK.test(txt) && ['ellipse', 'octagon', 'rect', 'roundrect'].includes(s.kind)
        && Math.max(s.w, s.h) <= 1.6 * Math.min(s.w, s.h) && (small || Math.max(s.w, s.h) <= 3 * fontPx)))
        && lines.some(l => boxPolyDist(s, l.pts) <= 0.5 * Math.max(s.w, s.h));
      // (on a slide, a short name such as "R1" or "S3" that lines end at, not marked a badge, is a component)
      const named = isPptx && !badge && WEAK_MARK.test(txt) && lines.some(l => [l.pts[0], l.pts[l.pts.length - 1]].some(q => inside(s, P(q), TOL.glue)));
      if ((s.kind === 'star') || badge || (small && !named && ['ellipse', 'octagon', 'rect', 'roundrect'].includes(s.kind) && NUMBER.test(txt))) {
        markers.push({ s, text: txt, star: s.kind === 'star' || STAR.test(txt), badge });
        shapeRole.set(s.id, 'marker');
        for (const t of texts) if (inside(s, C(t))) textUsed.set(t.id, 'marker');
      }
    }
    nodes = nodes.filter(s => shapeRole.get(s.id) === 'node');

    // ---- 3. names: text attached by the file, text inside a box, an icon's caption beside it
    const el = new Map();   // node id -> element draft
    for (const s of nodes) el.set(s.id, { s, labelLines: [], purposeLines: [], ev: [], conf: 1 });
    // text inside a box node (not an icon: text over a picture is unusual, but a caption is often drawn inside a tile)
    for (const t of texts) {
      if (textUsed.has(t.id)) continue;
      const host = nodes.filter(s => !s.group && (encloses(s, t, Math.max(2, 0.1 * t.h)) || (inside(s, C(t)) && s.kind !== 'image'))).sort((a, b) => area(a) - area(b))[0];
      if (!host || host.kind === 'image') continue;
      el.get(host.id).inside = (el.get(host.id).inside || []).concat(t);
      textUsed.set(t.id, 'name:' + host.id);
    }
    for (const e of el.values()) {
      if (e.s.lines.length) {
        split(e, e.s.lines, 'file');
        if (e.s.group) e.ev.push(`a PowerPoint group${e.s.group.name ? ` "${e.s.group.name}"` : ''} of ${e.s.group.parts} shapes: an icon and its caption, one component`);
        continue;
      }
      if (e.inside) { split(e, e.inside.sort((a, b) => a.y - b.y || a.x - b.x).map(t => t), 'inside'); }
    }
    // container titles, before captions take the text near icons
    const zoneDraft = new Map();
    const nodeIn = s => nodes.filter(n => area(n) < area(s) && inside(s, C(n)));
    for (const s of containers) {
      // title: attached text, the header's text, else free text along its top or bottom edge
      let title = s.lines[0] || '', how = title ? 'file' : '', titleId = null;
      if (!title && s.header && s.header.lines.length) { title = s.header.lines.join(' '); how = 'header'; }   // the strip's own text (a deck)
      if (!title && s.header) {
        const t = texts.find(u => !textUsed.has(u.id) && inside(s.header, C(u)));
        if (t) { title = t.text; textUsed.set(t.id, 'zone:' + s.id); how = 'header'; titleId = t.id; }
      }
      if (!title) {
        // the text along its top (or bottom) edge; less likely when it sits where an icon's caption or a line's label would
        const capLike = u => nodes.some(n => n.kind === 'image' && Math.abs(C(u).x - C(n).x) <= n.w && u.y - (n.y + n.h) >= -0.4 * u.h && u.y - (n.y + n.h) <= TOL.captionGap);
        const lineLike = u => lines.some(l => boxPolyDist(u, l.pts) <= 0.5 * TOL.labelNear);
        const cands = texts.filter(u => !textUsed.has(u.id) && inside(s, C(u)) && !nodes.some(n => inside(n, C(u))))
          .map(u => ({ u, d: Math.min(Math.abs(u.y - s.y), Math.abs(s.y + s.h - u.y - u.h) + 0.3 * TOL.zoneTitleBand) }))
          .filter(x => x.d <= TOL.zoneTitleBand * 1.3 && !containers.some(o => o !== s && area(o) < area(s) && inside(o, C(x.u))))
          .map(x => Object.assign(x, { score: x.d + (capLike(x.u) ? TOL.zoneTitleBand : 0) + (lineLike(x.u) ? TOL.zoneTitleBand : 0) - (x.u.bold ? 0.3 * TOL.zoneTitleBand : 0) }))
          .sort((a, b) => a.score - b.score || a.u.y - b.u.y);
        if (cands.length) { title = cands[0].u.text; textUsed.set(cands[0].u.id, 'zone:' + s.id); how = 'edge text'; titleId = cands[0].u.id; }
      }
      // a slide's zone title block: the lines stacked right under the title ("(Production)") are part of it,
      // never a component or a caption (SPEC4 R4)
      const sub = [];
      if (isPptx && titleId) {
        for (let last = texts.find(u => u.id === titleId), k = 0; last && k < 3; k++) {
          const next = texts.filter(u => !textUsed.has(u.id) && inside(s, C(u)) && u.y >= last.y + 0.5 * last.h && u.y - (last.y + last.h) <= 0.6 * last.h
            && Math.min(u.x + u.w, last.x + last.w) - Math.max(u.x, last.x) > 0 && !nodes.some(n => inside(n, C(u)))).sort((a, b) => a.y - b.y)[0];
          if (!next) break;
          textUsed.set(next.id, 'zone:' + s.id);
          sub.push(next);
          last = next;
        }
      }
      // (the title block's lines are part of the zone's title: "External Zone (Untrusted)" reads as the zone it is)
      zoneDraft.set(s.id, { s, title: [title, ...sub.map(u => u.text)].filter(Boolean).join(' ').slice(0, 200), how, titleId, sub });
    }
    // captions: one-to-one, best pairs first; below an icon preferred, then right, left, above
    const capPairs = [];
    const icons = [...el.values()].filter(e => !e.labelLines.length);
    for (const e of icons) {
      const b = e.s;
      for (const t of texts) {
        if (textUsed.has(t.id) || t.text.length > 60) continue;
        const tc = C(t);
        let score = null, where = '';
        const below = t.y - (b.y + b.h), above = b.y - (t.y + t.h);
        const xOverlap = Math.min(b.x + b.w, t.x + t.w) - Math.max(b.x, t.x);
        if (below >= -0.4 * t.h && below <= TOL.captionGap && (xOverlap > 0 || Math.abs(tc.x - C(b).x) < b.w)) { score = Math.max(0, below) + Math.abs(tc.x - C(b).x) / 3; where = 'below'; }
        else if (Math.abs(tc.y - C(b).y) <= b.h * 0.75 && t.x - (b.x + b.w) >= -2 && t.x - (b.x + b.w) <= TOL.captionGap * 0.6) { score = (t.x - b.x - b.w) + Math.abs(tc.y - C(b).y) / 2 + 4; where = 'right'; }
        else if (Math.abs(tc.y - C(b).y) <= b.h * 0.75 && b.x - (t.x + t.w) >= -2 && b.x - (t.x + t.w) <= TOL.captionGap * 0.6) { score = (b.x - t.x - t.w) + Math.abs(tc.y - C(b).y) / 2 + 4; where = 'left'; }
        else if (above >= -0.4 * t.h && above <= TOL.captionGap * 0.6 && xOverlap > 0) { score = above + Math.abs(tc.x - C(b).x) / 3 + 12; where = 'above'; }
        if (score != null) capPairs.push({ e, t, score, where });
      }
    }
    capPairs.sort((a, b) => a.score - b.score);
    for (const { e, t, where, score } of capPairs) {
      if (e.caption || textUsed.has(t.id)) continue;
      // a caption block: this line plus the lines stacked under it (same anchor, within a line's gap)
      const block = [t];
      for (let more = true; more;) {
        more = false;
        const last = block[block.length - 1];
        const next = texts.filter(u => !textUsed.has(u.id) && !block.includes(u) && u.y > last.y && u.y - (last.y + last.h) <= (isPicture ? 0.8 * Math.max(last.h, u.h) : 0.6 * last.h)
          && Math.abs(C(u).x - C(last).x) <= Math.max(last.w, u.w) / 2 + 4 && u.text.length <= 80)
          .sort((a, b) => a.y - b.y)[0];
        if (next && !nodes.some(n => n !== e.s && inside(n, C(next), 0))) {
          block.push(next); more = true;
          // (a picture's line the text reader split in two at a dash it could not read: the other piece on that row)
          if (isPicture) {
            for (const v of texts.filter(v => !textUsed.has(v.id) && !block.includes(v) && Math.abs(v.y - next.y) <= 0.4 * next.h && v.text.length <= 80
              && Math.min(Math.abs(v.x - (next.x + next.w)), Math.abs(next.x - (v.x + v.w))) <= 3 * next.h && !nodes.some(n => n !== e.s && inside(n, C(v), 0)))) block.push(v);
          }
        }
      }
      // a nearer icon wants this caption more: a caption is shared by nobody
      e.caption = { where, score };
      for (const u of block) textUsed.set(u.id, 'caption:' + e.s.id);
      split(e, block, 'caption-' + where);
      e.conf = Math.min(e.conf, score <= 0.5 * unit ? 0.9 : 0.7);
    }
    function split(e, items, how) {
      // first line = label; a second line in a smaller or different-coloured font = purpose; same style = the label wrapped
      const asText = items.map(x => (typeof x === 'string' ? { text: x } : x));
      const first = asText[0];
      e.labelLines = [first.text];
      e.labelIds = first.id ? [first.id] : [];
      e.purposeIds = [];
      e.srcTexts = asText.filter(u => u.id);
      const sameStyle = u => (!first.size || !u.size || Math.abs(u.size - first.size) < 0.6) && (!first.color || !u.color || u.color === first.color) && !!u.bold === !!first.bold;
      for (const u of asText.slice(1)) {
        // (in a picture, a caption's second line as tall as the first and centred under it, short enough for the two
        // to be one name, is the name wrapped: "RideShare / Web App")
        const wrapped = isPicture && how.startsWith('caption') && first.h && u.h && u.h >= 0.8 * first.h && u.h <= 1.25 * first.h
          && Math.abs(first.x + first.w / 2 - u.x - u.w / 2) <= 0.25 * Math.max(first.w, u.w) && u.text.length <= 20 && first.text.length + u.text.length <= 30;
        if (how !== 'file' && (sameStyle(u) || wrapped) && !e.purposeLines.length && e.labelLines.join(' ').length + u.text.length <= 26 && !/^\(/.test(u.text) && (how === 'inside' || wrapped)) { e.labelLines.push(u.text); if (u.id) e.labelIds.push(u.id); }
        else { e.purposeLines.push(u.text); if (u.id) e.purposeIds.push(u.id); }
      }
      e.ev.push(`${how}: "${asText.map(u => u.text).join(' / ')}"`);
    }

    // ---- 4. containers: trust zone, grouping, or the frame (titles were read before captions)
    const allNodes = nodes.length;
    for (const z of zoneDraft.values()) {
      const s = z.s, t = ocrFix(z.title).toLowerCase();
      const held = nodeIn(s);
      const group = hits('grouping', t);
      const trust = hits('trust', group ? t.replace(new RegExp(RE.grouping.source, 'gi'), ' ') : t);
      const providerOnly = !!t && new RegExp('^(' + LEX.provider.join('|') + ')(\\s+(cloud|platform))?$', 'i').test(t.trim());
      const ev = [`title "${z.title || '(none)'}" (${z.how || 'no title found'})`, `holds ${held.length} of ${allNodes} components`];
      if (z.sub && z.sub.length) ev.push(`its title block goes on: ${z.sub.map(u => `"${u.text}"`).join(', ')} (part of the title)`);
      if (s.dashed) ev.push('dashed outline');
      if (s.header) ev.push('swimlane header');
      const swatch = e => (!!e.swatch.dashed === !!s.dashed) && (!e.swatch.stroke || !s.stroke || e.swatch.stroke.toLowerCase() === String(s.stroke).toLowerCase());
      const legendGroup = legendSays.groupSwatches.find(swatch), legendZone = legendSays.zoneSwatches.find(swatch);
      // identical members (same icon name, or labels that differ only by a letter / number): a cluster of identical nodes
      const memberLabels = held.map(n => labelOf(n)).filter(Boolean);
      const stems = new Set(memberLabels.map(l => l.toLowerCase().replace(/\b([a-z]|\d+)\b|\(.*?\)/g, '').trim()));
      const identical = held.length >= 2 && stems.size === 1;
      const redDashed = s.dashed && /^#?(f00|ff0000|c00000|e00|d32f2f|c62828|b71c1c)/i.test(String(s.stroke || ''));
      let kind, rule, conf, alt;
      if (!held.length && !containers.some(o => o !== s && encloses(s, o))) { kind = 'empty'; rule = 'Z-EMPTY'; conf = 0.7; }
      else if (legendGroup) { kind = 'grouping'; rule = 'Z-LEGEND-GROUPING'; conf = 0.9; ev.push(`legend: "${legendGroup.text}"`); }
      else if (legendZone) { kind = 'zone'; rule = 'Z-LEGEND-ZONE'; conf = 0.9; ev.push(`legend: "${legendZone.text}"`); }
      else if (redDashed) { kind = 'zone'; rule = 'Z-CSA-RED-DASHED'; conf = 0.95; }
      else if (providerOnly) { kind = 'grouping'; rule = 'Z-PROVIDER-BOX'; conf = 0.85; alt = 'zone'; ev.push('names only the cloud provider'); }
      else if (group && (!trust || /^(region|availability zone|az|auto ?scaling|asg|scale ?set|node ?(group|pool)|kubernetes|k8s|eks|aks|gke|replica|production line|data lake)/.test(t))) { kind = 'grouping'; rule = 'Z-GROUPING-WORD'; conf = trust ? 0.6 : 0.85; alt = 'zone'; ev.push(`grouping word "${group}"`); }
      else if (trust) { kind = 'zone'; rule = 'Z-TRUST-WORD'; conf = s.dashed || s.header ? 0.9 : 0.8; alt = 'grouping'; ev.push(`trust word "${trust}"`); }
      else if (s.header) { kind = 'zone'; rule = 'Z-SWIMLANE'; conf = 0.75; alt = 'grouping'; ev.push('swimlanes separate parties'); }
      else if (identical) { kind = 'grouping'; rule = 'Z-IDENTICAL-MEMBERS'; conf = 0.65; alt = 'zone'; ev.push(`members look alike: ${memberLabels.slice(0, 3).join(', ')}`); }
      else if (held.length >= allNodes - 1 && allNodes > 3 && !s.dashed) { kind = 'frame'; rule = 'Z-FRAME'; conf = 0.7; alt = 'zone'; ev.push('drawn round (nearly) everything'); }
      else { kind = 'zone'; rule = 'Z-DEFAULT-CONTAINER'; conf = 0.5; alt = 'grouping'; ev.push('a named box round components, with no word saying what it is'); }
      const said = OV.container[s.id];
      if (said) { ev.unshift(`the analyst said: ${said}`); alt = kind !== (said === 'ignore' ? 'frame' : said) ? kind : alt; kind = said === 'ignore' ? 'frame' : said; rule = 'ANALYST'; conf = 1; }
      z.kind = kind;
      z.d = decide({ kind: 'container', ref: s.id, label: z.title }, 'kind', kind, rule, conf, ev, alt ? [alt] : [],
        conf < 0.7 ? `Is "${z.title || 'this box'}" a trust zone (a change in trust) or only a grouping?` : null);
      z.d.refs.scene.push(s.id, ...(z.titleId ? [z.titleId] : []), ...(z.sub || []).map(u => u.id));
    }

    // ---- 5. elements: label, type, AI
    function labelOf(s) { const e = el.get(s.id); return e ? clean(e.labelLines.join(' ')) : ''; }
    const elements = [];
    for (const e of el.values()) {
      const s = e.s;
      let label = clean(e.labelLines.join(' '));
      let purpose = clean(e.purposeLines.join(' '));
      const given = OV.label[s.id];
      if (!label && !given && !s.icon && !lines.some(l => touches(s, l))) { ignore('shape', s.id, 'an unlabelled shape joined to nothing (decoration)', 'E-DECORATION', 0.7); continue; }
      let named = 'stated';
      if (!label) {
        const guess = iconGuess(s.icon);
        label = guess ? `${guess.name} (unnamed)` : `Unnamed ${s.kind === 'image' ? 'icon' : 'shape'}`;
        named = 'mine';
      }
      // In a picture, OCR reads a drawn star as '*', '✱', '☆', 'k' or '%' after the caption: a question, never a mark
      let starMaybe = null;
      if (isPicture) {
        const m = /\s+([*✱☆%]|k)$|([*✱☆])$/.exec(label);
        if (m && named === 'stated') { starMaybe = m[1] || m[2]; label = clean(label.slice(0, m.index)); }
      }
      const star = !starMaybe && (isPicture ? STAR_PICTURE.test(label) || /★/.test(purpose) : STAR.test(label) || /★/.test(purpose));
      label = clean(label.replace(isPicture ? STAR_PICTURE_STRIP : STAR_STRIP, ' '));
      purpose = clean(purpose.replace(isPicture ? STAR_PICTURE_STRIP : STAR_STRIP, ' '));
      const ids = [s.id, ...(e.labelIds || []), ...(e.purposeIds || [])];
      if (given) {
        const d = decide({ kind: 'element', ref: s.id, label: given }, 'label', given, 'ANALYST', 1, [`the analyst named it (read: "${label}")`]);
        d.refs.scene.push(...ids);
        label = given; named = 'analyst';
      }
      const item = { s, label, purpose, named, star, ev: e.ev, conf: e.conf, ids, srcTexts: e.srcTexts || [] };
      elements.push(item);
      if (named !== 'analyst') {
        const d = decide({ kind: 'element', ref: s.id, label }, 'label', label, named === 'mine' ? 'E-UNNAMED' : s.group && !s.group.captionless ? 'E-ICON-GROUP' : 'E-LABEL', named === 'mine' ? 0.3 : e.conf, e.ev,
          [], named === 'mine' ? `What is the unlabelled ${s.icon ? 'icon "' + s.icon + '"' : s.kind} at (${Math.round(s.x)}, ${Math.round(s.y)})?` : null);
        d.refs.scene.push(...ids);
      }
      if (starMaybe) {
        item.starMaybe = starMaybe;
        const d = decide({ kind: 'element', ref: s.id, label }, 'crownJewelMark', null, 'CJ-STAR-OCR', 0.4, [`"${starMaybe}" read after the caption: it may be a drawn star`], ['marked as a crown jewel', 'not marked'],
          `Is "${label}" marked as a crown jewel?`);
        d.refs.scene.push(...ids);
      }
      // a label read by OCR with a word it wasn't sure of: one spelling question per label
      const unsure = isPicture && named === 'stated' && (e.srcTexts || []).some(t => (t.words && t.words.length ? t.words : [t]).some(w => w.conf != null && pct(w.conf) < 60));
      if (unsure) {
        item.spellingAsked = true;
        const d = decide({ kind: 'element', ref: s.id, label }, 'spelling', label, 'O-LOW-CONFIDENCE', 0.5, ['the OCR was unsure of a word in it'], [], `Is "${label}" spelled right?`);
        d.refs.scene.push(...ids);
      }
    }
    function touches(s, l) { return [P(l.pts[0]), P(l.pts[l.pts.length - 1])].some(p => boxDist(s, p) <= glueTol) || (l.glue || []).includes(s.id); }
    function iconGuess(icon) {
      const n = String(icon || '').toLowerCase();
      if (!n) return null;
      const m = /(?:mxgraph\.[a-z0-9]+\.|azure2\/[a-z_]+\/|img\/lib\/[^ ]*\/)?([a-z0-9_]+)(?:\.svg)?\s*$/.exec(n.split(' ').pop());
      return m ? { name: m[1].replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase()) } : null;
    }

    // ---- 6. flows
    const byShape = new Map(elements.map(e => [e.s.id, e]));
    const zoneShapes = containers.filter(s => zoneDraft.get(s.id).kind === 'zone' || zoneDraft.get(s.id).kind === 'grouping');
    // a caption extends its icon: a line may end on the caption
    const capBox = new Map();
    for (const e of elements) {
      const caps = texts.filter(t => textUsed.get(t.id) === 'caption:' + e.s.id);
      capBox.set(e.s.id, caps.reduce((b, t) => union(b, t), { x: e.s.x, y: e.s.y, w: e.s.w, h: e.s.h }));
    }
    for (const l of lines) {
      if (lineRole.has(l.id) || !OV.notFlow.has(l.id)) continue;
      lineRole.set(l.id, 'notflow');
      decide({ kind: 'line', ref: l.id }, 'flow', null, 'ANALYST', 1, ['the analyst said it is not a data flow']).refs.scene.push(l.id);
    }
    // a picture's short stroke with no arrowhead, drawn on or round one component's icon, joins nothing: the reader took
    // a stroke of the icon's drawing for a line (on it: every point within 0.6u of its box; round it: the stroke's box
    // holds the icon's centre, as a tile's or a hexagon's outline does when only the glyph inside was found). It is set
    // aside before lines are joined into buses, not asked, and still counted among the loose line ends.
    if (isPicture) for (const l of lines) {
      if (lineRole.has(l.id) || l.arrowStart || l.arrowEnd || l.pts.length < 2) continue;
      const bb = bboxOf(l.pts);
      if (Math.max(bb.w, bb.h) > 2.5 * unit) continue;
      const host = elements.find(e => l.pts.every(p => boxDist(e.s, P(p)) <= 0.6 * unit) || inside(bb, C(e.s)));
      if (!host) continue;
      lineRole.set(l.id, 'loose');
      decide({ kind: 'line', ref: l.id }, 'flow', null, 'F-ICON-STROKE', 0.7, [`a short stroke with no arrowhead on "${host.label}": part of its icon`]).refs.scene.push(l.id);
    }
    const live2 = lines.filter(l => !lineRole.has(l.id) && l.pts.length >= 2);
    // leader lines: from free annotation text to a shape, no arrowhead — not flows
    // boundary lines: long dashed lines with no arrowheads whose ends touch no component
    const endAt = (l, k) => P(k ? l.pts[l.pts.length - 1] : l.pts[0]);
    function resolveEnd(l, k) {
      const p = endAt(l, k);
      const set = OV.flowEnds[l.id];
      if (set && byShape.has(set[k])) return { el: byShape.get(set[k]), how: 'joined by the analyst', conf: 1, d: 0, rule: 'ANALYST', analyst: true };
      const g = (l.glue || [])[k];
      if (g && byShape.has(g)) return { el: byShape.get(g), how: 'glued in the file', conf: 1, d: 0 };
      if (g && zoneShapes.some(z => z.id === g)) return { container: zoneShapes.find(z => z.id === g), how: 'glued to a container in the file', p };
      // nearest node box (the icon, then its caption block)
      let best = null, bd = Infinity;
      for (const e of elements) {
        // an icon's ink is smaller than the box its lines stop at (a PDF or picture keeps only the ink)
        const d = Math.max(0, boxDist(e.s, p) - (e.s.kind === 'image' && !isFileGeom ? Math.max(0, 0.3 * Math.max(e.s.w, e.s.h) - glueTol) : 0)), dc = boxDist(capBox.get(e.s.id), p) + 0.25 * glueTol;
        const v = Math.min(d, dc);
        if (v < bd - 1e-6 || (best && Math.abs(v - bd) < 1e-6 && area(e.s) < area(best.s))) { best = e; bd = v; }
      }
      // A drawn line (a file's own geometry) carried on along its last segment: the component it is aimed at. (A drawn
      // end that lies on another line, away from that line's own ends, is a T-junction, a bus's drop, and is not carried
      // on past it, unless that line itself runs through the component aimed at; two lines that stop short of the same
      // box meet near their ends, which is no junction.)
      const aimAt = () => {
        const pts = l.pts, q = P(k ? pts[pts.length - 2] : pts[1]);
        const hit = rayHit(p, p.x - q.x, p.y - q.y, elements.map(e => e.s), Math.max(2 * glueTol, 0.8 * unit));
        if (!hit) return null;
        const dEnd = (o, j) => Math.hypot(P(o.pts[j]).x - p.x, P(o.pts[j]).y - p.y);
        const onLine = o => o !== l && polyDist(o.pts, p) <= TOL.junction && Math.min(dEnd(o, 0), dEnd(o, o.pts.length - 1)) > 0.8 * unit
          && boxPolyDist(hit.box, o.pts) > 0;
        return live2.some(onLine) ? null : hit;
      };
      if (best && bd <= glueTol) {
        // a drawn end near one box (not on it) while the line points into another close by: the one it is aimed at,
        // asked, the near one its alternative
        if (!isPicture && bd > 1) {
          const hit = aimAt();
          if (hit && hit.box !== best.s) {
            const pts = l.pts, q = P(k ? pts[pts.length - 2] : pts[1]);
            if (!rayHit(p, p.x - q.x, p.y - q.y, [best.s], Math.max(2 * glueTol, 0.8 * unit))) {
              const el = elements.find(e => e.s === hit.box);
              return { el, how: `points at it, ${Math.round(hit.t)} short (it ends ${Math.round(bd)} from "${best.label}")`, conf: 0.5, d: hit.t, amb: true, rule: 'F-END-AIMED', near: best };
            }
          }
        }
        // ambiguous when a second node is nearly as near
        const second = elements.filter(e => e !== best).map(e => boxDist(e.s, p)).sort((a, b) => a - b)[0];
        const amb = second != null && second <= glueTol && second - bd < 0.25 * glueTol;
        return { el: best, how: bd <= 1 ? 'touches the box' : `ends ${Math.round(bd)} from the box`, conf: amb ? 0.5 : bd <= 0.3 * glueTol ? 0.9 : 0.75, d: bd, amb };
      }
      // A picture's line often stops short of an icon (the icon's ink is smaller than its box; strokes fade under a
      // halo): carried on along its last segment, it reaches the node it points at (the reading's lost step 11).
      if (isPicture) {
        const pts = l.pts, q = P(k ? pts[pts.length - 2] : pts[1]);
        const hit = rayHit(p, p.x - q.x, p.y - q.y, elements.map(e => e.s), 2 * glueTol);
        if (hit) {
          const el = elements.find(e => e.s === hit.box);
          return { el, how: `points at it, ${Math.round(hit.t)} short`, conf: 0.6, d: hit.t, amb: false };
        }
      } else {
        // a drawn line that stops a little short of the box it points at is joined to it the same way, and asked:
        // nothing in the file glues it there (invariant 4, never dropped silently)
        const hit = aimAt();
        if (hit) {
          const el = elements.find(e => e.s === hit.box);
          return { el, how: `points at it, ${Math.round(hit.t)} short`, conf: 0.55, d: hit.t, amb: false, rule: 'F-END-AIMED' };
        }
      }
      return { p, free: true };
    }
    // T-junctions: a free end on another line
    const ends = [];
    for (const l of live2) for (const k of [0, 1]) ends.push({ l, k, r: resolveEnd(l, k) });
    const parent = new Map(live2.map(l => [l.id, l.id]));
    const find = x => (parent.get(x) === x ? x : (parent.set(x, find(parent.get(x))), parent.get(x)));
    const junctionOn = new Map();   // line id -> [line ids that T into it]
    for (const end of ends) {
      if (!end.r.free) continue;
      const host = live2.filter(o => o !== end.l && polyDist(o.pts, end.r.p) <= TOL.junction)
        .sort((a, b) => polyDist(a.pts, end.r.p) - polyDist(b.pts, end.r.p))[0];
      if (host) { end.r = { junction: host, p: end.r.p }; parent.set(find(end.l.id), find(host.id)); junctionOn.set(host.id, (junctionOn.get(host.id) || []).concat(end.l.id)); }
    }
    // free ends: on a container's border or inside it (no node near) -> re-point to the element it serves
    for (const end of ends) {
      if (!end.r.free && !end.r.container) continue;
      const p = end.r.p;
      // on a container: glued to it in the file, or the end lies on its border; an end loose in the middle of a container
      // only counts when an arrowhead there points into it
      const headHere = end.k ? end.l.arrowEnd : end.l.arrowStart;
      const hostZ = end.r.container || zoneShapes.filter(z => inside(z, p, glueTol) && (borderDist(z, p) <= glueTol || headHere)).sort((a, b) => area(a) - area(b))[0];
      if (!hostZ) continue;
      // (an end glued to the container in the file: the component at the line's other end is never a choice, so a
      // line glued from a component to the zone that holds it is joined to another member and asked, or asked as a
      // line with a free end, never turned into a line to itself; a loose end, as a picture's, is left as it was)
      const otherEnd = end.r.container ? ends.find(x => x.l === end.l && x.k !== end.k) : null;
      const self = otherEnd && otherEnd.r && otherEnd.r.el;
      const members = elements.filter(e => e !== self && inside(hostZ, C(e.s)));
      const prev = P(end.l.pts[end.k ? end.l.pts.length - 2 : 1]);
      const dx = p.x - prev.x, dy = p.y - prev.y;
      const hit = rayHit(p, dx, dy, members.map(e => e.s), Math.max(hostZ.w, hostZ.h));
      const zl = zoneDraft.get(hostZ.id).title || hostZ.id;
      let pick = null, rule = '', conf = 0, why = '';
      const ds = members.map(e => ({ e, d: boxDist(e.s, p) })).sort((a, b) => a.d - b.d);
      const clearlyNearest = ds.length === 1 || (ds.length > 1 && ds[0].d < 0.6 * ds[1].d);
      if (end.r.container && members.length) {
        // glued to the container in the file: where draw.io draws the end says nothing (it aims at the centre), so the
        // line is joined to its most plausible member and asked, with every member as an alternative: the member
        // clearly nearest where it enters; else (§3.2.7), from outside the zone, a gateway / firewall / proxy; else the
        // nearest
        const op = endAt(end.l, 1 - end.k);
        const outside = !inside(hostZ, op);
        const edgeAll = outside ? ds.filter(x => EDGE_DEVICE.test(x.e.label.toLowerCase())) : [];
        const edge = !clearlyNearest ? edgeAll : [];
        // from outside the zone, with no gateway in it: the member where the zone's own drawn flows start (for a line
        // into the zone) or end (for a line out of it), when that narrows the choice. Data entering a zone goes to the
        // member no other member feeds: an ingestion step, not the processing behind it.
        let door = [];
        if (outside && !edgeAll.length && ds.length > 1) {
          const inward = !!(end.k ? end.l.arrowEnd : end.l.arrowStart) || !(end.k ? end.l.arrowStart : end.l.arrowEnd);
          const outward = !!(end.k ? end.l.arrowStart : end.l.arrowEnd) || !(end.k ? end.l.arrowEnd : end.l.arrowStart);
          const mem = new Set(members);
          const fed = new Set();   // members another member's drawn line points into (inward) or that point into one (outward)
          for (const x of ends) {
            if (x.l === end.l || !x.r.el || !mem.has(x.r.el)) continue;
            const y = ends.find(o => o.l === x.l && o.k !== x.k);
            if (!y || !y.r.el || y.r.el === x.r.el || !mem.has(y.r.el)) continue;
            const headX = x.k ? x.l.arrowEnd : x.l.arrowStart, headY = y.k ? y.l.arrowEnd : y.l.arrowStart;
            const both = (headX && headY) || (!headX && !headY);
            if (inward && (headX || both)) fed.add(x.r.el);
            if (!inward && outward && (headY || both)) fed.add(x.r.el);
          }
          const open = ds.filter(x => !fed.has(x.e));
          if (open.length && open.length < ds.length) door = open;
        }
        pick = (edge[0] || door[0] || ds[0]).e; rule = 'F-ZONE-GLUED-NEAREST'; conf = 0.5;
        why = edge.length ? `glued to "${zl}"; "${pick.label}" is the gateway / firewall / proxy in it nearest where the line enters`
          : door.length ? `glued to "${zl}"; "${pick.label}" is where the zone's own data flows ${(end.k ? end.l.arrowStart : end.l.arrowEnd) && !(end.k ? end.l.arrowEnd : end.l.arrowStart) ? 'end' : 'start'}, nearest where the line enters`
            : `glued to "${zl}"; "${pick.label}" is the nearest component to where it enters`;
        end.r = { el: pick, how: `ends on "${zl}" (re-pointed)`, conf, rule, why, zone: zl, zoneShape: hostZ, alternatives: ds.slice(0, 8).map(x => x.e) };
        continue;
      } else if (hit) { pick = byShape.get(hit.box.id); rule = 'F-ZONE-END-RAY'; conf = 0.7; why = `the line, carried on, first meets "${pick.label}" inside "${zl}"`; }
      else if (members.length === 1) { pick = members[0]; rule = 'F-ZONE-END-ONLY'; conf = 0.75; why = `"${pick.label}" is the only component in "${zl}"`; }
      else if (members.length && clearlyNearest) { pick = ds[0].e; rule = 'F-ZONE-END-NEAREST'; conf = 0.5; why = `"${pick.label}" is clearly the nearest component in "${zl}"`; }
      if (!pick && ds.length) {
        // skill step 2: a line ending on a zone is joined to the member it most plausibly serves, and asked about
        const other = ends.find(x => x.l === end.l && x.k !== end.k);
        const op = endAt(end.l, 1 - end.k);
        const fromOutside = !inside(hostZ, op) || (other && other.r.el && (other.r.el.s.kind === 'actor' || !!hits('entity', headNoun(other.r.el.label).split(' ').pop()) || !!hits('outside', other.r.el.label.toLowerCase())));
        const edge = fromOutside ? ds.filter(x => EDGE_DEVICE.test(x.e.label.toLowerCase()) || EDGE_DEVICE.test(String(x.e.s.icon || '').toLowerCase())) : [];
        pick = (edge[0] || ds[0]).e; rule = 'F-ZONE-END-BEST'; conf = 0.35;
        why = edge.length ? `ends on "${zl}": "${pick.label}" is the gateway / firewall / proxy in it nearest the line's end` : `ends on "${zl}": "${pick.label}" is the nearest component in it to the line's end`;
        end.r = { el: pick, how: `ends on "${zl}" (re-pointed)`, conf, rule, why, zone: zl, zoneShape: hostZ, alternatives: ds.slice(0, 8).map(x => x.e) };
      } else if (pick) end.r = { el: pick, how: `ends on "${zl}" (re-pointed)`, conf, rule, why, zone: zl, zoneShape: hostZ };
      else end.r = { zoneEnd: zl, p, members: [] };
    }
    // nets: lines joined at T-junctions (a bus / fan-out) or a single line
    const nets = new Map();
    for (const l of live2) { const r = find(l.id); if (!nets.has(r)) nets.set(r, []); nets.get(r).push(l); }
    const flows = [];
    const flowDrafts = [];
    const arrowShare = live2.filter(l => l.arrowStart || l.arrowEnd).length / (live2.length || 1);   // how much of the diagram has arrowheads
    for (const group of nets.values()) {
      const att = ends.filter(x => group.includes(x.l) && x.r.el);
      const zoneEnds = ends.filter(x => group.includes(x.l) && x.r.zoneEnd);
      const allDashedNoArrow = group.every(l => l.dashed && !l.arrowStart && !l.arrowEnd);
      const onNote = x => { const p = x.r.p; return p && texts.some(t => !textUsed.has(t.id) && boxDist(t, p) <= glueTol && (/^(note|nb|n\.b\.)\b/i.test(t.text) || t.text.split(' ').length >= 4)); };
      if (att.length === 1 && group.length === 1 && !group[0].arrowStart && !group[0].arrowEnd && ends.some(x => x.l === group[0] && x.r.free && onNote(x))) {
        lineRole.set(group[0].id, 'leader');
        decide({ kind: 'line', ref: group[0].id }, 'flow', null, 'F-LEADER-LINE', 0.8, [`a line without arrowheads from a note to "${att[0].r.el.label}"`]);
        continue;
      }
      if (att.length < 2) {
        const why = zoneEnds.length ? `ends on "${zoneEnds[0].r.zoneEnd}", which holds no component`
          : att.length === 1 ? `only one end ("${att[0].r.el.label}") reaches a component`
            : allDashedNoArrow && Math.max(...group.map(l => { const b = bboxOf(l.pts); return Math.max(b.w, b.h); })) > 3 * unit ? 'a dashed line joining nothing: a trust boundary drawn as a line'
              : 'neither end reaches a component';
        const boundary = allDashedNoArrow;
        for (const l of group) lineRole.set(l.id, boundary ? 'boundary' : 'loose');
        // "Join to:" choices: the components nearest the free end
        const free = ends.filter(x => group.includes(x.l) && !x.r.el).map(x => x.r.p || endAt(x.l, x.k))[0];
        const nearD = free && att.length === 1 ? elements.filter(e => e !== att[0].r.el).map(e => ({ e, d: boxDist(e.s, free) })).sort((a, b) => a.d - b.d).slice(0, 4) : [];
        const near = nearD.map(x => x.e);
        const d = decide({ kind: 'line', ref: group.map(l => l.id).join('+') }, 'flow', null, boundary ? 'F-BOUNDARY-LINE' : 'F-DANGLING',
          att.length === 1 ? 0.4 : 0.7, [why], near.map(e => e.label),
          att.length === 1 ? `A line ${why}: which component does it join?` : null);
        d.alternativeRefs = near.map(e => e.s.id);
        // the end that reaches a component, so "Join to:" can join the free end (opts.overrides.flowEnds[line])
        if (att.length === 1 && group.length === 1) d.dangling = { line: group[0].id, keep: att[0].r.el.s.id, end: att[0].k };
        // (in a picture, a free end far from every other component, more than 1.5 units away, is a piece of a line the
        // reader cut or a stray stroke: it is marked on the picture and counted in the check against it, not asked)
        if (isPicture && att.length === 1 && !boundary && (!nearD.length || nearD[0].d > 1.5 * unit)) { d.far = true; d.evidence.push('its free end is far from every other component'); }
        d.refs.scene.push(...group.map(l => l.id));
        continue;
      }
      const isBus = group.length > 1;
      // direction at each attachment: an arrowhead drawn at that end points INTO the component
      const head = x => (x.k ? x.l.arrowEnd : x.l.arrowStart);
      const tail = x => (x.k ? x.l.arrowStart : x.l.arrowEnd);
      if (!isBus) {
        const [a, b] = [att.find(x => x.k === 0), att.find(x => x.k === 1)];
        if (!a || !b) continue;
        if (a.r.el === b.r.el) {   // a flow never joins a component to itself
          lineRole.set(group[0].id, 'loose');
          decide({ kind: 'line', ref: group[0].id }, 'flow', null, 'F-SELF', 0.7, [`both ends reach "${a.r.el.label}": a line to itself is not a data flow`]).refs.scene.push(group[0].id);
          continue;
        }
        flowDrafts.push(mkFlow(a, b, group[0], group, 'line'));
        continue;
      }
      // a bus: the trunk is the line the others join; its own attachments are the hub(s), the rest are drops
      const trunk = group.slice().sort((x, y) => (junctionOn.get(y.id) || []).length - (junctionOn.get(x.id) || []).length)[0];
      let hubs = att.filter(x => x.l === trunk), drops = att.filter(x => x.l !== trunk);
      let hubRule = hubs.length ? 'the trunk starts at it' : '';
      if (!hubs.length && drops.length >= 3) {
        // a bar with drops: the hub is the one drop on the other side of the bar, else the one network device among them
        const tb = bboxOf(trunk.pts), horiz = tb.w >= tb.h;
        const side = x => { const c = C(x.r.el.s); return horiz ? Math.sign(c.y - (tb.y + tb.h / 2)) : Math.sign(c.x - (tb.x + tb.w / 2)); };
        const sides = drops.map(side), up = drops.filter((x, i) => sides[i] < 0), down = drops.filter((x, i) => sides[i] > 0);
        const lone = up.length === 1 && down.length > 1 ? up[0] : down.length === 1 && up.length > 1 ? down[0] : null;
        const kit = drops.filter(x => /\b(switch|router|hub|firewall|gateway|broker|bus|kafka|topic|backbone|core)\b/i.test(x.r.el.label));
        const hub = lone || (kit.length === 1 ? kit[0] : null);
        if (hub) { hubs = [hub]; drops = drops.filter(x => x !== hub); hubRule = lone ? 'alone on its side of the bar' : 'the one network device on the bar'; }
      }
      let pairs = [];
      if (hubs.length) for (const h of hubs) for (const d of drops) pairs.push([h, d]);
      else for (let i = 0; i < drops.length; i++) for (let j = i + 1; j < drops.length; j++) pairs.push([drops[i], drops[j]]);
      if (hubs.length === 2) pairs.push([hubs[0], hubs[1]]);
      let capped = false;
      if (pairs.length > (opts.busCap || 12)) {
        // keep the hub to its nearest drop as the representative
        const h = hubs[0] || drops[0];
        const rep = drops.filter(d => d !== h).sort((a, b) => boxDist(a.r.el.s, endAt(a.l, a.k)) - boxDist(b.r.el.s, endAt(b.l, b.k)))[0];
        pairs = [[h, rep]];
        capped = true;
      }
      if (!pairs.some(([x, y]) => x.r.el !== y.r.el)) {
        for (const l of group) lineRole.set(l.id, 'loose');
        decide({ kind: 'line', ref: group.map(l => l.id).join('+') }, 'flow', null, 'F-SELF', 0.7, ['every end of these joined lines reaches the same component']).refs.scene.push(...group.map(l => l.id));
        continue;
      }
      for (const [x, y] of pairs) {
        if (x.r.el === y.r.el) continue;
        // direction: arrowheads at the drop's component -> hub to drop; at the hub -> drop to hub; none -> both ways
        const f = mkFlow(x, y, trunk, group, 'bus');
        f.busSize = att.length; f.capped = capped; f.hubRule = hubRule || 'no hub: every pair';
        flowDrafts.push(f);
      }
    }
    function mkFlow(a, b, line, group, how) {
      // a's end and b's end; direction from arrowheads at each end
      const ha = a.k ? a.l.arrowEnd : a.l.arrowStart, hb = b.k ? b.l.arrowEnd : b.l.arrowStart;
      let src = a.r.el, tgt = b.r.el, bid = false, dirRule, dirConf;
      // a reader that measures arrowheads (CV) gives a probability per end; how sure each end's reading is
      const pc = x => { const c = x.k ? x.l.arrowEndConf : x.l.arrowStartConf; return c == null ? 1 : Math.max(c, 1 - c); };
      const endSure = Math.min(pc(a), pc(b));
      if (hb && !ha) { dirRule = 'F-DIR-ARROW'; dirConf = 0.9 * (line.conf || 1); }
      else if (ha && !hb) { [src, tgt] = [tgt, src]; dirRule = 'F-DIR-ARROW'; dirConf = 0.9 * (line.conf || 1); }
      else if (ha && hb) { bid = true; dirRule = 'F-DIR-BOTH-ARROWS'; dirConf = 0.9; }
      else { bid = true; dirRule = 'F-DIR-NO-ARROWS'; dirConf = legendSays.plainLine ? 0.75 : 0.65; if (arrowShare > 0.6 && !legendSays.plainLine) dirConf = isPicture ? 0.35 : 0.5; }
      if (endSure < 1) dirConf = Math.min(dirConf, 0.3 + 0.7 * (endSure - 0.5) * 2);
      // the file says the direction was assumed (<object direction="assumed">): the drawn arrows, marked as assumed
      const fileAssumed = group.some(l => /^assumed$/i.test(String((l.props || {}).direction || '')));
      let assumed = dirRule === 'F-DIR-NO-ARROWS' || dirConf < 0.6 || fileAssumed;
      if (fileAssumed) { dirRule = 'FILE-PROPERTY'; dirConf = 1; }
      const said = OV.direction[line.id];
      if (said) {
        src = said === 'back' ? b.r.el : a.r.el; tgt = said === 'back' ? a.r.el : b.r.el; bid = said === 'both';
        dirRule = 'ANALYST'; dirConf = 1; assumed = false;
      }
      return { a, b, src, tgt, bid, dirRule, dirConf, assumed, line, group, how, label: '', labelEv: [] };
    }

    // flow labels: text on or near a line, closest pairs first; a bus's label (on its trunk) goes to all its flows
    const freeTexts = texts.filter(t => !textUsed.has(t.id));
    const linesWithLabel = new Map();
    for (const l of live2) if (l.label) linesWithLabel.set(l.id, { text: l.label, ev: 'attached in the file', conf: 1 });
    const pairs = [];
    for (const l of live2) {
      if (linesWithLabel.has(l.id) || ['boundary', 'loose'].includes(lineRole.get(l.id))) continue;
      for (const t of freeTexts) {
        if (t.text.length > 80) continue;
        const d = boxPolyDist(t, l.pts);
        if (d <= TOL.labelNear) pairs.push({ l, t, d });
      }
    }
    pairs.sort((a, b) => a.d - b.d);
    const multi = new Map();
    for (const { l, t, d } of pairs) {
      if (textUsed.has(t.id)) continue;
      const cur = multi.get(l.id);
      if (cur && !(cur.length === 1 && Math.abs(t.x - cur[0].t.x) < 4 + cur[0].t.w && Math.abs(t.y - cur[0].t.y) <= 1.6 * t.h)) continue;
      // a text nearer another line belongs to that one
      multi.set(l.id, (cur || []).concat({ t, d }));
      textUsed.set(t.id, 'flowlabel:' + l.id);
    }
    for (const [lid, arr] of multi) {
      const ts = arr.sort((a, b) => a.t.y - b.t.y);
      linesWithLabel.set(lid, { text: ts.map(x => x.t.text).join(' '), ev: `text ${Math.round(Math.max(...ts.map(x => x.d)))} from the line`, conf: Math.max(...ts.map(x => x.d)) <= 0.5 * TOL.labelNear ? 0.85 : 0.65, ref: ts.map(x => x.t.id) });
    }
    // numbered markers on lines: "3" in a circle near a line -> the flow's number; the legend may say what it is
    const lineMark = new Map();   // line id -> {mark, row}: a slide's flow badge on it, and its legend row (SPEC4 R2, R3)
    for (const m of markers) {
      if (m.star) continue;
      const l = live2.map(x => ({ x, d: boxPolyDist(m.s, x.pts) })).filter(o => o.d <= TOL.labelNear).sort((a, b) => a.d - b.d)[0];
      if (!l) continue;
      if (m.badge) {
        const row = legendSays.marks.get(markKey(m.text)) || null;
        // (the lines the slide reader joined through the badge carry it, every one of a fan or a crossing; else the nearest)
        const via = live2.filter(x => (x.via || []).includes(m.s.id));
        for (const x of via.length ? via : [l.x]) {
          if (!lineMark.has(x.id)) lineMark.set(x.id, { mark: m.text, row, ref: m.s.id });
          const cur = linesWithLabel.get(x.id);
          const text = clean(`${m.text} ${cur ? cur.text : row ? row.label : ''}`);
          linesWithLabel.set(x.id, { text, ev: `flow badge "${m.text}"${row ? ` (legend: "${row.text}")` : ''}`, conf: row && row.label ? 0.8 : 0.7, ref: [...((cur && cur.ref) || []), ...(row ? [row.ref] : [])] });
        }
        continue;
      }
      if (!/\d/.test(m.text)) continue;
      const n = +/\d+/.exec(m.text)[0];
      const cur = linesWithLabel.get(l.x.id);
      const legendText = legendSays.numbers.get(n);
      const text = clean(`${n} ${cur ? cur.text : legendText || ''}`);
      linesWithLabel.set(l.x.id, { text, ev: `numbered marker ${n}${legendText ? ` (legend: "${legendText}")` : ''}`, conf: 0.8 });
    }
    // drafts -> flows; a label from the legend's line style when the line has none (e.g. dashed = "Telemetry")
    let fn = 0;
    // the titles of the containers round a component (a legend may name a component by its zone: "DMZ servers")
    const roundTitles = e => containers.filter(z => inside(z, C(e.s))).map(z => (zoneDraft.get(z.id) || {}).title || '').join(' ');
    const legendEnds = (row, A, B) => legendPair(row, A.label, `${A.purpose} ${roundTitles(A)}`, B.label, `${B.purpose} ${roundTitles(B)}`);
    // the components a legend row names (each name pointing at one alone), in the row's direction: {src, tgt, both} or null
    const rowElements = row => {
      const best = k => {
        const sc = elements.map(e => ({ e, v: rowNameScore(row, k, e.label, `${e.purpose} ${roundTitles(e)}`) })).sort((x, y) => y.v - x.v);
        return sc.length && sc[0].v >= 0.6 && !(sc[1] && sc[1].v >= sc[0].v) ? sc[0].e : null;
      };
      for (let i = 0; i + 1 < row.names.length; i++) {
        const a = best(i), b = best(i + 1), way = row.arrows[i] || 'fwd';
        if (a && b && a !== b) return way === 'back' ? { src: b, tgt: a, both: false } : { src: a, tgt: b, both: way === 'both' };
      }
      return null;
    };
    // what "the legend is right" changes: the line's ends re-joined to the components the row names, its direction the
    // row's (the line's first end at the source), as the analyst's overrides (a rebuild)
    const legendFix = (row, line) => {
      const x = rowElements(row);
      return x ? { line, ends: [x.src.s.id, x.tgt.s.id], direction: x.both ? 'both' : 'forward', names: [x.src.label, x.tgt.label] } : { line, ends: null };
    };
    const busLegend = new Map();   // bus trunk line id -> {lm, ok, flows, refs}: its badge's legend row
    for (const f of flowDrafts) {
      // a slide's flow badge and its legend row: the row's ends confirm the line's (a difference is asked, never changed),
      // and the row's arrow gives the direction a line drawn without arrowheads lacks (SPEC4 R3)
      const lm = isPptx ? [f.line, ...f.group].map(l => lineMark.get(l.id)).find(Boolean) : null;
      let legendNote = null;
      if (lm && lm.row && lm.row.names.length >= 2) {
        const hit = legendEnds(lm.row, f.src, f.tgt);
        legendNote = { ok: !!hit, hit, lm };
        if (hit && f.dirRule === 'F-DIR-NO-ARROWS' && !OV.direction[f.line.id]) {
          const way = lm.row.arrows[hit.i];   // between names[i] and names[i + 1]: 'both', 'fwd' or 'back'
          if (way === 'both') f.bid = true;
          else if (way) { if (hit.same !== (way === 'fwd')) [f.src, f.tgt] = [f.tgt, f.src]; f.bid = false; }
          if (way) { f.dirRule = 'F-DIR-LEGEND'; f.dirConf = 0.8; f.assumed = false; f.legendRow = lm.row; }
        }
      }
      let lab = linesWithLabel.get(f.line.id) || f.group.map(l => linesWithLabel.get(l.id)).find(Boolean);
      // (a bus's badge is on one of its lines: its legend row labels only the flows whose ends the row names)
      if (lm && f.how === 'bus' && legendNote && !legendNote.ok && lab && /^flow badge/.test(lab.ev)) lab = null;
      // a line with no text and no badge whose two ends one legend row names (a chain "A ↔ B ↔ C" names each pair)
      if (!lab && isPptx && !lm && legendSays.marks.size) {
        // (each name must point at that end alone: "DB" in a deck with two databases names neither)
        const only = (r, k, e) => { const mine = rowNameScore(r, k, e.label, `${e.purpose} ${roundTitles(e)}`); return elements.every(o => o === e || rowNameScore(r, k, o.label, `${o.purpose} ${roundTitles(o)}`) < mine); };
        // (a row whose mark sits on a badged line describes that line, not this one; nor does a row whose arrow points
        // against this line's drawn arrowheads: a return or second flow between the same two)
        const marked = new Set([...lineMark.values()].map(v => markKey(v.mark)));
        const drawn = f.dirRule !== 'F-DIR-NO-ARROWS' && !f.bid;
        const rows = [...legendSays.marks.values()].filter(r => {
          if (marked.has(markKey(r.mark))) return false;
          const hit = r.label && r.names.length >= 2 ? legendEnds(r, f.src, f.tgt) : null;
          const way = hit && r.arrows[hit.i];
          if (hit && drawn && way && way !== 'both' && hit.same !== (way === 'fwd')) return false;
          return hit && only(r, hit.i, hit.same ? f.src : f.tgt) && only(r, hit.i + 1, hit.same ? f.tgt : f.src);
        });
        if (rows.length && rows.every(r => r.label === rows[0].label)) lab = { text: rows[0].label, ev: `the legend's row ${rows[0].mark} ("${rows[0].text}") names its two ends`, conf: 0.6, ref: [rows[0].ref], rule: 'F-LABEL-LEGEND-ENDS' };
      }
      let label = lab ? lab.text : '', labelRule = lab ? lab.rule || 'F-LABEL-NEAR' : 'F-LABEL-NONE', labelConf = lab ? lab.conf : 0.5;
      if (!lab && f.line.dashed && legendSays.dashedLine) { label = `${legendSays.dashedLine} (from the legend)`; labelRule = 'F-LABEL-LEGEND-STYLE'; labelConf = 0.6; }
      const named = OV.label[f.line.id];
      if (named != null) { label = named; labelRule = 'ANALYST'; labelConf = 1; }
      // numbers at the start are kept ("F3 Batch"); an arrow-only flow number "3" alone is a marker, not a label
      const id = 'f' + (++fn);
      const ev = [`${f.how === 'bus' ? `bus of ${f.group.length} lines, ${f.busSize} components (hub: ${f.hubRule})` : 'line'} ${f.line.id}`,
        `from: ${f.a.r.how}${f.a.r.why ? ' — ' + f.a.r.why : ''}`, `to: ${f.b.r.how}${f.b.r.why ? ' — ' + f.b.r.why : ''}`];
      const endConf = Math.min(f.a.r.conf, f.b.r.conf);
      const flow = { id, source: f.src, target: f.tgt, label, bidirectional: f.bid, conf: Math.min(endConf, f.dirConf), line: f.line.id, how: f.how,
        directionAssumed: !!f.assumed, group: f.group.map(l => l.id), labelRefs: (lab && lab.ref) || [], aEnd: f.a.r.el.s.id };
      flows.push(flow);
      const refs = [...flow.group, ...flow.labelRefs];
      const fsub = { kind: 'flow', ref: id, label, ends: `${f.src.label} → ${f.tgt.label}`, line: f.line.id };
      const best = [f.a, f.b].find(x => x.r.rule === 'F-ZONE-END-BEST' || (x.r.rule === 'F-ZONE-GLUED-NEAREST' && x.r.alternatives));
      const endsRule = f.how === 'bus' ? (f.capped ? 'F-BUS-CAPPED' : 'F-BUS-EXPAND') : f.a.r.analyst && f.b.r.analyst ? 'ANALYST' : (best && best.r.rule) || f.a.r.rule || f.b.r.rule || 'F-LINE-ENDS';
      if (f.how !== 'bus' && f.a.r.analyst && f.b.r.analyst) ev.unshift('the analyst joined it');
      // a bus's pairs are inferred, not drawn: in a picture each one is asked (one in two is wrong on the corpus, §10.2)
      const endsConf = endsRule === 'ANALYST' ? 1 : f.capped ? 0.4 : f.how === 'bus' ? Math.min(endConf, /no hub/.test(f.hubRule) ? 0.5 : isPicture ? 0.55 : 0.7) : endConf;
      const other = best && (best === f.a ? f.b : f.a);
      const dEnds = decide(fsub, 'ends', `${f.src.label} → ${f.tgt.label}`, endsRule, endsConf, ev, best ? best.r.alternatives.map(e => e.label) : [],
        best ? `Line from ${other.r.el.label} ended on zone ${best.r.zone}: joined to ${best.r.el.label}. Is that right?`
          : endsConf < 0.6 || f.capped ? `Does "${label || 'this line'}" join ${f.src.label} and ${f.tgt.label}?` : null);
      if (best) { dEnds.alternativeRefs = best.r.alternatives.map(e => e.s.id); dEnds.zoneEnd = { zone: best.r.zone, keep: other.r.el.s.id, end: best.k }; }
      // a drawn line that stopped short of the component it points at: "Join to…" that end, the nearest others first
      const aimed = !best && f.how !== 'bus' ? [f.a, f.b].find(x => x.r.rule === 'F-END-AIMED') : null;
      if (aimed) {
        const keep = aimed === f.a ? f.b : f.a;
        const pEnd = endAt(aimed.l, aimed.k);
        const near = elements.filter(e => e !== keep.r.el).map(e => ({ e, d: boxDist(e.s, pEnd) })).sort((x, y) => x.d - y.d).slice(0, 4).map(x => x.e);
        dEnds.rejoin = { line: f.line.id, keep: keep.r.el.s.id, end: aimed.k };
        dEnds.alternatives = near.map(e => e.label);
        dEnds.alternativeRefs = near.map(e => e.s.id);
        dEnds.ask = `The line from ${keep.r.el.label} stops short of ${aimed.r.el.label} and was joined to it. Is that right?`;
      }
      dEnds.refs.scene.push(...refs);
      const A = f.src.label, B = f.tgt.label;
      const dDir = decide(fsub, 'direction', f.bid ? 'both ways' : `${A} → ${B}`, f.dirRule, f.dirConf,
        [f.dirRule === 'F-DIR-NO-ARROWS' ? 'no arrowheads: read as two-way (skill rule)' + (legendSays.plainLine ? `; legend: plain line = "${legendSays.plainLine}"` : '')
          : f.dirRule === 'FILE-PROPERTY' ? 'the file says its direction was assumed' : f.dirRule === 'ANALYST' ? 'the analyst said which way'
            : f.dirRule === 'F-DIR-LEGEND' ? `drawn without arrowheads; taken from the legend's row ${f.legendRow.mark}: "${f.legendRow.text}"` : 'arrowheads'],
        f.assumed ? [`${A} → ${B}`, `${B} → ${A}`, 'both ways'] : f.bid ? ['one-way'] : ['both ways'],
        f.assumed ? `Which way does data go between ${A} and ${B}?` : null);
      dDir.refs.scene.push(...refs);
      const dLab = decide(fsub, 'label', label, labelRule, labelConf, [labelRule === 'ANALYST' ? 'the analyst named it' : lab ? lab.ev : 'no text near the line'], [],
        !label ? `What does the line ${f.src.label} → ${f.tgt.label} carry (protocol or data)?` : null);
      dLab.refs.scene.push(...refs);
      if (legendNote && legendNote.ok) dEnds.evidence.push(`the legend's row ${legendNote.lm.mark} ("${legendNote.lm.row.text}") names the same ends`);
      else if (legendNote && f.how !== 'bus') {
        const row = legendNote.lm.row;
        const dL = decide(fsub, 'legendEnds', row.text, 'F-LEGEND-ENDS-DIFFER', 0.5, [`flow badge "${legendNote.lm.mark}" on the line`, `the legend's row reads "${row.text}"`, `the line joins ${A} and ${B}`],
          ['the drawing', 'the legend'], `The legend's row ${legendNote.lm.mark} reads "${row.text}", but the line marked ${legendNote.lm.mark} joins ${A} and ${B}. Which is right?`);
        dL.refs.scene.push(...refs, row.ref, legendNote.lm.ref);
        dL.legendFix = legendFix(row, f.line.id);
      }
      if (legendNote && f.how === 'bus') {
        // a bus: its pairs are weighed together after the loop (the row may name any one of them)
        const k = f.line.id;
        if (!busLegend.has(k)) busLegend.set(k, { lm: legendNote.lm, ok: false, flows: [], refs: new Set() });
        const bl = busLegend.get(k);
        bl.ok = bl.ok || legendNote.ok; bl.flows.push(flow); refs.forEach(r => bl.refs.add(r));
      }
    }
    // a bus carrying a flow badge whose legend row names none of the pairs it joins: asked once for the bus (SPEC4 R3)
    for (const bl of busLegend.values()) {
      if (bl.ok) continue;
      const row = bl.lm.row, mark = bl.lm.mark, f0 = bl.flows[0];
      // (the members the row names come first: "1 more" never hides the one the row is about)
      const named = new Set(row.names.flatMap((n, k) => elements.filter(e => rowNameScore(row, k, e.label, `${e.purpose} ${roundTitles(e)}`) >= 0.6).map(e => e.label)));
      const names = [...new Set(bl.flows.flatMap(f => [f.source.label, f.target.label]))].sort((x, y) => named.has(y) - named.has(x));
      const joins = names.length > 4 ? `${names.slice(0, 4).join(', ')} and ${names.length - 4} more` : names.join(', ');
      decide({ kind: 'flow', ref: f0.id, label: f0.label, ends: `${f0.source.label} → ${f0.target.label}`, line: f0.line }, 'legendEnds', row.text, 'F-LEGEND-ENDS-DIFFER', 0.5,
        [`flow badge "${mark}" on a bus of ${bl.flows.length} inferred flows`, `the legend's row reads "${row.text}"`, `the bus joins ${joins}`],
        ['the drawing', 'the legend'], `The legend's row ${mark} reads "${row.text}", but the lines marked ${mark} form a bus joining ${joins}. Which is right?`).refs.scene.push(...bl.refs, row.ref, bl.lm.ref);
    }
    // many lines drawn without arrowheads: one answer for all of them
    const noHeads = flows.filter(f => decisions.some(d => d.subject.ref === f.id && d.field === 'direction' && d.rule === 'F-DIR-NO-ARROWS'));
    if (noHeads.length >= 3) {
      decide({ kind: 'model', ref: 'flows' }, 'directionBulk', noHeads.length, 'F-DIR-NO-ARROWS-BULK', 0.5,
        [`${noHeads.length} lines have no arrowheads and were read as two-way`], ['two-way network links'], 'Lines without arrowheads are two-way network links')
        .refs.scene.push(...noHeads.flatMap(f => f.group));
      flows.bulk = noHeads.map(f => f.id);
    }
    // the pairs a bus was expanded to and that are asked: one row for all of them (each pair's own question inside it),
    // confirmed one by one or all at once (they record what the picture does not say, §10.2)
    const busAsked = flows.filter(f => decisions.some(d => d.subject.ref === f.id && d.field === 'ends' && d.rule === 'F-BUS-EXPAND' && (d.ask || d.conf < 0.6)));
    if (busAsked.length >= 2) {
      decide({ kind: 'model', ref: 'buses' }, 'busBulk', busAsked.length, 'F-BUS-BULK', 0.5,
        [`${busAsked.length} data flows were inferred from lines that join several components`], ['they exchange data'],
        `${busAsked.length} data flows were inferred from lines that join several components (buses). Does every pair a bus joins exchange data?`)
        .refs.scene.push(...[...new Set(busAsked.flatMap(f => f.group))]);
    }
    // the same pair twice from parallel lines with the same label: one flow
    // (the directions drawn by either line make the flow's; a direction only an arrowless line gives is still assumed:
    // an arrowed A → B with an arrowless twin is two-way with an assumed direction, not two-way as drawn)
    const seen = new Map();
    const merged = [];
    const dirsOf = x => (x.bidirectional ? [`${x.source.s.id}>${x.target.s.id}`, `${x.target.s.id}>${x.source.s.id}`] : [`${x.source.s.id}>${x.target.s.id}`]);
    const ways = new Map();   // kept flow → {all, firm}: the directions all its lines give, and those drawn with an arrow
    for (const f of flows.slice()) {
      const k = [f.source.s.id, f.target.s.id].sort().join('|') + '|' + f.label.toLowerCase();
      if (seen.has(k)) {
        const g = seen.get(k);
        if (!ways.has(g)) ways.set(g, { all: new Set(dirsOf(g)), firm: new Set(g.directionAssumed ? [] : dirsOf(g)) });
        const w = ways.get(g);
        for (const d of dirsOf(f)) { w.all.add(d); if (!f.directionAssumed) w.firm.add(d); }
        if (w.all.size > 1) g.bidirectional = true;
        g.directionAssumed = [...w.all].some(d => !w.firm.has(d));
        flows.splice(flows.indexOf(f), 1);
        f.mergedInto = g;
        merged.push(f);
        decide({ kind: 'flow', ref: f.id }, 'merged', g.id, 'F-DUPLICATE', 0.8, ['same two components and label']).refs.scene.push(...f.group);
      }
      else seen.set(k, f);
    }

    // a component joined to nothing whose name is a legend's title or a notation word ("Legend", "Data flow", "Process")
    // is a legend's title or sample: the .drawio reader drops such a component on read-back (TMParse), so it is not one
    // here either, and the model the analysis uses is the model read back (invariant 6)
    const joined = new Set(flows.flatMap(f => [f.source, f.target]));
    for (const e of elements.slice()) {
      if (joined.has(e)) continue;
      // (a number alone, "2" or "(3)", joined to nothing is a step or threat marker: the reader drops it too)
      if (PARSE_NUMBER.test(e.label)) {
        elements.splice(elements.indexOf(e), 1);
        shapeRole.set(e.s.id, 'marker');
        for (const id of e.labelIds || []) textUsed.set(id, 'marker');
        ignore('shape', e.s.id, `"${e.label}" is a number joined to nothing: a marker, not a part of the system`, 'E-NUMBER-ALONE', 0.8);
        continue;
      }
      if (!(PARSE_LEGEND.test(e.label) || PARSE_NOTATION.test(e.label))) continue;
      elements.splice(elements.indexOf(e), 1);
      shapeRole.set(e.s.id, 'legend');
      for (const id of e.labelIds || []) textUsed.set(id, 'legend');
      ignore('shape', e.s.id, `"${e.label}" is joined to nothing and names the notation: a legend's title or sample, not a part of the system`, 'L-LEGEND-SAMPLE', 0.8);
    }

    // leftover text: notes (sentences, "Note:"), else unexplained
    const leftover = new Map();
    for (const t of texts) {
      if (textUsed.has(t.id)) continue;
      const isNote = /^(note|nb|n\.b\.|assumption|todo)\b/i.test(t.text) || (t.text.split(' ').length >= 5) || /[.!?]$/.test(t.text);
      leftover.set(t.id, isNote ? 'annotation' : 'unplaced');
      ignore('text', t.id, `${isNote ? 'annotation' : 'unplaced text'}: "${t.text}"`, isNote ? 'L-ANNOTATION' : 'L-UNPLACED-TEXT', isNote ? 0.8 : 0.5);
    }

    // ---- 7. zones: keep trust zones, nest by geometry, skipping groupings
    const zoneList = containers.filter(s => zoneDraft.get(s.id).kind === 'zone').sort((a, b) => area(b) - area(a));
    const zoneOfPoint = p => zoneList.filter(z => inside(z, p)).sort((a, b) => area(a) - area(b))[0] || null;
    const zones = zoneList.map(s => ({ s, label: zoneDraft.get(s.id).title || 'Unnamed trust zone' }));
    for (const z of zones) {
      const outer = zoneList.filter(o => o !== z.s && area(o) > area(z.s) && inside(o, C(z.s))).sort((a, b) => area(a) - area(b))[0];
      z.parentS = outer || null;
    }
    const groupings = containers.filter(s => zoneDraft.get(s.id).kind === 'grouping');

    // ---- 8. type, context, crown jewels, AI
    for (const e of elements) {
      const s = e.s, low = ocrFix(e.label).toLowerCase(), lowP = ocrFix(e.purpose).toLowerCase();
      const eRef = (field, value, rule, conf, ev, alt = [], ask = null) => { const d = decide({ kind: 'element', ref: s.id, label: e.label }, field, value, rule, conf, ev, alt, ask); d.refs.scene.push(...e.ids); return d; };
      // a lexicon word read with one OCR slip: noted for typing; asked only through the label's one spelling question
      if (low !== e.label.toLowerCase()) eRef('ocrReading', low, 'O-LEXICON-NEAR', 0.6, [`"${e.label}" read as "${low}" for typing`]);
      const zoneS = zoneOfPoint(C(s));
      const zoneLabel = zoneS ? zoneDraft.get(zoneS.id).title.toLowerCase() : '';
      const head = headNoun(low);
      let type = null, rule = '', conf = 0, ev = [], alt = [];
      const props = s.props || {};
      const fileType = typeOf(props.type);
      if (OV.type[s.id]) { type = OV.type[s.id]; rule = 'ANALYST'; conf = 1; ev.push('the analyst said so'); }
      else if (fileType) { type = fileType; rule = 'FILE-PROPERTY'; conf = 1; ev.push(`type=${props.type} in the file`); }
      else if (s.kind === 'cylinder' || s.kind === 'document') { type = 'datastore'; rule = 'T-SHAPE-STORE'; conf = 0.9 * (s.conf || 1); ev.push(`${s.kind} shape`); }
      else if (s.kind === 'doubleellipse') { type = 'cluster'; rule = 'T-SHAPE-DOUBLE-CIRCLE'; conf = 0.95; ev.push('double circle'); }
      else if (s.kind === 'actor') { type = 'entity'; rule = 'T-SHAPE-ACTOR'; conf = 0.9; ev.push('actor shape'); }
      if (!type && s.icon) {
        const r = ICON_RULES.find(x => x.re.test(s.icon.toLowerCase()));
        if (r) { type = r.type; rule = 'T-ICON-NAME'; conf = 0.85; ev.push(`icon "${s.icon}": ${r.why}`); }
      }
      // label words: the head noun decides ("Customer DB" is a store, "Customer Portal" is not a customer)
      const last = head.split(' ').pop();
      const ds = hits('datastore', head) || hits('datastore', low), en = hits('entity', last), out = hits('outside', low);
      const pr = hits('process', last) || hits('process', head) || hits('process', low.replace(/\(.*?\)/g, ' '));
      // (a negated phrase names what the zone is not: "Private Subnet (No internet route)")
      const thirdZone = !!zoneLabel && /third[- ]part|partner|vendor|supplier|external|internet|customer|saas/.test(zoneLabel.replace(/\b(no|not|non|without)\b[\s-]+[a-z-]+/g, ' '));
      const dev = hits('device', last);
      const cl = hits('cluster', head) || hits('cluster', low.replace(/\(.*?\)/g, ''));
      const outsideAll = !zoneS;
      const lw = { type: null, rule: '', conf: 0, ev: '' };
      if (hits('datastore', last) || (hits('datastore', head) && !pr)) Object.assign(lw, { type: 'datastore', rule: 'T-LABEL-HEAD-STORE', conf: 0.8, ev: `head noun "${head}"` });
      else if (en) Object.assign(lw, { type: 'entity', rule: 'T-LABEL-HEAD-PEOPLE', conf: 0.8, ev: `head noun "${last}"` });
      else if (thirdZone) Object.assign(lw, { type: 'entity', rule: 'T-ZONE-THIRD-PARTY', conf: 0.7, ev: `in "${zoneLabel}": run by someone else` });
      else if (dev && !pr) Object.assign(lw, { type: 'entity', rule: 'T-LABEL-DEVICE', conf: 0.6, ev: `end-user device "${dev}"` });
      else if (out && (outsideAll || /third[- ]part|partner|vendor|supplier|external/.test(zoneLabel)) && !/identity provider|idp/.test(low)) Object.assign(lw, { type: 'entity', rule: 'T-LABEL-OUTSIDE-PARTY', conf: 0.7, ev: `"${out}" and ${outsideAll ? 'outside every trust zone' : 'in "' + zoneLabel + '"'}` });
      else if (pr) Object.assign(lw, { type: 'process', rule: 'T-LABEL-PROCESS-WORD', conf: 0.75, ev: `head noun "${pr}"` });
      else if (ds) Object.assign(lw, { type: 'datastore', rule: 'T-LABEL-STORE-WORD', conf: 0.65, ev: `store word "${ds}"` });
      else if (cl && !hits('datastore', low)) Object.assign(lw, { type: 'cluster', rule: 'T-LABEL-CLUSTER', conf: 0.6, ev: `cluster word "${cl}"` });
      else if (hits('datastore', lowP) && !hits('entity', lowP)) Object.assign(lw, { type: 'datastore', rule: 'T-PURPOSE-STORE', conf: 0.6, ev: `purpose says "${hits('datastore', lowP)}"` });
      if (!type && lw.type) { type = lw.type; rule = lw.rule; conf = lw.conf; ev.push(lw.ev); }
      else if (type && lw.type && lw.type !== type && rule !== 'FILE-PROPERTY' && rule !== 'ANALYST') {
        // the label disagrees with the icon/shape: a person icon called "Partner API" etc. Strong label heads win over icons.
        if (lw.conf >= 0.7 && rule === 'T-ICON-NAME') { alt.push(type); ev.push(`icon said ${type}, the label says ${lw.type} (${lw.ev})`); type = lw.type; rule = lw.rule + '>ICON'; conf = 0.6; }
        // (in a picture the shape was read by the reader, which takes a brick-wall or a tilted icon for a cylinder: asked)
        else { alt.push(lw.type); conf = Math.min(conf, isPicture ? 0.55 : 0.75); ev.push(`label suggests ${lw.type} (${lw.ev})`); }
      } else if (type && lw.type === type) conf = Math.min(0.97, conf + 0.08);
      if (!type && s.kind === 'ellipse') { type = 'process'; rule = 'T-SHAPE-CIRCLE'; conf = 0.75; ev.push('circle (CSA process)'); }
      if (!type && s.kind === 'cloud') { type = 'entity'; rule = 'T-SHAPE-CLOUD'; conf = 0.6; ev.push('cloud shape'); alt.push('process'); }
      if (!type && outsideAll && zoneList.length && (C(s).x < page.w * 0.12 || C(s).x > page.w * 0.88)) { type = 'entity'; rule = 'T-POSITION-OUTSIDE'; conf = 0.45; ev.push('outside every zone, at the page edge'); alt.push('process'); }
      if (!type) { type = 'process'; rule = 'T-DEFAULT-PROCESS'; conf = 0.5; ev.push('no shape, icon or word says otherwise'); alt.push('datastore', 'entity'); }
      // (in a picture, a component inside one of the system's own trust zones is most likely one of its processes: not
      // asked one by one; outside every zone it may be someone else's (an entity), and is asked)
      if (rule === 'T-DEFAULT-PROCESS' && isPicture && zoneS && zoneLabel) { conf = 0.6; ev.push(`inside the trust zone "${zoneLabel}": taken as one of the system's processes`); }
      e.type = type;
      eRef('type', type, rule, conf, ev, alt, conf < 0.6 ? `Is "${e.label}" ${TYPE_ASK[type] || type}${alt.length ? ' or ' + (TYPE_ASK[alt[0]] || alt[0]) : ''}?` : null);

      // zone membership (innermost trust zone containing the centre); a centre near a border is uncertain
      e.zoneS = zoneS;
      const near = zoneList.filter(z => z !== zoneS && borderDist(z, C(s)) < 0.25 * Math.min(s.w, s.h) + 2);
      eRef('zone', zoneS ? zoneDraft.get(zoneS.id).title : null, 'Z-CENTRE-INNERMOST', near.length ? 0.55 : 0.95,
        [`centre (${Math.round(C(s).x)}, ${Math.round(C(s).y)})`, ...groupings.filter(g => inside(g, C(s))).map(g => `also inside grouping "${zoneDraft.get(g.id).title}" (not a zone)`)],
        near.map(z => zoneDraft.get(z.id).title), near.length ? `"${e.label}" sits on the border of "${zoneDraft.get(near[0].id).title}": which zone is it in?` : null);

      // context: stated in the caption (purpose), words for sensitivity / auth, the zone for trust
      const flowText = flows.filter(f => f.source === e || f.target === e).map(f => f.label).join(' ; ');
      const sens = allHits('sensitive', `${e.label} ${e.purpose}`);
      const sensF = sens.length ? [] : allHits('sensitive', flowText);
      e.context = {
        purpose: e.purpose,
        sensitivity: sens.length ? `${sens.join(', ')} (stated)` : sensF.length ? `${sensF.join(', ')} (assumed from its data flows)` : '',
        auth: (() => { const a = allHits('auth', `${e.label} ${e.purpose}`); if (a.length) return a.join(', '); const b = allHits('auth', flows.filter(f => f.target === e).map(f => f.label).join(' ; ')); return b.length ? `${b.join(', ')} (assumed from its inbound flows)` : ''; })(),
        trust: zoneS ? `In trust zone "${zoneDraft.get(zoneS.id).title}"` : type === 'entity' ? 'Outside every trust zone (assumed untrusted)' : '',
      };
      // the file's own statements win over every word rule; the analyst's over the file
      const ctxSaid = OV.context[s.id] || {};
      for (const f of CONTEXT) {
        const v = fileProp(props, f);
        if (v) { e.context[f] = v; eRef('context.' + f, v, 'FILE-PROPERTY', 1, [`${f} in the file`]); }
        if (typeof ctxSaid[f] === 'string') { e.context[f] = ctxSaid[f]; eRef('context.' + f, ctxSaid[f], 'ANALYST', 1, ['the analyst said so']); }
      }
      e.ai = !!(hits('ai', `${e.label} ${e.purpose}`) || ICON_AI.test(String(s.icon || '').toLowerCase()));
      if (e.ai) eRef('ai', true, 'A-WORDS', 0.75, [hits('ai', `${e.label} ${e.purpose}`) ? `word "${hits('ai', `${e.label} ${e.purpose}`)}"` : `icon "${s.icon}"`]);
      const fileAi = yesNo(props.ai);
      if (fileAi !== null) { e.ai = fileAi; eRef('ai', fileAi, 'FILE-PROPERTY', 1, [`ai=${props.ai} in the file`]); }
      if (typeof OV.ai[s.id] === 'boolean') { e.ai = OV.ai[s.id]; eRef('ai', e.ai, 'ANALYST', 1, ['the analyst said so']); }
    }
    const elRef = (e, field, value, rule, conf, ev, alt = [], ask = null) => { const d = decide({ kind: 'element', ref: e.s.id, label: e.label }, field, value, rule, conf, ev, alt, ask); d.refs.scene.push(...e.ids); return d; };

    // the analyst asked for one trust zone round the system's own components (those drawn in no zone)
    if (OV.addZoneAroundSystem) {
      const sys = elements.filter(e => !e.zoneS && e.type !== 'entity');
      if (sys.length) {
        const b = sys.map(e => e.s).reduce((a, x) => union(a, x), { x: sys[0].s.x, y: sys[0].s.y, w: sys[0].s.w, h: sys[0].s.h });
        const pad = 0.5 * unit;
        const zsys = { id: '_system', x: b.x - pad, y: b.y - pad, w: b.w + 2 * pad, h: b.h + 2 * pad };
        const label = 'Internal network (assumed)';
        zoneDraft.set(zsys.id, { s: zsys, title: label, how: 'analyst', kind: 'zone' });
        zones.push({ s: zsys, label, parentS: null });
        for (const e of sys) { e.zoneS = zsys; if (!e.context.trust) e.context.trust = `In trust zone "${label}"`; }
        decide({ kind: 'model', ref: '_system', label }, 'addZone', true, 'ANALYST', 1, [`the analyst asked for a zone round ${sys.length} components drawn in no zone`]);
      }
    }

    // context hints (E-D11, D12, B7): only what is still empty, always "(assumed …)"
    for (const e of elements) {
      const zl = e.zoneS ? zoneDraft.get(e.zoneS.id).title : '';
      const h = contextHints({ label: e.label, type: e.type, icon: e.s.icon, purpose: e.context.purpose, sensitivity: e.context.sensitivity, zoned: !!e.zoneS }, zl);
      for (const f of ['purpose', 'sensitivity']) {
        if (!h[f] || e.context[f]) continue;
        e.context[f] = h[f];
        elRef(e, 'context.' + f, h[f], 'C-HINT', 0.5, [h.why], [], `Is "${h[f]}" right for the ${f} of "${e.label}"?`);
      }
      if (h.askSensitivity && !e.context.sensitivity) elRef(e, 'context.sensitivity', '', 'C-HINT-EMPTY', 0.4, ['a data store: what it holds decides how sensitive it is'], [], `What data does "${e.label}" hold (its sensitivity)?`);
    }

    // crown jewels: marked (★ or a nearby star, "crown jewel" / "highly sensitive" words, crown_jewel=yes) -> set
    for (const m of markers.filter(x => x.star)) {
      const e = elements.map(x => ({ x, d: boxDist(capBox.get(x.s.id), C(m.s)) })).filter(o => o.d <= 0.8 * unit).sort((a, b) => a.d - b.d)[0];
      if (e) { e.x.star = true; e.x.starEv = `star shape ${m.s.id} beside it`; e.x.ids.push(m.s.id); }
    }
    for (const e of elements) {
      const p = e.s.props || {};
      e.crownJewel = null;
      const said = OV.crownJewel[e.s.id], fileCj = yesNo(p.crown_jewel);
      if (typeof said === 'boolean') { e.crownJewel = said; elRef(e, 'crownJewel', said, 'ANALYST', 1, ['the analyst said so']); continue; }
      if (fileCj !== null) { e.crownJewel = fileCj; elRef(e, 'crownJewel', fileCj, 'FILE-PROPERTY', 1, [`crown_jewel=${p.crown_jewel} in the file`]); continue; }
      const words = hits('crown', `${e.label} ${e.purpose}`);
      if (e.star || words) {
        e.crownJewel = true;
        elRef(e, 'crownJewel', true, e.star ? 'CJ-STAR' : 'CJ-WORDS', e.star ? (legendSays.star ? 0.95 : 0.85) : 0.9,
          [e.star ? (e.starEv || 'star in its label') + (legendSays.star ? '; legend: ★ = crown jewel' : '') : `"${words}" in its caption`]);
      }
    }

    // a zone named with a notation word that holds nothing: the .drawio reader drops it too (as above)
    for (const z of zones.slice()) {
      if (!PARSE_NOTATION.test(z.label) || elements.some(e => e.zoneS === z.s) || zones.some(o => o.parentS === z.s)) continue;
      zones.splice(zones.indexOf(z), 1);
      zoneDraft.get(z.s.id).kind = 'empty';
      decide({ kind: 'container', ref: z.s.id, label: z.label }, 'kind', 'empty', 'Z-NOTATION-EMPTY', 0.8, [`"${z.label}" names the notation and holds nothing`]);
    }

    // ---- 9. ids in reading order, the skill's model.json
    const rowBand = Math.max(unit, page.h / 30);
    const order = (a, b) => Math.round(a.y / rowBand) - Math.round(b.y / rowBand) || a.x - b.x;
    const zs = zones.slice().sort((a, b) => order(a.s, b.s));
    const zid = new Map(zs.map((z, i) => [z.s.id, 'z' + (i + 1)]));
    const es = elements.slice().sort((a, b) => order(a.s, b.s));
    const eid = new Map(es.map((e, i) => [e, 'e' + (i + 1)]));
    const fs = flows.slice().sort((a, b) => order(a.source.s, b.source.s) || order(a.target.s, b.target.s));
    const box = s => ({ x: r1(s.x), y: r1(s.y), w: r1(s.w), h: r1(s.h) });
    const notes = [];
    for (const g of groupings) notes.push(`"${zoneDraft.get(g.id).title || 'an unnamed box'}" only groups components (${zoneDraft.get(g.id).d.rule}): left out as a trust zone.`);
    for (const f of flowDrafts.filter(x => x.how === 'bus' && x.capped).slice(0, 1)) notes.push(`A bus joining ${f.busSize} components was connected to one representative component, not expanded.`);
    const busCount = new Set(flowDrafts.filter(x => x.how === 'bus').map(x => x.line.id)).size;
    if (busCount) notes.push(`${busCount} bus / fan-out line${busCount > 1 ? 's were' : ' was'} expanded into one flow per component pair.`);
    const noArrow = flows.filter(f => f.bidirectional && decisions.find(d => d.subject.ref === f.id && d.field === 'direction' && d.rule === 'F-DIR-NO-ARROWS'));
    if (noArrow.length) notes.push(`${noArrow.length} connector${noArrow.length > 1 ? 's have' : ' has'} no arrowheads: read as two-way.`);
    for (const d of decisions.filter(x => x.field === 'ends' && /ZONE-END/.test(x.rule))) notes.push(`"${d.subject.label || 'A flow'}" ends on a zone: joined to the component it most plausibly serves (${d.evidence.find(v => /re-pointed/.test(v)) || ''}).`);
    for (const e of elements.filter(x => x.named === 'mine')) notes.push(`"${e.label}" had no label: the name is mine.`);
    const model = {
      name: title ? title.text : (scene.source || {}).file || 'Data flow diagram',
      source: { file: (scene.source || {}).file || '', width: page.w, height: page.h, kind: (scene.source || {}).kind || '' },
      zones: zs.map(z => Object.assign({ id: zid.get(z.s.id), label: z.label, parent: z.parentS ? zid.get(z.parentS.id) : null }, box(z.s))),
      elements: es.map(e => Object.assign({ id: eid.get(e), label: e.label, type: e.type, zone: e.zoneS ? zid.get(e.zoneS.id) : null }, box(e.s), {
        purpose: e.context.purpose, sensitivity: e.context.sensitivity, auth: e.context.auth, trust: e.context.trust,
        crownJewel: e.crownJewel, ai: e.ai })),
      flows: fs.map((f, i) => Object.assign({ id: 'f' + (i + 1), source: eid.get(f.source), target: eid.get(f.target), label: f.label, bidirectional: f.bidirectional },
        f.directionAssumed ? { directionAssumed: true } : {})),
      notes,
    };
    // crown-jewel proposals (E-E14, E15): scored; asked about when the diagram marks none
    const proposals = proposeCrownJewels(toTM(model));
    model.crownJewelCandidates = proposals.map(c => ({ id: c.id, label: c.label, why: c.why, score: c.score, tier: c.tier, preticked: c.preticked }));
    if (!elements.some(e => e.crownJewel === true)) {
      for (const c of proposals) {
        const e = es[+c.id.slice(1) - 1];
        if (e) elRef(e, 'crownJewelCandidate', true, 'CJ-CANDIDATE', Math.min(0.6, 0.15 * c.score), c.why, [], `Is "${e.label}" a crown jewel?`);
      }
    }
    // decisions refer to scene ids; give them the model ids too
    const sceneToModel = new Map([...zs.map(z => [z.s.id, zid.get(z.s.id)]), ...es.map(e => [e.s.id, eid.get(e)])]);
    const flowToModel = new Map(fs.map((f, i) => [f.id, 'f' + (i + 1)]));
    const sceneIds = new Set([...shapes, ...textsAll, ...lines, ...(scene.noise || [])].map(x => x.id));
    for (const d of decisions) {
      d.subject.modelId = sceneToModel.get(d.subject.ref) || flowToModel.get(d.subject.ref) || null;
      if (!d.refs.scene.length && typeof d.subject.ref === 'string') d.refs.scene.push(...d.subject.ref.split(/[,+]/).filter(x => sceneIds.has(x)));
      d.refs.scene = [...new Set(d.refs.scene)];
    }

    // ---- 10. accounting: every shape, line and text has exactly one fate (invariant 3)
    const byId = {};
    const unaccounted = [];
    const tally = (list, fateOf) => {
      const out = { total: list.length, fate: {} };
      for (const x of list) {
        const f = fateOf(x);
        if (!f) { unaccounted.push(x.id); continue; }
        byId[x.id] = f;
        out.fate[f] = (out.fate[f] || 0) + 1;
      }
      return out;
    };
    const elementShapes = new Set(elements.map(e => e.s.id));
    const accShapes = tally(shapes, s => {
      const r = shapeRole.get(s.id);
      if (r === 'node') return elementShapes.has(s.id) ? 'element' : ignored.some(i => i.ref === s.id) ? 'decoration' : null;
      if (r === 'container') { const k = zoneDraft.get(s.id).kind; return k === 'zone' || k === 'grouping' || k === 'frame' ? k : k === 'empty' ? 'decoration' : null; }
      if (r) return r;   // legend, titleblock, badge, header, marker
      return s.w <= 2 || s.h <= 2 ? 'decoration' : null;   // too thin to be a part of the system (a rule or a hairline)
    });
    const flowLine = new Map();
    for (const f of flowDrafts) for (const l of f.group) if (!flowLine.has(l.id)) flowLine.set(l.id, f.how === 'bus' ? 'bus' : 'flow');
    for (const f of merged) if (f.how !== 'bus') flowLine.set(f.line, 'duplicate');
    const accLines = tally(lines, l => {
      const r = lineRole.get(l.id);
      if (r === 'legend' || r === 'leader' || r === 'boundary' || r === 'notflow') return r;
      if (r === 'loose') return 'dangling';
      if (flowLine.has(l.id)) return flowLine.get(l.id);
      if (!l.pts || l.pts.length < 2) { decide({ kind: 'line', ref: l.id }, 'flow', null, 'F-NO-POINTS', 0.9, ['a line with fewer than two points']).refs.scene.push(l.id); return 'dangling'; }
      return null;
    });
    const nameFate = new Map();
    for (const e of el.values()) {
      const how = (e.ev[0] || '').split(':')[0];
      for (const id of e.labelIds || []) nameFate.set(id, /^caption/.test(how) ? 'caption' : 'label');
      for (const id of e.purposeIds || []) nameFate.set(id, 'purpose');
    }
    const accTexts = tally(textsAll, t => {
      if (!clean(t.text)) return 'unplaced';
      const u = textUsed.get(t.id);
      if (!u) return leftover.get(t.id) || null;
      if (u === 'legend' || u === 'titleblock' || u === 'title') return u;
      if (u === 'marker') return 'annotation';
      if (/^zone:/.test(u)) return 'zone-title';
      if (/^flowlabel:/.test(u)) return 'flow-label';
      if (/^(name|caption):/.test(u)) return nameFate.get(t.id) || null;
      return null;
    });
    for (const id of unaccounted) {
      const kind = shapes.some(s => s.id === id) ? 'shape' : lines.some(l => l.id === id) ? 'line' : 'text';
      decide({ kind, ref: id }, 'unaccounted', null, 'ACCOUNTING', 0.3, ['no rule used or explained it'], [], `This ${kind} wasn't used or explained: what is it?`).refs.scene.push(id);
    }
    const accounted = { shapes: accShapes, lines: accLines, texts: accTexts, noise: { total: (scene.noise || []).length }, unaccounted, byId };

    // Pictures (the review list is the analyst's work, §10.2 "Mistakes surfaced"): text the reading placed nowhere is shown
    // by the self-check against the picture (captions with no component, marked on it), not asked one by one; an OCR "*"
    // after a caption is not asked when a drawn star or the caption's words already mark the component; a component
    // whose name was not read is asked its name (a `fill` question), and each data flow joined to it is asked apart (a
    // `model` question on that flow: which component is that end?), since none of them can be right until it is named
    const crownSid = new Set(elements.filter(e => e.crownJewel === true).map(e => e.s.id));
    const flowsOfSid = new Map();
    for (const f of flows) for (const e of [f.source, f.target]) flowsOfSid.set(e.s.id, (flowsOfSid.get(e.s.id) || 0) + 1);
    // (its type, a guess with no name to go on, is not asked apart)
    const unnamedSid = new Set(elements.filter(e => e.named === 'mine').map(e => e.s.id));
    if (isPicture) {
      for (const d of decisions) if (d.rule === 'E-UNNAMED') {
        const k = flowsOfSid.get(d.subject.ref) || 0;
        d.ask = `${d.ask.replace(/\?$/, '')}${k ? `, joined by ${k} data flow${k > 1 ? 's' : ''}` : ''}? Name it, or remove it in the table if it is not a component.`;
      }
      for (const f of flows) {
        const un = [f.source, f.target].find(e => unnamedSid.has(e.s.id));
        if (!un) continue;
        const other = un === f.source ? f.target : f.source;
        const d = decisions.find(x => x.field === 'ends' && x.subject.kind === 'flow' && x.subject.ref === f.id);
        if (!d || d.rule === 'ANALYST') continue;
        const what = `unlabelled ${un.s.icon || un.s.kind === 'image' ? 'icon' : un.s.kind === 'rect' ? 'box' : un.s.kind} at (${Math.round(un.s.x)}, ${Math.round(un.s.y)})`;
        d.conf = Math.min(d.conf, 0.45);
        d.evidence = [`one end is the ${what}`].concat(d.evidence || []);
        // a zone end re-pointed keeps its own question (and its "Join to…"), told of the unlabelled end too
        d.ask = d.zoneEnd && d.ask ? `${d.ask} (${d.zoneEnd.keep === un.s.id ? 'Its other end is' : 'It was joined to'} the ${what}.)`
          : `The line from ${other.label} ends at the ${what}. Which component does it join? Name it, or join the line to another component.`;
        if (d.zoneEnd) continue;
        // "Join to…" re-joins the line's end at the unlabelled icon (a single line; a bus's drops are joined in the table)
        if (f.how === 'line') d.rejoin = { line: f.line, keep: other.s.id, end: f.aEnd === un.s.id ? 0 : 1 };
        const near = elements.filter(e => e !== un && e !== other && !unnamedSid.has(e.s.id)).map(e => ({ e, dd: boxDist(e.s, C(un.s)) }))
          .sort((a, b) => a.dd - b.dd).slice(0, 4).map(x => x.e);
        d.alternatives = near.map(e => e.label);
        d.alternativeRefs = near.map(e => e.s.id);
      }
    }
    // components typed as processes only because nothing in the picture says what they are: one row for all of them
    // (the review list shows each one's type inside it), as for lines without arrowheads
    const byDefault = isPicture ? decisions.filter(d => d.rule === 'T-DEFAULT-PROCESS' && d.field === 'type' && d.conf < 0.6 && !unnamedSid.has(d.subject.ref)) : [];
    if (byDefault.length >= 3) {
      decide({ kind: 'model', ref: 'elements' }, 'typeBulk', byDefault.length, 'T-DEFAULT-BULK', 0.5,
        [`${byDefault.length} components have no shape, icon or word that says what they are, so each was read as a process`], ['processes'],
        `${byDefault.length} components were read as processes because nothing in the picture says what they are. Are they processes?`)
        .refs.scene.push(...byDefault.map(d => d.subject.ref));
    }
    const asked = d => !(isPicture && d.rule === 'L-UNPLACED-TEXT') && !(isPicture && d.rule === 'F-DANGLING' && d.far) && !(d.rule === 'CJ-STAR-OCR' && crownSid.has(d.subject.ref))
      && !(isPicture && d.field === 'type' && unnamedSid.has(d.subject.ref) && d.rule !== 'ANALYST');
    const uncertainties = decisions.filter(d => (d.ask || d.conf < 0.6) && asked(d)).sort((a, b) => a.conf - b.conf);
    const zoneEndRepointed = decisions.filter(d => d.field === 'ends' && /ZONE-END|ZONE-GLUED/.test(d.rule) && d.subject.modelId).length;
    const busFlows = flowDrafts.filter(x => x.how === 'bus').length;
    const counts = {
      drawn: { zones: containers.length, components: nodes.length, lines: lines.length },
      model: { zones: model.zones.length, elements: model.elements.length, flows: model.flows.length },
      expanded: { bus: busFlows - busCount, duplicateMerged: merged.length, zoneEndRepointed },
    };
    // each model id's scene item(s): how the page records an edit as an override that a rebuild replays (by scene id).
    // A flow: its line (bus flows share their trunk), the scene id of the end the line's 'forward' starts at, its lines.
    const idsOf = {
      zones: Object.fromEntries(zs.map(z => [zid.get(z.s.id), z.s.id])),
      elements: Object.fromEntries(es.map(e => [eid.get(e), e.s.id])),
      flows: Object.fromEntries(fs.map((f, i) => [`f${i + 1}`, { line: f.line, a: f.aEnd || null, group: f.group.slice(0, 40) }])),
    };
    return { model, decisions, uncertainties, ignored, accounted, counts, sceneIds: idsOf,
      stats: { unit, fontPx, tol: TOL, legends: legends.length, markers: markers.length, ms: Math.round(now() - started) } };
  }

  /** "Legend", "Key", "Notation"… as a title; one OCR slip allowed in words of five letters or more. */
  // TMParse's own tests for a legend's title and a notation sample (tm-parse.js LEGEND, NOTATION), kept the same
  const PARSE_NUMBER = /^\s*[(#]?\d{1,4}[.)]?\s*$/;
  const PARSE_LEGEND = /^(legend|key|diagram key|notation)\s*:?$/i;
  const PARSE_NOTATION = /^(external entit(y|ies)|entit(y|ies)|process(es)?|cluster of processes|process clusters?|multiple processes|complex process(es)?|data ?stores?|trust boundar(y|ies)|trust zones?|boundar(y|ies)|data ?flows?|threats?|threat events?|interactors?|actors?)\s*:?$/i;
  // ---- a slide's flow badges and legend rows (SPEC4 R2, R3)
  const BADGE = /^[(#]?([A-Za-z]|[A-Za-z]?\d{1,2}[A-Za-z]?)[.)]?$/;
  const WEAK_MARK = /^[(#]?[A-Za-z]\d{1,2}[A-Za-z]?[.)]?$/;   // "R1", "S3": as often a component's short name
  const markKey = t => String(t || '').replace(/[()#.\s]/g, '').toLowerCase();
  const LEGEND_HEADING = /^(legend|key|diagram key|notation|symbols|data ?flows?|flows?|flow (key|types|legend)|connectors?|lines?|line styles?|trust boundar(y|ies)|boundar(y|ies)|trust zones?|zones?|security zones?|icons?)$/i;
  /** A legend's heading on a slide: "Data Flows (main paths)", "Zones & Boundaries", "Key:". */
  function isLegendHeading(text) {
    const t = String(text || '').replace(/\(.*?\)|\[.*?\]/g, ' ').replace(/[:：]\s*$/, '').replace(/\s+/g, ' ').trim();
    if (!t || t.length > 60) return false;
    return t.split(/\s*(?:&|\band\b|\/|,|\+)\s*/i).filter(Boolean).every(x => LEGEND_HEADING.test(x));
  }
  const ARROW_RE = /\s*(<-->|<->|<=>|-->|->|=>|<--|<-|[→⟶➔➜➝➞⇒⇢⇨↦↣←⟵⇐⇠⇦↔⟷⇔⇄⇆⇋⇌])\s*/;
  const ARROW_SPLIT = new RegExp(ARROW_RE.source.replace('(', '(?:'));   // the same, splitting a row at its arrows
  // (only a glyph with heads at both ends, such as ↔, means both ways; a dashed one-head arrow ⇢ is one way)
  const arrowWay = a => (/^(<-->|<->|<=>|[↔⟷⇔⇄⇆⇋⇌])$/.test(a) ? 'both' : /^(<--|<-|[←⟵⇐⇠⇦])$/.test(a) ? 'back' : 'fwd');
  /**
   * A legend row "A → B  label" (or "A ↔ B ↔ C  label"): {text, names, arrows, label, loose}. The row's style or a wide
   * gap (parts) says where the ends stop; without one the last name runs into the label (loose) until a match splits it.
   * Its text is data: only its words are compared with the components' names.
   */
  function legendRow(text, parts) {
    const t = clean(text);
    const out = { text: t.slice(0, 200), names: [], arrows: [], label: '', loose: false };
    if (!ARROW_RE.test(t)) { out.label = t.slice(0, 200); return out; }
    let ends = t, label = null;
    if (Array.isArray(parts) && parts.length >= 2) {
      let k = -1;
      parts.forEach((x, i) => { if (ARROW_RE.test(x)) k = i; });
      if (k >= 0) {
        if (new RegExp(ARROW_RE.source + '$').test(parts[k]) && k + 1 < parts.length) k++;
        ends = parts.slice(0, k + 1).join(' ');
        label = parts.slice(k + 1).join(' ');
      }
    }
    const bits = ends.split(ARROW_SPLIT);
    const arrows = [];
    ends.replace(new RegExp(ARROW_RE.source, 'g'), (m, a) => { arrows.push(arrowWay(a)); return m; });
    out.names = bits.map(clean).filter((x, i) => x || i < bits.length - 1).slice(0, 6);
    out.arrows = arrows.slice(0, out.names.length - 1);
    if (label === null) {
      // no style or gap: the label starts at the first word in lower case after the last name's first word
      const last = (out.names[out.names.length - 1] || '').split(' ');
      const k = last.findIndex((w, i) => i > 0 && /^[a-z]/.test(w));
      out.loose = true;
      out.label = k > 0 ? last.slice(k).join(' ') : '';
      out.lastWords = last;
    } else out.label = clean(label);
    out.label = out.label.slice(0, 200);
    return out;
  }
  // a legend's shorthand for a component's name: abbreviations, plurals, word starts, initials
  const ABBR = { fw: 'firewall', fws: 'firewall', gw: 'gateway', gws: 'gateway', db: 'database', dbs: 'database', svc: 'service', svcs: 'service', srv: 'server',
    srvs: 'server', app: 'application', apps: 'application', lb: 'balancer', ws: 'workstation', mgmt: 'management', mgt: 'management', admin: 'administrative',
    ops: 'operations', env: 'environment', net: 'network', nw: 'network', sec: 'security', msg: 'message', ext: 'external', int: 'internal', corp: 'corporate',
    ent: 'enterprise', infra: 'infrastructure', sys: 'system', prod: 'production', dev: 'development', mon: 'monitoring', repl: 'replica' };
  const STOPW = new Set(['the', 'a', 'an', 'to', 'of', 'and', 'for', 'via', 'from', 'in', 'on', 'all', 'its', 'with']);
  const wordsOf = x => String(x || '').toLowerCase().replace(/&/g, ' ').split(/[^a-z0-9]+/).filter(w => w && !STOPW.has(w));
  const stemOf = w => w.replace(/(ies|es|s)$/, '');
  /** How much of a legend's name (0..1 of its words) a component's label, description and zone account for. */
  function nameMatch(name, label, extra) {
    const L = wordsOf(name);
    if (!L.length) return 0;
    const E = wordsOf(`${label} ${extra}`), initials = wordsOf(label).map(w => w[0]).join('');
    let hit = 0;
    for (const w of L) {
      const ok = [w, ABBR[w]].filter(Boolean).some(f => E.some(e => {
        const sf = stemOf(f), se = stemOf(e);
        return se === sf || (sf.length >= 3 && se.length >= 3 && (se.startsWith(sf) || sf.startsWith(se)));
      })) || initials === w || (w.length >= 3 && initials.includes(w));
      if (ok) hit++;
    }
    return hit / L.length;
  }
  /** The consecutive pair of a legend row's names that are the flow's two ends: {i, same} (same: A is names[i]), or null. */
  function rowNameScore(row, k, label, extra) {
    if (!(row.loose && k === row.names.length - 1)) return nameMatch(row.names[k], label, extra);
    // the last name runs into the label: the start of it that matches best
    let best = 0;
    for (let j = 1; j <= row.lastWords.length; j++) best = Math.max(best, nameMatch(row.lastWords.slice(0, j).join(' '), label, extra) - 0.001 * j);
    return best;
  }
  function legendPair(row, aLabel, aExtra, bLabel, bExtra) {
    const n = row.names.length;
    const score = (k, label, extra) => rowNameScore(row, k, label, extra);
    let best = null;
    for (let i = 0; i < n - 1; i++) {
      for (const same of [true, false]) {
        const x = score(i, same ? aLabel : bLabel, same ? aExtra : bExtra), y = score(i + 1, same ? bLabel : aLabel, same ? bExtra : aExtra);
        if (x >= 0.6 && y >= 0.6 && (!best || x + y > best.s + 1e-9)) best = { i, same, s: x + y };
      }
    }
    return best;
  }
  function isLegendTitle(text) {
    const w = String(text).trim().replace(/\s*:$/, '').toLowerCase();
    return LEX.legend.some(k => k === w || (k.length >= 5 && w.length >= 5 && lev(k, w) <= 1));
  }
  function lev(a, b) {
    const d = Array.from({ length: a.length + 1 }, (_, i) => [i]);
    for (let j = 1; j <= b.length; j++) d[0][j] = j;
    for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    return d[a.length][b.length];
  }
  function headNoun(label) {
    const s = String(label || '').replace(/\(.*?\)|\[.*?\]/g, ' ').replace(/[–—:|].*$/, ' ').replace(/[^A-Za-z0-9+ -]/g, ' ').trim().toLowerCase();
    const w = s.split(/\s+/).filter(x => x && !/^(a|b|c|\d+|primary|secondary|standby|prod|dev|test|v\d+|ii|iii)$/.test(x));
    return w.slice(-2).join(' ');
  }
  const r1 = v => Math.round(v * 10) / 10;

  // ------------------------------------------------------------------------------------------- the file's own statements
  const TYPES = ['entity', 'process', 'cluster', 'datastore'];
  /** The types as a question names them (the page's words, TMParse.TYPE_LABELS, with their article). */
  const TYPE_ASK = { entity: 'an external entity', process: 'a process', cluster: 'a cluster of processes', datastore: 'a data store' };
  const CONTEXT = ['purpose', 'sensitivity', 'auth', 'trust'];
  // the property names TMParse reads for each context field (its CONTEXT_KEYS), so a file reads the same both ways
  const CONTEXT_KEYS = {
    purpose: ['purpose', 'description', 'role', 'function'],
    sensitivity: ['sensitivity', 'data', 'classification', 'data_classification', 'dataclassification'],
    auth: ['auth', 'authentication', 'authn', 'access'],
    trust: ['trust', 'trust_level', 'trustlevel'],
  };
  const lowerKeys = props => { const o = {}; for (const [k, v] of Object.entries(props || {})) o[k.toLowerCase().replace(/[\s-]/g, '_')] = v; return o; };
  const fileProp = (props, f) => {
    const p = lowerKeys(props);
    for (const k of CONTEXT_KEYS[f]) { const v = p[k]; if (typeof v === 'string' && v.trim()) return v.replace(/\s+/g, ' ').trim().slice(0, 4000); }
    return '';
  };
  const yesNo = v => (typeof v !== 'string' || !v.trim() ? null : /^\s*(yes|y|true|1|x)\s*$/i.test(v) ? true : /^\s*(no|n|false|0)\s*$/i.test(v) ? false : null);
  /** A type as a file states it ('External entity', 'data store'…), or null. */
  function typeOf(value) {
    const v = String(value == null ? '' : value).toLowerCase().replace(/[^a-z]/g, '');
    if (!v) return null;
    if (/^(entity|externalentity|external|actor|interactor)$/.test(v)) return 'entity';
    if (/^(cluster|processcluster|clusterofprocesses|multipleprocess|multiprocess|complexprocess)$/.test(v)) return 'cluster';
    if (/^(datastore|store|database|data)$/.test(v)) return 'datastore';
    if (/^(process|service|application|app|system)$/.test(v)) return 'process';
    return null;
  }

  /** The analyst's overrides, checked: plain maps keyed by scene id, values of the expected kinds only. */
  function sanitizeOverrides(o) {
    const src = o && typeof o === 'object' ? o : {};
    const map = (v, ok) => { const m = Object.create(null); if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) if (k.length <= 300 && ok(x)) m[k] = x; return m; };
    const text = x => typeof x === 'string' && x.length <= 2000;
    return {
      container: map(src.container, x => ['zone', 'grouping', 'ignore'].includes(x)),
      flowEnds: map(src.flowEnds, x => Array.isArray(x) && x.length === 2 && x.every(y => typeof y === 'string')),
      notFlow: new Set(Array.isArray(src.notFlow) ? src.notFlow.filter(x => typeof x === 'string') : []),
      direction: map(src.direction, x => ['forward', 'back', 'both'].includes(x)),
      type: map(src.type, x => TYPES.includes(x)),
      label: map(src.label, text),
      context: map(src.context, x => x && typeof x === 'object' && Object.entries(x).every(([k, v]) => CONTEXT.includes(k) && text(v))),
      crownJewel: map(src.crownJewel, x => typeof x === 'boolean'),
      ai: map(src.ai, x => typeof x === 'boolean'),
      addZoneAroundSystem: src.addZoneAroundSystem === true,
    };
  }

  // ------------------------------------------------------------------------------------------- context hints
  // Head-noun / icon categories (E-D11, D12, B7). Each purpose carries the words the threat engine's TAGS and the attack
  // surface's KIND_TESTS read, so tags and origin kinds fire; a hint only fills a field the diagram left empty.
  const HINTS = [
    ['safety', /\b(safety|sis|sil ?\d?|esd|safety plcs?)\b/, { purpose: 'Safety instrumented system: keeps the plant safe (assumed from its label)' }],
    ['ews', /\b(engineering workstations?|ews)\b/, { purpose: 'Engineering workstation: programs the controllers (assumed from its label)' }],
    ['secrets', /\b(kms|hsms?|vaults?|keys?|secrets?|pki|key ?vaults?|secrets? managers?)\b/, { purpose: 'Key and secret management (assumed from its label)', sensitivity: 'Cryptographic keys and secrets (assumed from its label)' }],
    ['identity', /\b(idps?|iam|sso|ad|active directory|entra( id)?|directory|directories|ldap|identity( providers?)?|domain controllers?|okta)\b/, { purpose: 'Identity and authentication service (assumed from its label)', sensitivity: 'Credentials and identity data (assumed from its label)' }],
    ['logging', /\b(siem|logs?|logging|audit|monitoring)\b/, { purpose: 'Security logging and monitoring (assumed from its label)', sensitivity: 'Security and audit logs (assumed from its label)' }],
    ['sor', /\b(core banking|system of record|systems of record|ledgers?|erp)\b/, { purpose: 'System of record (assumed from its label)' }],
    ['ot', /\b(plcs?|hmis?|scada|rtus?|historians?|sensors?|controllers?|dcs)\b/, { purpose: 'OT control system (assumed from its label)' }],
    ['cicd', /\b(registry|registries|repository|repositories|repo|repos|pipelines?|ci\/cd|cicd|artefacts?|artifacts?)\b/, { purpose: 'Build and deployment pipeline / artefact registry (assumed from its label)' }],
    ['admin', /\b(bastions?|jump ?(hosts?|box(es)?|servers?)|admin consoles?|management)\b/, { purpose: 'Privileged administration (assumed from its label)' }],
    ['network', /\b(gateways?|firewalls?|fw|ngfw|wafs?|load ?balancers?|lb|alb|nlb|elb|prox(y|ies)|routers?|switch(es)?|vpns?|cdn|nat)\b/, { purpose: 'Network device: filters and forwards traffic (assumed from its label)' }],
    ['web', /\b(web|apps?|applications?|apis?|portals?|frontends?|front-end|websites?)\b/, { purpose: 'Web application / API (assumed from its label)' }],
  ];
  const categoryOf = text => { const t = String(text || '').toLowerCase(); const h = HINTS.find(([, re]) => re.test(t)); return h || null; };
  /**
   * What an element's empty context fields can be assumed to be, from its head noun, label, icon, type and zone.
   * el: {label, type, icon, purpose, sensitivity, zoned}. → {purpose?, sensitivity?, why, category, askSensitivity}
   */
  function contextHints(el, zoneLabel) {
    const label = String((el && el.label) || '');
    const out = { why: '', category: null, askSensitivity: false };
    const icon = String((el && el.icon) || '').toLowerCase().replace(/[_./-]+/g, ' ');
    let hit = categoryOf(headNoun(label)) || categoryOf(label.replace(/\(.*?\)/g, ' '));
    let from = 'its label';
    if (!hit && icon) { hit = categoryOf(icon); from = 'its icon'; }
    const purposeEmpty = !String((el && el.purpose) || '').trim(), sensEmpty = !String((el && el.sensitivity) || '').trim();
    if (hit) {
      out.category = hit[0];
      if (purposeEmpty) out.purpose = hit[2].purpose.replace('its label', from);
      if (sensEmpty && hit[2].sensitivity) out.sensitivity = hit[2].sensitivity.replace('its label', from);
      out.why = `${hit[0] === 'ot' ? 'an OT' : 'a ' + hit[0]} word in ${from}`;
    } else if (el && el.type === 'datastore') {
      if (purposeEmpty) out.purpose = 'Stores data (assumed from its shape)';
      out.why = 'a data store';
    } else if (el && el.type === 'entity') {
      const low = label.toLowerCase();
      const kindWord = hits('entity', low) || hits('outside', low) || hits('device', low) || hits('process', low) || hits('datastore', low);
      const z = String(zoneLabel || '').toLowerCase();
      const party = /\b(partners?|vendors?|suppliers?)\b/.exec(z);
      if (!kindWord && party && purposeEmpty) { out.purpose = `External ${party[1].replace(/s$/, '')} organisation (assumed from its zone)`; out.why = `drawn in "${zoneLabel}"`; }
      else if (!kindWord && !el.zoned && purposeEmpty) { out.purpose = 'External system (assumed: drawn outside every trust zone)'; out.why = 'drawn outside every trust zone'; }
    }
    if (el && el.type === 'datastore' && sensEmpty && !out.sensitivity && !allHits('sensitive', `${label} ${(el && el.purpose) || ''}`).length) out.askSensitivity = true;
    return out;
  }

  // ------------------------------------------------------------------------------------------- crown-jewel proposals
  const CJ_CATEGORY = [
    ['safety', /\b(sis|safety|sil|esd)\b/, 4, 'safety system'],
    ['secrets', /\b(kms|hsms?|vaults?|keys?|secrets?)\b/, 3, 'keys and secrets'],
    ['ot', /\b(scada|dcs|plcs?|hmis?|ews|engineering workstations?)\b/, 3, 'OT control'],
    ['sor', /\b(core banking|system of record|systems of record|ledgers?|erp|model registry)\b/, 3, 'system of record'],
    ['identity', /\b(idps?|ad|active directory|iam|identity|entra( id)?|domain controllers?|ldap)\b/, 2, 'identity'],
    ['logging', /\b(siem|audit)\b/, 1, 'security logging'],
  ];
  // the Cyber Simulation's sensitivity ladder (AttackSurface.sensitivityTier), for when attack-surface.js isn't loaded
  const SENS_LADDER = [['top secret', 6], ['secret', 5], ['restricted', 4], ['confidential', 3], ['internal', 2], ['public', 1]];
  const tierLite = text => { const s = String(text || '').toLowerCase(); let best = 0; for (const [w, v] of SENS_LADDER) if (new RegExp('(?<![a-z])(?<!\\bnon-)' + w.replace(' ', '[\\s-]+') + '\\b').test(s)) best = Math.max(best, v); return best; };
  // AttackSurface.zoneRankOf without the carrier-network reading, for when attack-surface.js isn't loaded
  function zoneRankLite(text) {
    const l = String(text || '').toLowerCase();
    if (/\b(third[- ]part(y|ies)?|partners?|vendors?|suppliers?)\b/.test(l) && !/\b(dmz|perimeter)\b/.test(l)) return 0;
    if (/\b(firewalls?|ngfws?|routers?|switch(es)?|gateways?|prox(y|ies)|wafs?|load[- ]?balancers?)\b/.test(l)) return /\b(internet|external|edge|perimeter|dmz)\b/.test(l) ? 1 : 2;
    if (/\b(dmz|perimeter|edge)\b/.test(l)) return 1;
    if (/\b(internet|external|untrusted|public|outside)\b/.test(l)) return 0;
    if (/\b(management|mgmt|admin|security|restricted|core|secure|vault)\b/.test(l)) return 3;
    return 2;
  }
  /**
   * Crown-jewel proposals for the elements the diagram leaves unmarked (crownJewel null), scored (§3.2.5): threshold 3, at
   * most 7, by score, then sensitivity tier, then reading order; pre-ticked: score ≥ 5, at most 2. Entities never.
   */
  function proposeCrownJewels(m) {
    const els = (m && m.elements) || [], flows = (m && m.flows) || [];
    const zones = new Map(((m && m.zones) || []).map(z => [z.id, z]));
    const AS = global.AttackSurface;
    let rank;
    try { const T = AS && AS.trustOf ? AS.trustOf(m) : null; rank = id => (zones.has(id) ? (T ? T.zoneRank(id) : zoneRankLite(zones.get(id).label)) : null); }
    catch (e) { rank = id => (zones.has(id) ? zoneRankLite(zones.get(id).label) : null); }
    const tierOf = AS && AS.sensitivityTier ? AS.sensitivityTier : tierLite;
    const depthOf = id => { let d = 0; const seen = new Set(); for (let z = zones.get(id); z && !seen.has(z.id); z = zones.get(z.parent)) { seen.add(z.id); d++; } return d; };
    const stated = v => (typeof v === 'string' && v && !/\(assumed/i.test(v) ? v : '');
    const out = [];
    els.forEach((e, idx) => {
      if (!e || e.type === 'entity' || e.crownJewel === true || e.crownJewel === false) return;
      const ctx = e.context || {};
      const label = String(e.label || '');
      const text = `${label} ${stated(ctx.purpose)} ${stated(ctx.sensitivity)}`;
      let score = 0; const why = [];
      if (e.type === 'datastore') { score += 3; why.push('a data store (+3)'); }
      const sw = allHits('sensitive', text);
      if (sw.length) { score += 2 * Math.min(2, sw.length); why.push(`sensitive words: ${sw.slice(0, 4).join(', ')} (+${2 * Math.min(2, sw.length)})`); }
      const low = `${label} ${stated(ctx.purpose)}`.toLowerCase();
      const cats = CJ_CATEGORY.filter(([, re]) => re.test(low));
      if (cats.length) { const c = cats.reduce((a, b) => (b[2] > a[2] ? b : a)); score += c[2]; why.push(`${c[3]} (+${c[2]})`); }
      const r = e.zone ? rank(e.zone) : null;
      if (/\b(admin|administration|management|mgmt|bastion|jump ?host|privileged)\b/.test(low) || r === 3) { score += 1; why.push(r === 3 ? 'in a management / restricted / core zone (+1)' : 'on the admin plane (+1)'); }
      const depth = e.zone ? depthOf(e.zone) : 0;
      if (depth >= 2 || (r != null && r >= 2)) { score += 1; why.push(depth >= 2 ? `nested ${depth} zones deep (+1)` : 'in an internal zone (+1)'); }
      const inbound = flows.filter(f => f.target === e.id || (f.bidirectional && f.source === e.id)).length;
      if (inbound >= 2) { score += 1; why.push(`${inbound} flows in (+1)`); }
      if (/\b(primary|master|core|ledgers?|records|vaults?|registry)\b/i.test(label)) { score += 1; why.push('a primary / core / records name (+1)'); }
      if (/\b(replicas?|standby|secondary|cache|mirror|dr|staging)\b/i.test(label)) { score -= 2; why.push('a copy: replica / standby / cache / DR / staging (−2)'); }
      if (r === 0) { score -= 2; why.push('in an outside / source zone (−2)'); }
      if (score >= 3) out.push({ id: e.id, label, score, why, tier: tierOf(ctx.sensitivity || ''), idx });
    });
    out.sort((a, b) => b.score - a.score || b.tier - a.tier || a.idx - b.idx);
    let ticked = 0;
    return out.slice(0, 7).map(c => {
      const preticked = c.score >= 5 && ticked < 2;
      if (preticked) ticked++;
      return { id: c.id, label: c.label, score: c.score, why: c.why, tier: c.tier, preticked };
    });
  }

  // ------------------------------------------------------------------------------------------- to the page's model
  /** The skill's model.json as the page's model (TMParse shape). meta: {method, kind, file}. */
  function toTM(m, meta = {}) {
    const src = (m && m.source) || {};
    const geo = o => ([o.x, o.y, o.w, o.h].every(Number.isFinite) ? { x: o.x, y: o.y, w: o.w, h: o.h } : null);
    const kind = meta.kind || (src.kind === 'raster' ? 'picture' : src.kind) || 'picture';
    const str = v => (v == null ? '' : String(v));
    return {
      version: 1, name: str(m && m.name),
      source: { kind, file: str(src.file || meta.file), method: meta.method || 'rules' },
      page: Number.isFinite(src.width) && Number.isFinite(src.height) ? { w: src.width, h: src.height } : null,
      zones: ((m && m.zones) || []).map(z => ({ id: z.id, label: str(z.label), parent: z.parent || null, geometry: geo(z) })),
      elements: ((m && m.elements) || []).map(e => ({ id: e.id, label: str(e.label), type: e.type, zone: e.zone || null, geometry: geo(e),
        context: { purpose: str(e.purpose), sensitivity: str(e.sensitivity), auth: str(e.auth), trust: str(e.trust) },
        crownJewel: e.crownJewel === undefined ? null : e.crownJewel, ai: e.ai === undefined ? null : e.ai })),
      flows: ((m && m.flows) || []).map(f => Object.assign({ id: f.id, source: f.source, target: f.target, label: str(f.label), bidirectional: !!f.bidirectional },
        f.directionAssumed ? { directionAssumed: true } : {})),
      notes: ((m && m.notes) || []).slice(),
    };
  }

  // ------------------------------------------------------------------------------------------- already a DFD?
  /**
   * Is the input already a CSA/OWASP data-flow diagram (read it as drawn, §3.5)? From the rules' container and line
   * stages only. → {dfd, why, whyNot}: why names what matched, whyNot what failed, in plain words.
   */
  function isDfdScene(scene, tm) {
    let r;
    try { r = build(scene); } catch (e) { return { dfd: false, why: '', whyNot: e.message }; }
    const fate = r.accounted.byId;
    const shapes = (scene && scene.shapes) || [];
    const els = shapes.filter(s => fate[s.id] === 'element');
    const conts = shapes.filter(s => ['zone', 'grouping', 'frame'].includes(fate[s.id]));
    const contIds = new Set(shapes.filter(s => s.container || ['zone', 'grouping', 'frame'].includes(fate[s.id])).map(s => s.id));
    const elIds = new Set(els.map(s => s.id));
    const lines = ((scene && scene.lines) || []).filter(l => fate[l.id] !== 'legend');
    const style = (scene && scene.style) || {};
    const csa = style.csa || {};
    const typed = els.filter(s => TYPES.includes(typeOf((s.props || {}).type))).length;
    const csaShape = s => (s.kind === 'rect' && !s.icon) || ['ellipse', 'doubleellipse', 'cylinder', 'actor'].includes(s.kind);
    const a = /^huntvision$/i.test(String(style.host || ''));
    const b = els.length > 0 && typed / els.length >= 0.8;
    const c = els.length > 0 && els.every(csaShape) && els.some(s => s.kind === 'ellipse' || s.kind === 'doubleellipse')
      && (csa.csaStroke > 0 || csa.csaActor > 0) && conts.every(s => s.dashed);
    const flows = tm && Array.isArray(tm.flows) ? tm.flows : r.model.flows;
    const n = (k, one, many) => `${k} ${k === 1 ? one : many}`;
    const fails = [];
    if (!a && !b && !c) fails.push('it is not drawn in CSA notation');
    const icons = els.filter(s => s.kind === 'image').length;
    if (icons) fails.push(`${n(icons, 'component is an icon', 'components are icons')}`);
    if (!flows.length) fails.push('it has no data flows');
    const onZone = lines.filter(l => (l.glue || []).some(g => contIds.has(g))).length;
    const unglued = lines.filter(l => !(l.glue && elIds.has(l.glue[0]) && elIds.has(l.glue[1]))).length - onZone;
    const loose = lines.filter(l => ['dangling', 'boundary', 'leader', 'notflow'].includes(fate[l.id])).length;
    const bus = lines.filter(l => fate[l.id] === 'bus').length;
    if (onZone) fails.push(`${n(onZone, 'line ends', 'lines end')} on a container`);
    if (unglued > 0) fails.push(`${n(unglued, "line isn't", "lines aren't")} glued to two elements`);
    else if (loose) fails.push(`${n(loose, 'line joins', 'lines join')} nothing`);
    if (bus) fails.push(`${n(bus, 'line forms', 'lines form')} a bus`);
    const groupings = conts.filter(s => fate[s.id] === 'grouping').length;
    if (groupings) fails.push(`${n(groupings, 'box only groups', 'boxes only group')} components`);
    if (c && !a && !b && flows.length && flows.filter(f => f.label).length / flows.length < 0.9) fails.push('fewer than 90 % of its flows are labelled');
    const why = !fails.length ? `${a ? 'written by HuntVision' : b ? 'typed CSA shapes' : 'CSA shapes (circles, cylinders, actors)'}, and every connector is a flow glued between two elements` : '';
    return { dfd: !fails.length, why, whyNot: fails.length ? fails.join(', ').replace(/^./, x => x.toUpperCase()) : '' };
  }

  // ------------------------------------------------------------------------------------------- rules
  const RULES = Object.freeze({
    'L-LEGEND': 'A legend: its samples are not part of the system', 'L-LEGEND-CROSSED': 'Looks like a legend, but a line leaves its box',
    'E-NUMBER-ALONE': 'A number joined to nothing: a marker', 'F-ICON-STROKE': 'A short stroke on an icon: part of its drawing', 'T-DEFAULT-BULK': 'Several components typed by default', 'F-BUS-BULK': 'Data flows inferred from buses', 'F-BETA-BULK': 'Picture reading is approximate', 'F-BETA-CHECK': 'A data flow read from a picture, to check', 'L-LEGEND-SAMPLE': 'Joined to nothing and named like the notation: a legend title or sample', 'Z-NOTATION-EMPTY': 'A box named like the notation that holds nothing',
    'L-TITLEBLOCK': 'A title block', 'L-TITLE': 'The page title', 'L-ANNOTATION': 'A note on the diagram', 'L-UNPLACED-TEXT': 'Text that belongs to nothing',
    'Z-EMPTY': 'A box holding nothing', 'Z-LEGEND-GROUPING': 'The legend says this box only groups', 'Z-LEGEND-ZONE': 'The legend says this box is a zone',
    'Z-CSA-RED-DASHED': 'A red dashed box (CSA trust boundary)', 'Z-PROVIDER-BOX': 'Names only the cloud provider', 'Z-GROUPING-WORD': 'A grouping word (region, AZ, cluster…)',
    'Z-TRUST-WORD': 'A trust word (DMZ, VPC, subnet…)', 'Z-SWIMLANE': 'A swimlane', 'Z-IDENTICAL-MEMBERS': 'Holds look-alike members',
    'Z-FRAME': 'Drawn round (nearly) everything', 'Z-DEFAULT-CONTAINER': 'A named box round components', 'Z-CENTRE-INNERMOST': 'The innermost zone round its centre',
    'E-LABEL': 'Its label', 'E-UNNAMED': 'Unlabelled: the name is the rules\'', 'E-DECORATION': 'An unlabelled shape joined to nothing',
    'T-SHAPE-STORE': 'Cylinder or document shape', 'T-SHAPE-DOUBLE-CIRCLE': 'Double circle', 'T-SHAPE-ACTOR': 'Actor shape', 'T-ICON-NAME': 'Its icon',
    'T-LABEL-HEAD-STORE': 'A store word as its head noun', 'T-LABEL-HEAD-PEOPLE': 'People as its head noun', 'T-ZONE-THIRD-PARTY': 'In a third party\'s zone',
    'T-LABEL-DEVICE': 'An end-user device', 'T-LABEL-OUTSIDE-PARTY': 'An outside party', 'T-LABEL-PROCESS-WORD': 'A process word', 'T-LABEL-STORE-WORD': 'A store word',
    'T-LABEL-CLUSTER': 'A cluster word', 'T-PURPOSE-STORE': 'Its purpose names a store', 'T-SHAPE-CIRCLE': 'A circle (CSA process)', 'T-SHAPE-CLOUD': 'A cloud shape',
    'T-POSITION-OUTSIDE': 'Outside every zone, at the page edge', 'T-DEFAULT-PROCESS': 'Nothing says otherwise',
    'F-LINE-ENDS': 'Where its ends are', 'F-LEADER-LINE': 'A leader line from a note', 'F-BOUNDARY-LINE': 'A dashed line joining nothing (a boundary)',
    'F-DANGLING': 'A line with a free end', 'F-SELF': 'A line from a component to itself', 'F-NO-POINTS': 'A line with no length', 'F-BUS-EXPAND': 'A bus: one flow per pair',
    'F-BUS-CAPPED': 'A large bus: one representative flow', 'F-ZONE-GLUED-NEAREST': 'Glued to a zone: joined to its most plausible member (asked)', 'F-END-AIMED': 'Stops short of the component it points at (asked)', 'F-ZONE-END-RAY': 'Ends on a zone, aimed at a member',
    'F-ZONE-END-ONLY': 'Ends on a zone with one member', 'F-ZONE-END-NEAREST': 'Ends on a zone: its clearly nearest member',
    'F-ZONE-END-BEST': 'Ends on a zone: joined to its most plausible member (asked)', 'F-DIR-ARROW': 'An arrowhead', 'F-DIR-BOTH-ARROWS': 'Arrowheads at both ends',
    'F-DIR-NO-ARROWS': 'No arrowheads: two-way (assumed)', 'F-DIR-LEGEND': 'No arrowheads: the legend\'s arrow', 'F-LABEL-LEGEND-ENDS': 'The legend names its two ends',
    'F-LEGEND-ENDS-DIFFER': 'The legend\'s row names other ends (asked)', 'E-ICON-GROUP': 'A grouped icon and its caption: one component', 'F-DIR-NO-ARROWS-BULK': 'Many lines without arrowheads', 'F-LABEL-NEAR': 'Text on or near the line',
    'F-LABEL-NONE': 'No text near the line', 'F-LABEL-LEGEND-STYLE': 'The legend names the line style', 'F-DUPLICATE': 'The same flow drawn twice',
    'O-LEXICON-NEAR': 'An OCR slip in a known word', 'O-LOW-CONFIDENCE': 'The OCR was unsure of a word', 'A-WORDS': 'AI words or icon',
    'CJ-STAR': 'Marked with a star', 'CJ-WORDS': 'Crown-jewel words', 'CJ-STAR-OCR': 'Perhaps a drawn star (asked)', 'CJ-CANDIDATE': 'A proposed crown jewel',
    'C-HINT': 'Context assumed from its label, icon, type or zone', 'C-HINT-EMPTY': 'Context left empty (asked)',
    'FILE-PROPERTY': 'Stated in the file', 'ANALYST': 'The analyst\'s decision', 'ACCOUNTING': 'Read but not used or explained',
  });
  const LEX_RO = Object.freeze(Object.fromEntries(Object.entries(LEX).map(([k, v]) => [k, Object.freeze(v.slice())])));

  const api = Object.freeze({ build, toTM, proposeCrownJewels, contextHints, isDfdScene, tooLarge, RULES, LEX: LEX_RO, ICON_RULES, headNoun, TYPES, LIMIT });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.DfdBuild = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
