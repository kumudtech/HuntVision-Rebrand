/*
 * attack-surface.js — the ONE attack surface both Threat Modeling and the Cyber Simulation reason over: where an
 * attacker can start (the exposure points — one per external party and the zone it enters), what the attacker is
 * after (the crown jewels), which moves are valid (a data flow joins the two elements AND the element being left
 * carries the STRIDE-LM threat that enables the move), the technique each step cites, the CISA KEV catalogue examples
 * for that step, and the deterministic path rule. Global `AttackSurface`. Pure: no DOM, no fetch, no randomness, no
 * clock; loadable in Node (`require` it, then read `globalThis.AttackSurface`).
 *
 * The rules (the cyber-threat-modelling skill, "Attack sequences", with the user's decisions):
 *   • ORIGINS. Every external entity drawn on the diagram is an origin (internet user group, partner, vendor, supplier,
 *     cloud / AI service, other system, carrier / transit network, OT source, management path — an internal privileged
 *     group counts as the management path, any other user group drawn in an internal zone is an internal user group), and
 *     so is every non-entity element drawn in an outside zone (the Internet, a partner's or a carrier's network) that sends
 *     into the system. A zone named for a network / security device (Internet Firewall, Tier 1 Firewall) is the system's
 *     — never outside. EXPOSURE POINT = origin × the ZONE it enters (one point per pair); a party that reaches the system
 *     only through a carrier network has one point "via" it. An exposed element nothing drawn feeds gets an implied,
 *     undrawn origin for its zone ("not drawn"). Primary points: internet / public users; the rest are secondary.
 *     An origin carrying its own Spoofing (an entity, or the Internet drawn as an element) is the sequence's first step,
 *     so every sequence starts at the outermost party on its path.
 *   • CARRIER / TRANSIT NETWORKS (MPLS, WAN, SD-WAN, …; never the Internet): an origin AND a step a path may cross between
 *     sites, at most once — role 'transit', its Spoofing technique, no CVEs; it makes the sequence possible (an assumption).
 *   • CROWN JEWELS. The explicit flag wins; otherwise a crown-jewel word in the element's purpose or sensitivity (not
 *     its authentication or trust, which mention credentials without saying what is held). The matched word is kept.
 *   • HOP. a → b is valid when a data flow joins them (either direction) and a carries the enabling category the
 *     coverage walk raised: leaving an external entity rests on Spoofing (S) and follows the flow; along a flow, Lateral
 *     Movement (LM), else Information Disclosure (I); against a one-way flow only on I (credentials or knowledge that
 *     open the next element) — flagged "against the data-flow direction — an assumption".
 *   • TECHNIQUE PER STEP (role-aware): the origin (an entity's Spoofing technique); the entry (the way in, by the
 *     origin's kind: a trusted party's relationship, a management path's credentials, else the edge's exploitation …);
 *     a middle step cites the technique of the category that enables its hop to the next element (LM → a pivot, I →
 *     an action); the objective cites the goal category (I → data theft, else T → tampering, else D → disruption, else
 *     the most severe threat → compromise). Within the events of that category at the element (the S events at an
 *     origin), observed tradecraft first: a technique attributed to the profile's actors (in the role's order where it
 *     has one), else the role order / the most severe event's lead technique; the step's S/n is the event it comes from.
 *   • PATH RULE (shared with the Cyber Simulation's planner): fewest steps, then fewest against-flow hops, then the
 *     element ids in collator order — after the summed step cost when a caller supplies one (the Cyber Simulation's
 *     −ln(1 − p) per step; under scenario None every cost is 0 and the route equals the threat-model sequence).
 *   • SELECTION (sequences()): each primary point to its best crown jewel; secondary points grouped by convergence (one
 *     representative sequence per group, the others "same path as sequence N from <element> onward"); each primary point
 *     to every other crown jewel it reaches (a path identical from its entry onward to one chosen is not repeated); then
 *     one more for each crown jewel no sequence ends at yet; hard cap 12. Anything left out is listed with its why.
 *   • KEV. Per step: CISA KEV CVEs that CTID maps to THE STEP'S technique — product-class matches for the element first
 *     (tier 1); none → technique-only examples, "not product-specific" (tier 4); never a CVE mapped to another technique.
 *     At most 3, newest first. Catalogue examples, not checked against the asset. The ranking is CyberKev.hopRank (the
 *     Cyber Simulation's own classifier), so both tabs use the same function. An external party is not an asset: no CVE.
 *   • LIKELIHOOD. probable = every step's technique is recorded (observed) for the profile's actors in MITRE ATT&CK, no
 *     hop runs against the data flow and none follows a data flow whose direction wasn't drawn (a two-way flow marked
 *     directionAssumed: a line without arrowheads, until the analyst confirms its direction); otherwise possible, naming
 *     the extrapolated, against-flow and assumed-direction steps. Routes do not change: only the rating does.
 *
 * Sequences are reasoned, assumed paths for analyst review — not proof a path is exploitable; nothing is executed.
 *
 * API (all pure; `surface` is plain JSON — it is saved with the threat-model run and read back by the Cyber Simulation):
 *   trustOf(model)                 → { zoneRank(zoneId), rankOf(el), zonePath(zoneId) }
 *   crownJewels(model)             → Map id → { crown, why: 'flag' | 'word:<w>' | null, tier }
 *   sensitivityTier(text)          → 0..6
 *   exposurePoints(model)          → [ExposurePoint]   (no events: the drawn origins and the zones they enter)
 *   kevIndexFromRows(rows)         → KevIndex          (CTID KEV mapping objects or MappingsDB rows)
 *   kevIndexFromCtid(index, model) → KevIndex          (SimEngine.indexMappings output + its ATT&CK model)
 *   hopCves(el, technique, kev)    → [{ id, name, tier: 1 | 4, match: 'product' | 'technique', cls }]
 *   build(model, events, opts)     → Surface           opts: { kev?: KevIndex, priorCves?: { 'el|tech': [...] },
 *                                                              flowOnly?: true — no threat model: any flow is a hop, no techniques }
 *   hopOk(surface, a, b)           → { ok, category, against, assumedDir? }   (assumedDir: along a flow whose direction wasn't drawn)
 *   stepAt(surface, originId, path, k) → Step          (the technique, category … at step k of a path)
 *   walkOf(surface, originId, path)    → [Step]
 *   routes(surface, originId, opts)    → Map target → { path, steps, against, cost }
 *                                        opts: { cost?(step) → number ≥ 0, targets?: [ids] (default: the crown jewels) }
 *   bestPath(surface, originId, target, opts) → { path, steps, against, cost } | null   (any system element as target)
 *   sequences(surface, opts)       → { list: [{ origin, crownJewel, path, walk, coverage }], uncovered }
 *   likelihood(walk, labelOf)      → { rating: 'probable' | 'possible', why, extrapolated: [k], against: [k], transit: [k], assumed?: [k] }
 *   convergence(surface, seqs)     → [{ element, count, sequences: [id] }]   (elements on ≥ 2 sequences)
 *   coverage(surface, seqs, unc)   → { exposurePoints: [{ id, sequences, why, whyCode, sameAs? }], crownJewels: [{ id, sequences, why }] }
 *   CAP (12), VERSION (1)
 */
(function (global) {
  'use strict';

  const VERSION = 1;
  const CAP = 12;
  // a FIXED locale: the X ids and every tie-break must not depend on the browser's language (two analysts' registers agree)
  const collator = new Intl.Collator('en', { numeric: true });
  const byId = (a, b) => collator.compare(String(a), String(b));
  const lower = s => String(s || '').toLowerCase();
  const has = (text, list) => list.some(w => new RegExp('(^|[^a-z0-9])' + w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '(s|es)?([^a-z0-9]|$)').test(text));
  const hasWord = (text, w) => has(text, [w]);

  // ---- the threat model's own words (moved from tm-engine.js, unchanged) ----
  const CROWN_WORDS = ['restricted', 'classified', 'pii', 'personal data', 'payment', 'card', 'financial', 'health',
    'medical', 'secret', 'credential', 'private key'];
  const EXPOSED_WORDS = ['dmz', 'untrusted', 'external', 'public', 'internet', 'perimeter', 'edge'];
  const OUTSIDE_ZONE = /\b(internet|external|outside|third[- ]part(y|ies)|partners?|vendors?|suppliers?)\b/;
  const SYSTEM_EDGE = /\b(dmz|perimeter|edge|facing|exposed|subnets?)\b/;
  const EXTERNAL_TRUST = /\b(untrusted|external|public|internet|exposed)\b/;
  // A negation runs to the next punctuation mark, dash, spaced slash, line break or 'but' (tm-engine.js's rule).
  const NEGATION = /\b(?:no|non|not)-[\w-]+|\b(?:no(?!\.?\s*\d)|not|non|never|without|nor|cannot|(?:isn|aren|wasn|weren|doesn|don|didn|hasn|haven|hadn|won|can|couldn|shouldn|wouldn)['’]t)\b(?:(?!\s[-/]|[-/]\s|\b(?:but|however|except|although|though|yet|while|whereas)\b)[^,;:.!?()[\]|—–―·•\n\r])*/g;
  const unnegated = s => lower(s).replace(NEGATION, ' ');
  // the Cyber Simulation's sensitivity ladder (cybersim-path.js), most severe first; negated forms never count
  const SENSITIVITY = [['top secret', 6], ['secret', 5], ['restricted', 4], ['confidential', 3], ['internal', 2], ['public', 1]];

  /** 0..6 from a sensitivity text ('Secret — …' → 5); 'unrestricted', 'non-public' don't count. */
  function sensitivityTier(text) {
    const s = lower(text);
    let best = 0;
    for (const [w, v] of SENSITIVITY) {
      if (new RegExp('(?<![a-z])(?<!\\bnon-)' + w.replace(' ', '[\\s-]+') + '\\b').test(s)) best = Math.max(best, v);
    }
    return best;
  }

  const ctxOf = e => (e && e.context && typeof e.context === 'object' ? e.context : {});

  // transit: a zone or a party named for an external carrier / transit network between sites (never the Internet itself)
  const TRANSIT_WORDS = /\b(mpls|wans?|carriers?|backhauls?|leased[- ]lines?|sd-?wans?|vpns?|ipsec|tunnels?|interconnects?|backbones?|metro[- ]?ethernet|dark[- ]fib(re|er)|dcis?|expressroute|direct[- ]?connect|private[- ]?links?|privatelink)\b/;
  // the words that name a carrier or a tunnel by themselves; 'WAN', 'carrier', 'backbone' alone also name the Internet's
  // ('Internet Backbone' is the Internet), so with 'internet' only these make a carrier ('Internet VPN')
  const STRONG_TRANSIT = /\b(mpls|sd-?wans?|vpns?|ipsec|tunnels?|leased[- ]lines?|interconnects?|metro[- ]?ethernet|dark[- ]fib(re|er)|dcis?|expressroute|direct[- ]?connect|private[- ]?links?|privatelink)\b/;
  // a carrier word qualifying a product or a business service, not a network ('Shipping Carrier API', 'Insurance Carrier
  // Portal', 'Wireless Carrier (SMS OTP)', 'WAN Optimiser', 'Payment Tunnel Service')
  const NOT_A_NETWORK = /\b(apis?|portals?|apps?|applications?|billing|webhooks?|sms|otp|optimi[sz](er|ers|ation)|accelerat(or|ors|ion)|payments?|shipping|freight|couriers?|parcels?|logistics|insurance|insurers?)\b/;
  // a network for people or for management, not one between sites ('Remote Access VPN', 'Management VPN')
  const ACCESS_NET = /\b(remote[- ]access|management|mgmt|admin|administrators?|out[- ]of[- ]band|oob)\b/;
  const USER_GROUP = /\b(citizens?|customers?|users?|researchers?|visitors?|consumers?|employees?|staff|members?|students?|patients?|subscribers?)\b/;
  // a party (or people) named with the carrier it uses: the party wins ('Partner VPN', 'Mobile Users VPN', 'Supplier WAN')
  const PARTY_WORDS = /\b(partners?|collaborators?|affiliates?|alliances?|vendors?|contractors?|msps?|suppliers?|feeds?|citizens?|customers?|users?|researchers?|visitors?|consumers?|employees?|staff|members?|students?|patients?|subscribers?)\b/;
  // a party only reached OVER the Internet ('IPsec tunnel over the public internet') does not name the Internet itself
  const OVER_INTERNET = /\b(over|via|across|through|on|using)\s+(the\s+)?(public\s+)?internet\b/g;
  // a zone named for a network / security DEVICE (Internet Firewall, Tier 1 Firewall, Core Switch) is part of the system
  const DEVICE_ZONE = /\b(firewalls?|ngfws?|routers?|switch(es)?|gateways?|prox(y|ies)|wafs?|load[- ]?balancers?|ips|ids|idps|utms?|vpn[- ]concentrators?)\b/;
  const EDGE_DEVICE = /\b(internet|external|edge|perimeter|dmz)\b/;
  // a third party's zone ('Partner Network', 'Third-party Payment Gateway', 'Supplier API Gateway'): outside, even when
  // the label also names the party's device — the device rule is for the system's own firewalls and routers
  const PARTY_ZONE = /\b(third[- ]part(y|ies)?|partners?|vendors?|suppliers?)\b/;
  // a zone named for the system's own sites or networks: a carrier word in it ('Corporate WAN', 'Campus Backbone', 'HQ
  // LAN / WAN', 'Branch Offices (SD-WAN)') does not make it a carrier's network
  const OWN_SITE = /\b(internal|corporate|corp|intranet|offices?|trusted|enterprise network|lans?|back[- ]office|campus|on[- ]prem(ises)?|headquarters|hq|branch(es)?)\b/;
  /**
   * Does a zone label read as a carrier / transit network's own zone? A carrier word, and no Internet / public network,
   * no device (a 'WAN Router' zone is the system's), no system edge, and none of the system's own sites or networks.
   * Whether it IS one also depends on what is drawn in it (trustOf: a zone holding system elements never is).
   */
  const carrierZoneText = text => {
    const w = unnegated(text);
    // (each zone label read by its head, as a label is: 'MPLS (card payments)' is a carrier's zone)
    // (only when the head itself holds the carrier word: 'DC1 – VPN Gateway' is read whole, a device's zone)
    const parts = w.split(/;\s*/).map(x => [x, labelHead(x) || x]);
    // (a zone label whose head holds no carrier word is a carrier's only when the label itself reads as one —
    // 'Singtel (MPLS) – card payments' is, 'Acquirer (card payments via VPN)' is not)
    if (parts.some(([x, h]) => TRANSIT_WORDS.test(x) && !TRANSIT_WORDS.test(h) && !transitText(x))) return false;
    // (a device: on the whole label unless its head holds the carrier word — 'DC1 – VPN Gateway' is a device's zone; a
    // product: on the head only — 'Singtel (MPLS) – card payments' is a carrier's zone)
    const hw = parts.map(([x, h]) => (TRANSIT_WORDS.test(h) ? h : x)).join('; ');
    const hp = parts.map(([x, h]) => h).join('; ');
    // ('carrier' as the only carrier word, with a product word anywhere — 'Wireless Carrier (SMS OTP)' — is a product's zone;
    // a remote-access or management qualifier anywhere makes it an access network, not one between sites)
    const tw = w.match(TRANSIT_WORDS_G) || [];
    if (tw.length && tw.every(x => /^carriers?$/.test(x)) && NOT_A_NETWORK.test(w)) return false;
    return TRANSIT_WORDS.test(w) && !/\b(internet|public)\b/.test(w) && !DEVICE_ZONE.test(hw) && !SYSTEM_EDGE.test(w)
      && !OWN_SITE.test(w) && !NOT_A_NETWORK.test(hp) && !ACCESS_NET.test(w);
  };

  /**
   * One zone label's trust: 0 untrusted / external, 1 DMZ / perimeter, 2 internal, 3 management / restricted. A third
   * party's zone ('Partner Network', 'Supplier API Gateway') is outside (0) unless it names a DMZ or perimeter. A zone named
   * for a network / security device is part of the system: perimeter (1) when its label also names the internet / external
   * / edge / perimeter / DMZ ('Internet Firewall (DC1)'), else internal (2) ('Tier 1 Firewall'). 'DMZ', 'perimeter', 'edge'
   * win over 'external' / 'internet' ('External DMZ' is a DMZ). A zone named for a carrier / transit network ('MPLS',
   * 'Carrier WAN') is outside the system (0) — unless `holdsSystem` (the zone holds the system's own elements: devices,
   * servers, crown jewels — 'WAN' holding the edge routers), or its label names the system's own sites ('Corporate WAN').
   */
  function zoneRankOf(text, holdsSystem) {
    const label = unnegated(text);
    if (PARTY_ZONE.test(label) && !/\b(dmz|perimeter)\b/.test(label)) return 0;
    if (DEVICE_ZONE.test(label)) return EDGE_DEVICE.test(label) ? 1 : 2;
    if (/\b(dmz|perimeter|edge)\b/.test(label)) return 1;
    if (/\b(internet|external|untrusted|public|third[- ]part|partner|vendor|supplier|outside)\b/.test(label)) return 0;
    if (!holdsSystem && carrierZoneText(label)) return 0;
    if (/\b(management|mgmt|admin|security|restricted|core|secure|vault)\b/.test(label)) return 3;
    return 2;
  }

  /**
   * Does a zone path (its labels joined) read as OUTSIDE the system — the Internet, an external / partner / vendor /
   * supplier network, a carrier network — and name neither a system edge (DMZ, perimeter …) nor a network / security
   * device (a firewall's zone is the system's)? A party's zone stays outside even when it names the party's device
   * ('Partner Gateway'). A carrier-named zone is outside only when it holds no system element (`holdsSystem` false) and
   * names none of the system's own sites. Shared with the threat-modelling engine's own reading of "outside".
   */
  function outsideZoneText(text, holdsSystem) {
    const w = unnegated(text);
    if (PARTY_ZONE.test(w)) return !SYSTEM_EDGE.test(w);
    if (DEVICE_ZONE.test(w) || SYSTEM_EDGE.test(w)) return false;
    return OUTSIDE_ZONE.test(w) || (!holdsSystem && carrierZoneText(w));
  }

  // a carrier network drawn as a shape: a network / cloud / link / circuit by its label
  const NET_SHAPE = /\b(networks?|clouds?|links?|circuits?)\b/;
  /**
   * Zone trust: 0 untrusted / external, 1 DMZ / perimeter, 2 internal, 3 management / restricted (zoneRankOf), read with
   * what is drawn in each zone. In a carrier-named zone ('MPLS', 'WAN'), only a CARRIER SHAPE is the carrier — an element
   * whose own label names the carrier network or a network / cloud / link ('MPLS Cloud', 'Provider Network'), never one
   * that names a device ('Edge Router'), a party or a crown jewel; such a zone holding any other element of the system is
   * the system's (its carrier word is ignored). outsideEl(e): is a non-entity element drawn outside the system (the
   * Internet, a party's network, or a carrier shape in a carrier zone)? carrierEl(e): the last of these.
   */
  function trustOf(model) {
    const zoneById = new Map(((model && model.zones) || []).map(z => [z.id, z]));
    const els = (model && model.elements) || [];
    const zonePath = id => {
      const out = [];
      const seen = new Set();
      for (let z = zoneById.get(id); z && !seen.has(z.id); z = zoneById.get(z.parent)) {
        seen.add(z.id);
        if (z.label && !out.includes(z.label)) out.push(z.label);
      }
      return out;
    };
    const zoneIds = id => {
      const out = [];
      for (let z = zoneById.get(id); z && !out.includes(z.id); z = zoneById.get(z.parent)) out.push(z.id);
      return out;
    };
    const cj = crownJewels(model);
    const carrierShape = e => {
      const l = lower(e.label);
      const h = labelHead(l) || l;
      if (e.type === 'entity' || DEVICE_ZONE.test(h) || PARTY_WORDS.test(h) || NOT_A_NETWORK.test(h) || (cj.get(e.id) || {}).crown) return false;
      return transitText(l) || NET_SHAPE.test(l);
    };
    // the elements drawn in each zone (its own and its sub-zones'), and whether one of them is the system's own
    const holds = new Map();
    for (const e of els) {
      if (e.type === 'entity' || !e.zone) continue;
      const shape = carrierShape(e);
      for (const zid of zoneIds(e.zone)) if (!shape) holds.set(zid, true); else if (!holds.has(zid)) holds.set(zid, false);
    }
    const holdsSystem = id => holds.get(id) === true;
    const zoneRank = id => {
      const z = zoneById.get(id);
      return z ? zoneRankOf(z.label, holdsSystem(id)) : 2;
    };
    const pathText = e => zonePath(e.zone).join('; ');
    const carrierEl = e => !!e && e.type !== 'entity' && !!e.zone && zoneById.has(e.zone) && carrierZoneText(pathText(e)) && carrierShape(e);
    const outsideEl = e => !!e && e.type !== 'entity' && !!e.zone && zoneById.has(e.zone) && (outsideZoneText(pathText(e), true) || carrierEl(e));
    // an element's own trust: its zone's (a carrier shape's: untrusted); outside every zone, an external entity is
    // untrusted, anything else internal unless its trust context says it faces outside
    const rankOf = e => (e.zone && zoneById.has(e.zone) ? (carrierEl(e) ? 0 : zoneRank(e.zone))
      : e.type === 'entity' || EXTERNAL_TRUST.test(unnegated(ctxOf(e).trust)) ? 0 : 2);
    return { zoneRank, rankOf, zonePath, holdsSystem, outsideEl, carrierEl, zoneLabel: id => (zoneById.has(id) ? zoneById.get(id).label : '') };
  }

  /** Map id → { crown, why, tier }: the explicit flag wins, else a crown-jewel word in purpose + sensitivity. */
  function crownJewels(model) {
    const out = new Map();
    for (const e of (model && model.elements) || []) {
      const c = ctxOf(e);
      const tier = sensitivityTier(c.sensitivity);
      if (typeof e.crownJewel === 'boolean') { out.set(e.id, { crown: e.crownJewel, why: e.crownJewel ? 'flag' : null, tier }); continue; }
      const held = unnegated([c.purpose, c.sensitivity].join('; '));
      const word = CROWN_WORDS.find(w => has(held, [w]));
      out.set(e.id, { crown: !!word, why: word ? 'word:' + word : null, tier });
    }
    return out;
  }

  // ---- origins ----
  const KINDS = ['internet', 'partner', 'supplier', 'vendor', 'cloud/ai-service', 'other-system', 'transit', 'ot', 'management', 'internal', 'other'];
  const TRUSTED_KINDS = ['partner', 'supplier', 'vendor', 'cloud/ai-service', 'other-system'];
  /**
   * A carrier / transit network between sites (MPLS, WAN, SD-WAN, carrier, leased line, VPN / IPsec tunnel, interconnect,
   * backbone, metro-ethernet, dark fibre, DCI, ExpressRoute / Direct Connect / private link) — never the Internet or a
   * public network itself (that is where an attack starts, not a corridor). In a purpose, a network the party is only
   * reached OVER ('HCloud site reached over MPLS') does not make the party one, nor does a device named for the network
   * it serves ('VPN Gateway', 'WAN Router').
   */
  // a label's head: the label without its brackets and without a trailing 'via / over / through / across / using …' clause
  // (a dash or colon qualifier — 'MPLS – application traffic' — is one too; 'pass-through' is a word, not a clause)
  const labelHead = l => {
    const h = l.replace(/\([^)]*\)?/g, ' ').replace(/\s+[-–—:]\s+.*$/, ' ').replace(/(?<![\w-])(over|via|through|across|using)\b.*$/, ' ').replace(/\s+/g, ' ').trim();
    return /[a-z0-9]/.test(h) ? h : '';
  };
  const LINK_CLAUSE = /(?<![\w-])(over|via|through|across|using)\b/;
  /*
   * A label's HEAD NOUN is its last noun ('DR Backhaul' is a backhaul, 'Replication SaaS' a SaaS, 'DC Network' a network,
   * 'Failover Site' a site); the words before it only qualify it. When the carrier word sits only in a qualifier (a bracket,
   * a dash tail, a 'via' clause), the head decides, in this order:
   *   1. the carrier: a network's own provider ('Telecom Operator', 'Network Provider'), or a link — a link head noun
   *      ('Inter-DC link', 'DR Backhaul') or two ends at least one of which is a site or premises ('DC to DR', 'DC to Azure',
   *      'Store to DC', 'Plant-to-Plant'; both ends for a bare hyphen or dash: 'DC – DR');
   *   2. a party: people / party words anywhere ('Partner …', 'Third-party …'), a party head noun (provider, SaaS, site,
   *      office, bank, team, engineers …) or a cloud SERVICE ('AWS Cloud', 'Private Cloud', 'Cloud DR');
   *   3. the carrier: a network head ('DC Network', 'Network Cloud', 'Managed Network Services', 'Private IP Service');
   *   4. another single thing: a device, OT, a management path, a server / host / app / platform;
   *   5. otherwise a provider's bare name ('Singtel (MPLS)', 'Orange Business Services (SD-WAN)') — the carrier.
   */
  const headWords = h => h.split(/[^a-z0-9&.+]+/).filter(t => /[a-z]{2,}/.test(t));
  const lastNoun = h => { const w = headWords(h); return w.length ? w[w.length - 1] : ''; };
  const LINK_LAST = /^(links?|circuits?|connections?|connectivity|paths?|lines?|tunnels?|backhauls?|uplinks?|downlinks?|trunks?|cross-?connects?|replication|failover|interconnects?|rings?)$/;
  // (a link noun anywhere still makes a link when the head is nothing else: 'Site-to-site link', 'Link to DR')
  const LINK_NOUN = /\b(links?|circuits?|connections?|connectivity|tunnels?)\b/;
  const PREMISES = '(dc\\s*\\d*|dr|hq|sites?(\\s+[a-z0-9])?|branch(es)?|data\\s*cent(re|er)s?|primary|secondary|prod(uction)?|hosts?|servers?|campus|offices?|regions?|az\\s*\\d*|stores?|shops?|plants?|warehouses?|factor(y|ies)|hospitals?|clinics?|banks?|labs?|socs?|agenc(y|ies)|pos|colo|substations?|stations?)';
  const PREM_THEN = '(\\s*(primary|secondary|prod(uction)?|the)\\s+)?';
  // two ends joined by 'to', an arrow or '-to-' (one end a premises), or by a slash or a bare hyphen / dash (both ends
  // premises: a slash usually means 'or' — 'Bank / Acquirer', 'Branch / Store Clients')
  const ENDPOINTS_TO = new RegExp('\\b' + PREMISES + '\\s*(\\s+to\\s+|-to-|↔|⇄|<->|<>|→|->)\\s*' + PREM_THEN + '[a-z0-9]'
    + '|[a-z0-9]\\s*(\\s+to\\s+|-to-|↔|⇄|<->|<>|→|->)\\s*' + PREM_THEN + PREMISES + '\\b');
  const ENDPOINTS_PAIR = new RegExp('\\b' + PREMISES + '\\s*[-–—\\/]\\s*' + PREM_THEN + PREMISES + '\\b');
  const PREMISES_WORD = new RegExp('^' + PREMISES + '$');
  const SITE_ONLY = new RegExp('^((primary|secondary|prod(uction)?|the)\\s+)?' + PREMISES + '$');
  // a provider / operator of the network itself ('Network Provider', 'Telecom Operator', 'Provider Network', 'ISP')
  // (as the head noun: 'Network Provider Support Engineers' are people, not the carrier)
  const CARRIER_PROVIDER = /\b(network|telecoms?|telecommunications|telco|connectivity|isp|carrier|bandwidth|transit|mobile network)\s+(service\s+)?(providers?|operators?)$|\bprovider\s+networks?$|^(network|telecoms?|telco|isps?)$/;
  // a party head noun (the last noun), and party words that make a party wherever they sit
  const PARTY_LAST = /^(providers?|saas|paas|iaas|cpaas|tenants?|offices?|sites?|socs?|centres?|centers?|banks?|branch(es)?|hq|headquarters|stores?|shops?|agenc(y|ies)|regulators?|teams?|compan(y|ies)|clinics?|hospitals?|plants?|factor(y|ies)|warehouses?|depots?|mssps?|part(y|ies)|acquirers?|processors?|clearing|houses?|subsidiar(y|ies)|outsourcers?|ventures?|labs?|dcs?|dc\d+|dr|engineers?|teleworkers?|workers?|agents?|dealers?|franchisees?|kiosks?|bastions?|operators?|technicians?|developers?|support|staff|clients?|authorit(y|ies)|schemes?|insurers?|brokers?|merchants?)$/;
  const PARTY_ANY = /\b(third[- ]part(y|ies)|3rd[- ]part(y|ies)|stock exchanges?|joint[- ]ventures?)\b/;
  // a head that reads as a NETWORK (a carrier's product or a provider's network)
  const NETWORKISH = /\b(networks?|net|ip|ethernet|connectivity|backbones?|telcos?|telecoms?|telecommunications|communications|isps?|carriers?|interconnection)\b/;
  // a cloud SERVICE (not a carrier's cloud): a named cloud provider or a hosting / tenant / DR cloud
  const CLOUD_SERVICE = /\b(ai|ml|llms?|genai)\s+(services?|apis?|providers?|platforms?|models?)\b|\b(saas|iaas|paas|openai|anthropic|hugging ?face)\b|\b(aws|amazon|azure|microsoft|google|gcp|oracle|ibm|alibaba|tencent|huawei|digitalocean|private|public|hybrid|hosted|hosting|tenant)\b[^;]*\bcloud\b|\bcloud\s+(dr|hosting|tenants?|services?|apps?|platforms?|storage|backups?|workloads?)\b/;
  // another single thing: OT, a management path (anywhere), or a server / host / app / platform head noun
  const HEAD_IS_OTHER = [
    /\b(ot|ics|scada|plcs?|hmis?|rtus?|iot|sensors?|field devices?|historian)\b/,
    /\b(admins?|administrators?|privileged|sysadmins?|mgmt)\b/,
  ];
  const OTHER_LAST = /^(applications?|apps?|servers?|hosts?|platforms?|databases?|dbs?|portals?|apis?)$/;
  const TRANSIT_WORDS_G = new RegExp(TRANSIT_WORDS.source, 'g');
  const transitText = (t, purpose) => {
    let s = unnegated(t);
    if (purpose) s = s.replace(/\b(over|via|through|across|using|to|from|with|by|behind|beyond)\s+(the\s+|an?\s+|its\s+|their\s+)?[\w-]+(\s+[\w-]+)?/g, ' ');
    let head = s;
    if (!purpose) {
      s = s.replace(OVER_INTERNET, ' ');
      // a label's HEAD says what the thing is; a bracket or a 'via / over …' clause qualifies it. The carrier words may sit
      // in either ('Singtel (MPLS)', 'MPLS (card payments)', 'Inter-DC link (DCI)').
      const h = labelHead(s);
      // (see the head-noun rule above; the text past a dash counts for a link only when the head is itself a site)
      const preDash = s.replace(/\([^)]*\)?/g, ' ').replace(/(?<![\w-])(over|via|through|across|using)\b.*$/, ' ');
      const ln = h ? lastNoun(h) : '';
      // (a slash / dash pair of premises is a link unless the head noun is a party that is not itself a premises:
      // 'Primary DC / DR' and 'DC – DR' are links, 'Branch / Store Clients' are clients)
      const pairOk = !(PARTY_LAST.test(ln) && !PREMISES_WORD.test(ln));
      // (two ends joined by 'to' / an arrow that are both parties or premises — 'Exchange to Broker', 'Merchant to Acquirer';
      // not a party and a department — 'Payroll Provider → HR')
      const ends = h ? h.split(/\s+to\s+|-to-|↔|⇄|<->|<>|→|->/) : [];
      const partyEnds = ends.length === 2 && ends.every(e => { const n = lastNoun(e); return !!n && (PARTY_LAST.test(n) || PREMISES_WORD.test(n) || /^exchanges?$/.test(n)); });
      const linkHead = !!h && (LINK_LAST.test(ln) || LINK_NOUN.test(h) || ENDPOINTS_TO.test(h) || partyEnds || (pairOk && ENDPOINTS_PAIR.test(h))
        || (SITE_ONLY.test(h) && (ENDPOINTS_TO.test(preDash) || ENDPOINTS_PAIR.test(preDash))));
      // (a head joined by 'to', an arrow or a slash that is not a link: each part's head noun — 'Payroll Provider → HR')
      const nouns = h ? [ln].concat(h.split(/\s+to\s+|-to-|↔|⇄|<->|<>|→|->/).map(lastNoun)) : [];
      const partyish = !!h && (PARTY_WORDS.test(h) || PARTY_ANY.test(h) || nouns.some(n => PARTY_LAST.test(n)) || (/^exchanges?$/.test(ln) && /\bstock\b/.test(h)) || CLOUD_SERVICE.test(h));
      // the carrier itself: a carrier word or a link in the head, the network's own provider; else a network head of no party
      const carrierHead = !!h && (TRANSIT_WORDS.test(h) || linkHead || CARRIER_PROVIDER.test(h) || (NETWORKISH.test(h) && !partyish));
      if (h) {
        head = h;
        // people and party words always win ('Partner VPN', 'Supplier Network (MPLS)', 'Remote Users (VPN)'); a party head
        // noun wins unless the head is the carrier ('WAN Provider', 'DC to DR (DCI)', 'Telecom Operator (MPLS)')
        if (PARTY_WORDS.test(h) || (partyish && !carrierHead)) return false;
        // something reached OVER a link — 'AWS (via Direct Connect)', 'Secondary DC over DCI' — unless the head is itself
        // the link or a carrier ('Site-to-site link over leased line', 'Connection over MPLS', 'MPLS via BT')
        if (LINK_CLAUSE.test(s) && !TRANSIT_WORDS.test(h) && !linkHead) return false;
        // another single thing reached over the carrier ('Jump host (VPN)', 'Replication Server (VPN)', 'OT Historian (VPN)')
        // (a site's or party's thing — 'Branch Workstations', 'Store POS', 'DR Replica', 'HQ ERP' — is that thing too)
        // (modifiers of the last segment only: in 'DC/AWS' the DC is an end, not a modifier)
        const siteThing = headWords(h.split(/\/|\s+to\s+|-to-|↔|⇄|<->|<>|→|->/).pop()).slice(0, -1).some(w => PREMISES_WORD.test(w) || PARTY_LAST.test(w));
        if (!carrierHead && (DEVICE_ZONE.test(h) || OTHER_LAST.test(ln) || siteThing || HEAD_IS_OTHER.some(re => re.test(h)))) return false;
      }
      // 'carrier' alone is ambiguous: a product or business service named with it is not a network, whatever part of the
      // label says so ('Wireless Carrier (SMS OTP)', 'Shipping Carrier API'); 'Carrier WAN (store apps)' is a carrier
      const tw = s.match(TRANSIT_WORDS_G) || [];
      if (tw.length && tw.every(w => /^carriers?$/.test(w)) && NOT_A_NETWORK.test(s)) return false;
    }
    // a device named for the network it serves ('VPN Gateway', 'WAN Router') is a device, not the carrier network; a
    // product or business service named with a carrier word is not one either; nor a party or people named with the
    // carrier they use, or a network for remote users or management (the head says which; carrier words may be anywhere)
    if (!TRANSIT_WORDS.test(s) || DEVICE_ZONE.test(head) || NOT_A_NETWORK.test(head) || PARTY_WORDS.test(head) || ACCESS_NET.test(s)) return false;
    // the Internet itself ('Internet', 'Internet Backbone') is never a carrier; a tunnel or carrier service named with it is
    // (judged by the head: 'Internet (SD-WAN underlay)' is the Internet; 'Internet VPN' a tunnel)
    return !/\binternet\b/.test(head) || STRONG_TRANSIT.test(head);
  };
  // carrier words in a label win over the cloud, supplier ('providers') and generic tests ('MPLS Cloud', 'WAN Provider',
  // 'MPLS (public carrier)'); partners, vendors, suppliers, people and management keep their own kinds (transitText)
  const KIND_TESTS = [
    // a network's own operator or provider with a carrier word ('Telecom Operator (MPLS)'): the carrier, not people
    ['transit', l => { const u = unnegated(l); return CARRIER_PROVIDER.test(labelHead(u) || u.trim()) && transitText(l); }],
    ['management', /\b(admins?|administrators?|privileged|operators?|root|sysadmins?|remote operations?|support engineers?|mgmt)\b|\b(management|out[- ]of[- ]band|oob)\s+(vpns?|networks?|access|tunnels?|links?|lans?|vlans?)\b/],
    ['ot', /\b(ot|ics|scada|plcs?|hmis?|rtus?|iot|sensors?|field devices?|historian)\b/],
    // remote users coming in over the public network
    ['internet', /\bremote[- ]access\s+(vpns?|ipsec|tunnels?)\b/],
    ['transit', transitText],
    ['cloud/ai-service', /\b(ai|ml|llms?|genai)\s+(services?|apis?|providers?|platforms?|models?)\b|\b(cloud|saas|iaas|paas|openai|anthropic|hugging ?face)\b/],
    ['partner', /\b(partners?|collaborators?|academia|affiliates?|alliances?)\b/],
    ['supplier', /\b(suppliers?|providers?|feeds?)\b/],
    ['vendor', /\b(vendors?|contractors?|msps?|managed service)\b/],
    // people before systems: 'Mobile App Users', 'Online Service Customers' are a user group, not a connected system
    ['internet', USER_GROUP],
    ['other-system', /\b(systems?|platforms?|services?|applications?|apps?|agenc(y|ies) systems?)\b/],
    ['internet', /\b(internet|public|enterprises?|agencies|agency|clients?|browsers?|mobile)\b/],
  ];
  /**
   * What kind of origin an external party is: its label first, then its purpose, then its zone. A user group drawn in an
   * internal zone (zone trust ≥ 2 — e.g. Employees in Corporate Internal) is an internal user group, not an internet one
   * (an internal PRIVILEGED group is the management path, tested first). rank: the party's zone trust (trustOf.rankOf).
   * The zone must POSITIVELY read as internal: its label names an internal network (INTERNAL_ZONE, or a management /
   * restricted zone, rank 3), or it also holds system elements (zoneHoldsSystem). A zone that holds only user groups and
   * whose label is just their name ('Citizens', 'End Users', 'Remote Users') has the default rank 2 but is NOT internal —
   * those groups stay internet user groups.
   */
  const INTERNAL_ZONE = /\b(internal|corporate|corp|intranet|office|trusted|enterprise network|lan|private|back[- ]office|campus|on[- ]prem(ises)?|headquarters|hq)\b/;
  function kindOf(e, zoneText, rank, zoneHoldsSystem) {
    const k = kindOfText(e, zoneText);
    if (k !== 'internet' || typeof rank !== 'number' || rank < 2 || !e || !e.zone) return k;
    const internalZone = rank >= 3 || INTERNAL_ZONE.test(unnegated(zoneText || '')) || !!zoneHoldsSystem;
    return internalZone ? 'internal' : k;
  }
  function kindOfText(e, zoneText) {
    const tries = [lower(e.label), lower(ctxOf(e).purpose)];
    for (let i = 0; i < tries.length; i++) {
      for (const [k, re] of KIND_TESTS) if (typeof re === 'function' ? re(tries[i], i === 1) : re.test(tries[i])) return k;
    }
    // a cloud environment named as one ('HCloud1') or whose trust says it is one ('External cloud environment')
    if (/cloud/.test(tries[0]) || /\bcloud\b/.test(unnegated(ctxOf(e).trust))) return 'cloud/ai-service';
    const z = lower(zoneText);
    if (/\b(management|mgmt|admin)\b/.test(z)) return 'management';
    if (/\b(partners?)\b/.test(z)) return 'partner';
    if (/\b(suppliers?)\b/.test(z)) return 'supplier';
    if (/\b(vendors?|third[- ]part(y|ies))\b/.test(z)) return 'vendor';
    // a carrier's zone: never for an element whose own label names a device ('Edge Router' in a 'WAN' zone)
    if (carrierZoneText(z) && !DEVICE_ZONE.test(tries[0])) return 'transit';
    if (/\b(internet|public|untrusted|external)\b/.test(z)) return 'internet';
    return 'other';
  }

  /**
   * The exposure points: ONE PER (origin, entry ZONE) PAIR — 'Internet (External Boundary) → External DMZ (DC1)' and
   * '… → External DMZ (DC2)' are two; an origin sending to two elements of one zone is one point. An origin is every
   * external entity drawn, and every non-entity element drawn in an outside zone (the Internet, a partner's or a
   * carrier's network) that sends into the system; a zone named for a network / security device (Internet Firewall,
   * Tier 1 Firewall) is part of the system, so its elements are never origins. An origin that reaches the system ONLY
   * through a carrier / transit network it sends to (HCloud → MPLS) has ONE point per such network ('HCloud1 → via
   * MPLS'): the carrier is the step after the origin (`via`) and the elements the carrier sends to are its entries. An
   * origin with no way in keeps one point, with its why. An exposed element of the system (DMZ / perimeter / Internet-
   * facing) that nothing drawn feeds — no origin and no element as trusted or less trusted sends to it — is an entry of
   * an implied, undrawn origin for its zone ('not drawn'). Tier: 'primary' for an internet / public-user origin (kind
   * internet, implied ones included), else 'secondary'. Ids X1… in a fixed order: kind (a carrier network last — the
   * parties that reach the system through it come first), implied, origin, entry zone, ids.
   * Each point: { id, kind, tier, origin: { id, label }, element, implied, label, base, zone, zoneId?, entryZone (zone id
   * | null), entryLabel, via, entries: [element ids], peers, flows }.
   */
  function exposurePoints(model) {
    const els = (model && model.elements) || [];
    const flows = (model && model.flows) || [];
    const elById = new Map(els.map(e => [e.id, e]));
    const T = trustOf(model);
    const zoneText = e => T.zonePath(e.zone).join('; ');
    const where = e => (e.zone && T.zoneLabel(e.zone)) || (e.zone && zoneDefined(e.zone) ? 'an unnamed zone' : 'outside defined zones');
    const zoneDefined = id => ((model && model.zones) || []).some(z => z.id === id);
    // an element with no label is named '(unnamed)', never 'undefined'
    const nameOf = e => (e.label == null || String(e.label).trim() === '' ? '(unnamed)' : String(e.label));
    // drawn outside the system: an outside zone by its words (internet, external, a partner's, a carrier's network) that
    // names no system edge (DMZ, perimeter …) and no network / security device (a firewall's zone is the system's)
    // (a carrier-named zone: only a carrier shape in it, never a device, a crown jewel or a zone holding the system's own)
    const outsideZone = e => T.outsideEl(e);
    const flowsAt = id => flows.filter(f => f.source === id || f.target === id);
    const sendsTo = (a, b) => flows.some(f => (f.source === a && f.target === b) || (f.bidirectional && f.source === b && f.target === a));
    const origin = new Set(els.filter(e => e.type === 'entity' || outsideZone(e)).map(e => e.id));
    const kindAt = new Map([...origin].map(id => {
      const e = elById.get(id);
      // a carrier shape in a carrier's zone ('MPLS Cloud', 'Provider Network' in zone 'MPLS') is the carrier network
      if (T.carrierEl(e)) return [id, 'transit'];
      return [id, kindOf(e, zoneText(e), T.rankOf(e), !!e.zone && els.some(x => x.zone === e.zone && x.type !== 'entity'))];
    }));
    const transit = new Set([...origin].filter(id => kindAt.get(id) === 'transit'));
    const peersOf = id => [...new Set(flowsAt(id).map(f => (f.source === id ? f.target : f.source)))]
      .filter(x => x !== id && elById.has(x) && !origin.has(x)).sort(byId);
    const entriesOf = id => peersOf(id).filter(x => sendsTo(id, x));
    const flowIds = (a, b) => flows.filter(f => (f.source === a && f.target === b) || (f.source === b && f.target === a)).map(f => f.id).sort(byId);
    const zoneName = key => (key && T.zoneLabel(key)) || 'outside defined zones';
    const tierOf = kind => (kind === 'internet' ? 'primary' : 'secondary');
    const pts = [];
    for (const e of els) {
      if (!origin.has(e.id)) continue;
      const peers = peersOf(e.id);
      const base = `${nameOf(e)} (${where(e)})`;
      const kind = kindAt.get(e.id);
      // the Internet / a public network drawn as the origin (an element, or an entity named for the Internet), not a user group
      const network = kind === 'internet' && (e.type !== 'entity' || /\binternet\b/.test(lower(e.label))) && !USER_GROUP.test(lower(e.label));
      const common = { kind, tier: tierOf(kind), origin: { id: e.id, label: e.label }, element: e.id, implied: false, network, base, zone: where(e), peers };
      // the elements it sends to, one point per zone they are in
      const byZone = new Map();
      for (const x of entriesOf(e.id)) {
        const z = elById.get(x).zone;
        const k = z && zoneDefined(z) ? z : '';   // (a zone id the diagram does not define: outside every zone)
        if (!byZone.has(k)) byZone.set(k, []);
        byZone.get(k).push(x);
      }
      const add = (entryZone, entryLabel, via, entries, fl) => pts.push(Object.assign({}, common, {
        label: `${base} → ${entryLabel}`, entryZone, entryLabel, via, entries, flows: fl }));
      if (byZone.size) {
        // (entries outside every zone are named by their own labels: 'Customers (outside defined zones) → Web Server')
        // (so are entries in a zone that has no label: 'outside defined zones' would be untrue there)
        for (const [k, ids] of byZone) add(k || null, k && T.zoneLabel(k) ? zoneName(k) : ids.slice().sort(byId).map(x => nameOf(elById.get(x))).join(', '), null, ids.slice().sort(byId), ids.flatMap(x => flowIds(e.id, x)).sort(byId));
        continue;
      }
      // an external party whose only way in is a carrier / transit network it sends to enters through that network: one
      // point per such network, its entries the system elements the network sends to
      if (!transit.has(e.id)) {
        let any = false;
        for (const t of [...transit].filter(t => t !== e.id && sendsTo(e.id, t)).sort(byId)) {
          const ids = entriesOf(t);
          if (!ids.length) continue;
          any = true;
          add(null, `via ${nameOf(elById.get(t))}`, t, ids.slice().sort(byId),
            flowIds(e.id, t).concat(ids.flatMap(x => flowIds(t, x))).sort(byId));
        }
        if (any) continue;
      }
      // a non-entity in an outside zone is an origin only when it sends into the system
      if (e.type !== 'entity') continue;
      pts.push(Object.assign({}, common, { label: base, entryZone: null, entryLabel: '', via: null, entries: [], flows: [] }));
    }
    // implied, undrawn origins: an exposed element (Internet / DMZ / perimeter by its zone, or outside every zone with a
    // trust that faces outside) is an implied entry only when nothing drawn feeds it — no origin, and no element as
    // trusted or less trusted, sends to it (whether or not another element of its zone is reached). One implied origin
    // per zone, entering at those elements. An internal element whose own context says it is exposed is reached through
    // the zone in front of it, not from an undrawn party.
    const reached = new Set(pts.flatMap(p => p.peers));
    const fed = e => flows.some(f => {
      const from = f.target === e.id ? f.source : f.bidirectional && f.source === e.id ? f.target : null;
      const x = from && from !== e.id ? elById.get(from) : null;
      return !!x && (origin.has(x.id) || T.rankOf(x) <= T.rankOf(e));
    });
    const exposed = els.filter(e => e.type !== 'entity' && !origin.has(e.id)
      && (e.zone ? T.zoneRank(e.zone) <= 1 || has(unnegated(zoneText(e)), EXPOSED_WORDS) : EXTERNAL_TRUST.test(unnegated(ctxOf(e).trust))));
    const pathName = key => (key ? T.zonePath(key).slice().reverse().join(' › ') : '');
    const impliedAt = new Map();
    for (const e of exposed) {
      if (reached.has(e.id) || fed(e)) continue;
      const k = e.zone || '';
      if (!impliedAt.has(k)) impliedAt.set(k, []);
      impliedAt.get(k).push(e.id);
    }
    for (const [k, ids] of impliedAt) {
      // (an unnamed zone: named by its enclosing zones, as 'DMZ › an unnamed zone')
      const z = k && !T.zoneLabel(k) && zoneDefined(k) ? [pathName(k), 'an unnamed zone'].filter(Boolean).join(' › ') : zoneName(k);
      const zk = kindOf({ label: '', context: {} }, k ? T.zonePath(k).join('; ') : '');
      const kind = zk === 'other' || zk === 'transit' ? 'internet' : zk;
      const o = `External network facing ${z} (not drawn)`;
      // (an unnamed zone's entry is named by the elements it enters at, as for a drawn origin)
      const el = k && !T.zoneLabel(k) && zoneDefined(k) ? ids.slice().sort(byId).map(x => nameOf(elById.get(x))).join(', ') : z;
      pts.push({ kind, tier: tierOf(kind), origin: { id: null, label: o }, element: null, implied: true, base: o, label: `${o} → ${el}`,
        zone: z, zoneId: k || null, entryZone: k || null, entryLabel: el, via: null, entries: ids.slice().sort(byId), peers: ids.slice().sort(byId), flows: [] });
    }
    // two points with the same words (a zone label used at two sites — 'Site A' › 'DMZ' and 'Site B' › 'DMZ'): name their
    // entry zones, then their origins' zones, by the zone path (outermost first)
    const dupOf = () => { const n = new Map(); for (const p of pts) n.set(p.label, (n.get(p.label) || 0) + 1); return p => n.get(p.label) > 1; };
    let dup = dupOf();
    for (const p of pts.filter(dup)) {
      const pn = p.entryZone && !p.via ? pathName(p.entryZone) : '';
      if (!pn) continue;
      // (a named entry zone: its path; an unnamed one — the entry named by its element — its enclosing zones' path first)
      if (T.zoneLabel(p.entryZone)) { if (T.zonePath(p.entryZone).length < 2) continue; p.entryLabel = pn; }
      else p.entryLabel = `${pn} › ${p.entryLabel}`;
      p.label = `${p.base} → ${p.entryLabel}`;
    }
    dup = dupOf();
    for (const p of pts.filter(dup)) {
      const e = p.element ? elById.get(p.element) : null;
      if (!e || !e.zone || T.zonePath(e.zone).length < 2) continue;
      p.zone = pathName(e.zone);
      p.base = `${nameOf(e)} (${p.zone})`;
      p.label = p.entryLabel ? `${p.base} → ${p.entryLabel}` : p.base;
    }
    // still the same words (unnamed zones at two sites): add the elements each enters at
    // (only where that tells them apart, and never repeating what the label already ends with)
    dup = dupOf();
    const atOf = p => (p.entries || []).map(x => nameOf(elById.get(x))).join(', ');
    const groups = new Map();
    for (const p of pts.filter(dup)) { if (!groups.has(p.label)) groups.set(p.label, []); groups.get(p.label).push(p); }
    for (const g of groups.values()) {
      if (new Set(g.map(atOf)).size < 2) continue;
      for (const p of g) {
        const at = atOf(p);
        if (!at || p.entryLabel === at || (p.entryLabel || '').endsWith('› ' + at)) continue;
        p.entryLabel = p.entryLabel ? `${p.entryLabel} (${at})` : at;
        p.label = `${p.base} → ${p.entryLabel}`;
      }
    }
    const kindRank = k => (k === 'transit' ? KINDS.length : KINDS.indexOf(k));
    pts.sort((a, b) => kindRank(a.kind) - kindRank(b.kind) || Number(a.implied) - Number(b.implied)
      || collator.compare(a.base, b.base) || collator.compare(a.entryLabel || '', b.entryLabel || '')
      || byId(a.element || '', b.element || '') || byId(a.entryZone || '', b.entryZone || '') || byId(a.via || '', b.via || ''));
    pts.forEach((p, i) => { p.id = 'X' + (i + 1); });
    return pts;
  }

  // ---- KEV ----
  /** A KEV index { cves: Map CVE → { name, techniques: Set(attackId) }, status } from CTID mapping rows. */
  function kevIndexFromRows(rows) {
    const cves = new Map();
    for (const r of Array.isArray(rows) ? rows : []) {
      if (!r) continue;
      const id = String(r.capabilityId || r.capability_id || '').trim();
      const tech = String(r.techniqueId || r.attack_object_id || '').trim();
      if (!/^CVE-\d{4}-\d+$/.test(id) || !/^T\d{4}(\.\d{3})?$/.test(tech) || r.status === 'non_mappable') continue;
      if (r.domain && r.domain !== 'enterprise-attack') continue;
      if (!cves.has(id)) cves.set(id, { name: String(r.capabilityName || r.capability_description || ''), techniques: new Set() });
      cves.get(id).techniques.add(tech);
    }
    return { cves, status: cves.size ? 'ok' : 'empty' };
  }
  /** The same from SimEngine.indexMappings (revoked CTID technique IDs already carried to their replacements). */
  function kevIndexFromCtid(index, model) {
    const cves = new Map();
    const caps = index && index.capabilities && typeof index.capabilities.forEach === 'function' ? index.capabilities : null;
    if (caps) {
      caps.forEach((cap, id) => {
        if (!/^CVE-\d{4}-\d+$/.test(String(id))) return;
        const techniques = new Set();
        for (const stix of cap.techniques || []) {
          const o = model && model.byId ? model.byId.get(stix) : null;
          if (o && o.attackId) techniques.add(o.attackId);
        }
        if (techniques.size) cves.set(id, { name: String(cap.name || ''), techniques });
      });
    }
    return { cves, status: cves.size ? 'ok' : 'empty' };
  }
  /** KEV examples for one step (CyberKev.hopRank: tier 1 product-class match, else tier 4; ≤ 3, newest first). */
  function hopCves(el, technique, kev) {
    if (!el || el.type === 'entity' || !technique || !kev || !kev.cves) return [];
    const K = global.CyberKev;
    if (!K || typeof K.hopRank !== 'function') return [];
    return K.hopRank({ label: el.label }, technique, kev).cves;
  }

  // ---- the surface ----
  const SEV = { High: 3, Medium: 2, Low: 1 };
  const is = (tid, root) => tid === root || tid.startsWith(root + '.');
  const ENTRY = [['T1190', 'Edge exploitation'], ['T1133', 'Remote-access abuse'], ['T1199', 'Trusted-party abuse'],
    ['T1195', 'Supply-chain compromise'], ['T1566', 'Phishing'], ['T1210', 'Remote exploitation'],
    ['T1556', 'Authentication bypass'], ['T1078', 'Credential abuse']];
  const TRUSTED_ENTRY = [['T1195', 'Supply-chain compromise'], ['T1199', 'Trusted-party abuse'], ['T1078', 'Trusted-party abuse']];
  const MANAGEMENT_ENTRY = [['T1078', 'Privileged credential abuse'], ['T1133', 'Remote-access abuse']];
  const ORIGIN_TECH = {
    trusted: ['T1199', 'T1195', 'T1078'], management: ['T1078', 'T1133'], internet: ['T1078', 'T1566'], internal: ['T1078', 'T1566'],
    transit: ['T1199', 'T1078', 'T1557'],   // a carrier network: a trusted relationship, valid accounts, traffic interception
    // the Internet (or another public network) drawn as the origin, not a user group: the actor's traffic arrives from it
    // (proxies, a trusted relationship) rather than as a user's stolen session
    network: ['T1090', 'T1199', 'T1078', 'T1566'],
    other: ['T1078', 'T1566', 'T1199'],
  };
  // the origin step of a trusted party names its technique as the entry does ('Trusted-party abuse')
  const ORIGIN_NAMES = { T1199: 'Trusted-party abuse', T1195: 'Supply-chain compromise', T1078: 'Trusted-party abuse' };
  // the way in from a carrier network (the step after one): the roots that fit its weakness first — bridging the network
  // boundary, a trusted relationship, remote access, valid accounts — then the usual entry order
  const FROM_CARRIER_ENTRY = [['T1599', 'Network boundary bridging'], ['T1199', 'Trusted-party abuse'], ['T1133', 'Remote-access abuse'],
    ['T1078', 'Credential abuse']];
  const GOAL_OF = { I: 'data theft', T: 'tampering', D: 'disruption' };
  // a carrier / transit network crossed mid-path: the technique roots preferred among its Spoofing events, and its weakness
  const TRANSIT_TECH = ['T1199', 'T1078', 'T1557'];
  const TRANSIT_WEAKNESS = 'external carrier network between sites — traffic and trust cross it';
  const TRANSIT_NOTE = 'crosses an external carrier network — an assumption';
  const FROM_CARRIER_WEAKNESS = 'carrier network trusted into the site — no filtering between the carrier and the system';
  // the same step when only an exploitation technique is raised there
  const FROM_CARRIER_EXPLOIT = 'carrier-facing interface — exploitable vulnerability class';
  const fromCarrierWeakness = tid => (/^T1(599|199|133|078)\b/.test(tid || '') ? FROM_CARRIER_WEAKNESS : FROM_CARRIER_EXPLOIT);

  const WEAKNESS = {
    internet: 'public user access — credentials or sessions that can be stolen or spoofed',
    network: 'public network — the actor’s traffic is indistinguishable from ordinary Internet sources',
    partner: 'trust relationship with a third party', supplier: 'trust relationship with a third party',
    vendor: 'trust relationship with a third party', 'cloud/ai-service': 'trust relationship with an external service',
    'other-system': 'trust relationship with a connected system', ot: 'device feed the platform trusts',
    management: 'management path', internal: 'internal user access — credentials that can be stolen or reused',
    transit: 'external carrier network between sites — traffic and trust cross it',
    other: 'trust given to an external party',
  };

  /**
   * The surface for one model and its threat events (TM events: { sn, ai, element, code, severity, techniques:
   * [{ id, attributed }] }; AI events are left out — ATT&CK sequences only). opts.kev: a KEV index (null → no CVEs,
   * status 'not-loaded'); opts.priorCves: { 'element|technique': cves } to reuse when no index is given.
   */
  function build(model, events, opts) {
    opts = opts || {};
    const els = (model && model.elements) || [];
    const flows = (model && model.flows) || [];
    const elById = new Map(els.map(e => [e.id, e]));
    const T = trustOf(model);
    const cj = crownJewels(model);
    const pts = exposurePoints(model);
    const originEl = new Set(pts.map(p => p.element).filter(Boolean));
    // carrier / transit networks (MPLS, WAN, SD-WAN …): an origin AND a step a path may cross between sites
    const transitEl = new Set(pts.filter(p => p.kind === 'transit' && p.element).map(p => p.element));
    const evAt = new Map(els.map(e => [e.id, []]));
    for (const ev of Array.isArray(events) ? events : []) {
      if (!ev || ev.ai || !evAt.has(ev.element) || !Array.isArray(ev.techniques) || !ev.techniques.length) continue;
      evAt.get(ev.element).push(ev);
    }
    for (const list of evAt.values()) list.sort((x, y) => (SEV[y.severity] || 0) - (SEV[x.severity] || 0) || x.sn - y.sn);
    const codesAt = id => new Set(evAt.get(id).map(ev => ev.code));
    // flow-only (the Cyber Simulation with no saved threat model for the diagram): no threat events, so every element can
    // be a step, a hop needs only a flow, and the steps carry no technique (the caller supplies its own)
    const flowOnly = !!opts.flowOnly;
    const located = id => (flowOnly ? elById.has(id) : evAt.has(id) && evAt.get(id).length > 0);
    const dir = new Set();
    // the directions a drawn arrow (or the analyst) states: a two-way flow whose direction was assumed (a line drawn
    // without arrowheads, read as two-way) states neither, so a hop along it alone follows an assumption (Open question 1)
    const firm = new Set();
    for (const f of flows) {
      if (!elById.has(f.source) || !elById.has(f.target) || f.source === f.target) continue;
      const assumed = !!f.bidirectional && f.directionAssumed === true;
      dir.add(f.source + '>' + f.target);
      if (!assumed) firm.add(f.source + '>' + f.target);
      if (f.bidirectional) { dir.add(f.target + '>' + f.source); if (!assumed) firm.add(f.target + '>' + f.source); }
    }
    const along = (a, b) => dir.has(a + '>' + b);
    const joined = (a, b) => along(a, b) || along(b, a);
    // a → b follows only data flows whose direction wasn't drawn
    const assumedAlong = (a, b) => along(a, b) && !firm.has(a + '>' + b);
    const zoneTxt = e => unnegated(T.zonePath(e.zone).join('; '));
    const outward = e => T.rankOf(e) <= 1 || has(zoneTxt(e), EXPOSED_WORDS) || EXTERNAL_TRUST.test(unnegated(ctxOf(e).trust));
    const kevStatus = opts.kev && opts.kev.cves ? (opts.kev.cves.size ? 'ok' : 'empty') : opts.priorCves ? 'carried' : 'not-loaded';
    const cveCache = {};
    const cvesFor = (id, tid) => {
      const key = id + '|' + tid;
      if (cveCache[key]) return cveCache[key];
      const e = elById.get(id);
      let list = [];
      if (originEl.has(id)) list = [];   // an external party (an origin, a carrier network) is not your asset: no CVE
      else if (opts.kev && opts.kev.cves) list = hopCves(e, tid, opts.kev);
      else if (opts.priorCves && Array.isArray(opts.priorCves[key])) list = opts.priorCves[key];
      cveCache[key] = list.map(c => ({ id: c.id, name: c.name, tier: c.tier, match: c.match, cls: c.cls || null }));
      return cveCache[key];
    };
    const techOf = (ev, tid) => ev.techniques.find(t => t.id === tid) || ev.techniques[0];
    const stepOf = (id, ev, tid, extra) => Object.assign({
      technique: tid, category: ev.code, sn: ev.sn, observed: !!techOf(ev, tid).attributed, name: null,
      cves: cvesFor(id, tid),
    }, extra || {});
    /**
     * an event that leads with one of the roots, then one that cites it at all (tm-engine.js entryOf's `found`). With
     * `observed`, only techniques MITRE records for the profile's actors (attributed) count.
     */
    const found = (roots, list, observed) => {
      const okT = t => !observed || !!t.attributed;
      for (const [root, name] of roots) { const ev = list.find(x => is(x.techniques[0].id, root) && okT(x.techniques[0])); if (ev) return { ev, tid: ev.techniques[0].id, name }; }
      for (const [root, name] of roots) {
        for (const ev of list) { const t = ev.techniques.find(x => is(x.id, root) && okT(x)); if (t) return { ev, tid: t.id, name }; }
      }
      return null;
    };
    /** the first technique MITRE records for the profile (attributed) among these events (most severe first), or null */
    const observedIn = list => {
      for (const ev of list) { const t = ev.techniques.find(x => x.attributed); if (t) return { ev, tid: t.id, name: null }; }
      return null;
    };
    /**
     * The technique a step cites among the events that fit its role (one STRIDE-LM category at the element): observed
     * tradecraft first — a technique attributed to the profile's actors (by the role's own order when it has one) — and
     * the lead technique of the most severe event only when none is attributed. The S/n is the event the technique is from.
     */
    const pick = (list, roots) => {
      if (!list.length) return null;
      return (roots && found(roots, list, true)) || observedIn(list) || (roots && found(roots, list)) || { ev: list[0], tid: list[0].techniques[0].id, name: null };
    };

    // hops: every valid ordered pair between threat-event locations (an origin — an external entity, or an element drawn
    // outside the system such as the Internet — may only lead out)
    const party = id => originEl.has(id) || elById.get(id).type === 'entity';
    // a valid hop along a data flow whose direction wasn't drawn carries assumedDir (the key only when true, so a model
    // without such flows gives the same surface as before)
    const hopOf = (a, b) => {
      const h = hopRule(a, b);
      return h.ok && !h.against && assumedAlong(a, b) ? Object.assign(h, { assumedDir: true }) : h;
    };
    const hopRule = (a, b) => {
      if (a === b || !elById.has(a) || !elById.has(b)) return { ok: false, why: 'no such element' };
      if (!joined(a, b)) return { ok: false, why: 'no data flow joins them' };
      if (party(b)) {
        // the only external party a path may step INTO is a carrier / transit network: from a system element (by the
        // usual rule below), or from an origin whose way in is that network (it follows its flow, on Spoofing)
        if (!transitEl.has(b)) return { ok: false, why: 'an external party is never a step after the origin' };
        if (transitEl.has(a)) return { ok: false, why: 'a carrier network does not lead straight into another external party' };
      }
      if (!located(a) || !located(b)) return { ok: false, why: 'a step needs a threat event at its element' };
      if (flowOnly) {
        if (party(a)) return along(a, b) ? { ok: true, category: null, against: false } : { ok: false, why: 'leaving an external party follows its flow into the system' };
        return { ok: true, category: null, against: !along(a, b) };
      }
      const codes = codesAt(a);
      if (party(a)) {
        // leaving an external party (an origin, or a carrier network crossed mid-path) follows its flow, on Spoofing
        if (!along(a, b)) return { ok: false, why: 'leaving an external party follows its flow into the system' };
        return codes.has('S') ? { ok: true, category: 'S', against: false } : { ok: false, why: 'no Spoofing threat is raised at the origin' };
      }
      if (along(a, b)) {
        if (codes.has('LM')) return { ok: true, category: 'LM', against: false };
        if (codes.has('I')) return { ok: true, category: 'I', against: false };
        return { ok: false, why: 'neither Lateral Movement nor Information Disclosure is raised at the element left' };
      }
      if (codes.has('I')) return { ok: true, category: 'I', against: true };
      return { ok: false, why: 'against the data flow, the hop needs Information Disclosure at the element left' };
    };
    const hops = [];
    for (const a of els) {
      for (const b of els) {
        if (a.id === b.id || !joined(a.id, b.id)) continue;
        const h = hopOf(a.id, b.id);
        if (h.ok) hops.push(Object.assign({ from: a.id, to: b.id, category: h.category, against: h.against }, h.assumedDir ? { assumedDir: true } : {}));
      }
    }
    hops.sort((x, y) => byId(x.from, y.from) || byId(x.to, y.to));

    // a system element a carrier network sends to: it can be the step right after the carrier
    const fromCarrier = id => [...transitEl].some(t => along(t, id));
    // the step techniques, per element and role
    const crownTargets = els.filter(e => e.type !== 'entity' && !originEl.has(e.id) && cj.get(e.id).crown).map(e => e.id);
    const stepTech = {};
    const goalOf = id => {
      const codes = codesAt(id);
      return codes.has('I') ? 'I' : codes.has('T') ? 'T' : codes.has('D') ? 'D' : null;
    };
    const weaknessAt = (id, role, cat, next, origin, tid) => {
      const e = elById.get(id);
      if (role === 'origin') return (origin.network ? WEAKNESS.network : WEAKNESS[origin.kind]) || WEAKNESS.other;
      if (role === 'transit') return TRANSIT_WEAKNESS;
      if (role === 'entry') {
        if (origin.kind === 'management') return 'management path';
        if (TRUSTED_KINDS.includes(origin.kind)) return origin.kind === 'other-system' ? 'trust relationship with a connected system'
          : origin.kind === 'cloud/ai-service' ? 'trust relationship with an external service' : 'trust relationship with a third party';
        if (/^T1078\b/.test(tid || '')) return 'reused or over-privileged credentials';
        return outward(e) ? 'internet-facing service — exploitable vulnerability class' : 'exposed interface — exploitable vulnerability class';
      }
      if (role === 'objective') {
        return cat === 'I' ? 'over-privileged access to the data it holds' : cat === 'T' ? 'write access to what it holds'
          : cat === 'D' ? 'single point of failure for what depends on it' : 'over-privileged access on the element';
      }
      if (cat === 'I') return 'credentials reusable on the next element';
      const n = elById.get(next);
      const mgmt = x => x && (T.zoneRank(x.zone) === 3 && /\b(management|mgmt|admin)\b/.test(lower(T.zoneLabel(x.zone))));
      if (mgmt(e) || mgmt(n)) return 'management path between zones';
      return n && (e.zone || '') !== (n.zone || '') ? 'flat path between zones' : 'flat or shared segment';
    };
    const bare = (role, extra) => Object.assign({ technique: null, category: null, sn: null, observed: false, name: null, cves: [], role }, extra || {});
    for (const e of els) {
      if (!located(e.id)) continue;
      const evs = evAt.get(e.id);
      const st = { entry: {}, to: {}, origin: null, objective: null };
      if (flowOnly) {
        const pt = pts.find(p => p.element === e.id);
        if (pt) st.origin = bare('origin', { weakness: weaknessAt(e.id, 'origin', null, null, pt) });
        if (transitEl.has(e.id)) st.transit = bare('transit', { weakness: TRANSIT_WEAKNESS });
        if (e.type !== 'entity' && !originEl.has(e.id)) {
          for (const p of pts) if (p.entries.includes(e.id)) st.entry[p.id] = bare('entry', { weakness: weaknessAt(e.id, 'entry', null, null, p) });
          if (fromCarrier(e.id)) st.fromCarrier = bare('entry', { weakness: FROM_CARRIER_WEAKNESS });
          for (const h of hops.filter(x => x.from === e.id)) st.to[h.to] = bare('action', Object.assign({ against: h.against, weakness: weaknessAt(e.id, 'mid', null, h.to) }, h.assumedDir ? { assumedDir: true } : {}));
          st.objective = bare('objective', { goal: 'compromise', weakness: weaknessAt(e.id, 'objective', null, null) });
        }
        stepTech[e.id] = st;
        continue;
      }
      // as an origin (the Spoofing of an external entity, or of an element drawn outside the system such as the Internet)
      const pt = pts.find(p => p.element === e.id);
      if (pt && codesAt(e.id).has('S')) {
        const sEvs = evs.filter(ev => ev.code === 'S');
        const trusted = TRUSTED_KINDS.includes(pt.kind);
        const pref = trusted ? ORIGIN_TECH.trusted : pt.network ? ORIGIN_TECH.network : ORIGIN_TECH[pt.kind] || ORIGIN_TECH.other;
        const f = pick(sEvs, pref.map(r => [r, trusted ? ORIGIN_NAMES[r] || null : null]));
        st.origin = stepOf(e.id, f.ev, f.tid, { role: 'origin', name: f.name || null, weakness: weaknessAt(e.id, 'origin', 'S', null, pt), cves: [] });
      }
      // as a carrier / transit network crossed mid-path: its Spoofing (observed first; a trusted relationship, valid
      // accounts or traffic interception first among the roots) — an external party, so no KEV examples
      if (transitEl.has(e.id) && codesAt(e.id).has('S')) {
        const f = pick(evs.filter(ev => ev.code === 'S'), TRANSIT_TECH.map(r => [r, null]));
        st.transit = stepOf(e.id, f.ev, f.tid, { role: 'transit', weakness: TRANSIT_WEAKNESS, cves: [] });
      }
      if (e.type !== 'entity' && !originEl.has(e.id)) {
        // the way in, from each origin it is an entry of
        const wayIn = roots => {
          // an entry technique (by the origin kind's order) MITRE records for the profile, else any entry technique; then
          // a Spoofing / Elevation event's technique (observed first); then any Initial Access technique (observed first)
          let w = found(roots, evs, true) || found(roots, evs);
          if (!w) w = pick(evs.filter(x => x.code === 'E' || x.code === 'S'));
          if (!w) {
            const ia = t => (t.tactics || []).includes('Initial Access');
            for (const want of [true, false]) {
              for (const x of evs) {
                const t = x.techniques.find(y => ia(y) && (!want || y.attributed));
                if (t) { w = { ev: x, tid: t.id, name: null }; break; }
              }
              if (w) break;
            }
          }
          return w;
        };
        for (const p of pts) {
          if (!p.entries.includes(e.id)) continue;
          const roots = TRUSTED_KINDS.includes(p.kind) ? TRUSTED_ENTRY.concat(ENTRY) : p.kind === 'management' ? MANAGEMENT_ENTRY.concat(ENTRY) : ENTRY;
          const w = wayIn(roots);
          if (w) st.entry[p.id] = stepOf(e.id, w.ev, w.tid, { role: 'entry', name: w.name, weakness: weaknessAt(e.id, 'entry', w.ev.code, null, p, w.tid) });
        }
        // the way in from a carrier network (the step after one, whoever crossed it — an origin entering through it, the
        // carrier itself as the origin, or a path crossing it between sites): the same for every path, by the entry order
        if (fromCarrier(e.id)) {
          const w = wayIn(FROM_CARRIER_ENTRY.concat(ENTRY));
          if (w) st.fromCarrier = stepOf(e.id, w.ev, w.tid, { role: 'entry', name: w.name, weakness: fromCarrierWeakness(w.tid) });
        }
        // a middle step: the technique of the category that enables its hop to the next element
        for (const h of hops.filter(x => x.from === e.id)) {
          const { ev, tid } = pick(evs.filter(x => x.code === h.category));
          st.to[h.to] = stepOf(e.id, ev, tid, Object.assign({ role: h.category === 'LM' ? 'pivot' : 'action', against: h.against,
            weakness: weaknessAt(e.id, 'mid', h.category, h.to) }, h.assumedDir ? { assumedDir: true } : {}));
        }
        // the objective (a crown jewel; every other element too, for a route the analyst points elsewhere)
        {
          const g = goalOf(e.id);
          const { ev, tid } = pick(g ? evs.filter(x => x.code === g) : evs);
          st.objective = stepOf(e.id, ev, tid, { role: 'objective', goal: GOAL_OF[g] || 'compromise',
            weakness: weaknessAt(e.id, 'objective', g, null) });
        }
      }
      stepTech[e.id] = st;
    }

    // each exposure point: where its sequences can start, or why none can
    const exposure = pts.map(p => {
      const out = Object.assign({}, p);
      const el = p.element ? elById.get(p.element) : null;
      // the origin is the first step when it carries its own Spoofing (an entity, or the Internet drawn as an element)
      out.step = !!(el && stepTech[el.id] && stepTech[el.id].origin);
      const hopIs = (a, b) => hops.some(h => h.from === a && h.to === b);
      // the entry a sequence from this point enters at — when the origin leads to it (through its carrier, for `via`), or
      // (an origin that is not a step itself) when the threat model found a way in there
      const viaOrigin = out.step ? p.entries.filter(id => (p.via ? hopIs(p.element, p.via) && hopIs(p.via, id) : hopIs(p.element, id))) : [];
      const direct = p.entries.filter(id => stepTech[id] && stepTech[id].entry[p.id]);
      // a party entering through a carrier network starts there itself: with no step of its own (no Spoofing raised at
      // it) it has no way in — never straight in at the elements the carrier sends to
      out.sources = out.step ? viaOrigin : p.via ? [] : direct;
      // why (the threat model's words) + whyCode (words-free: the Cyber Simulation words it itself — no STRIDE-LM there)
      out.why = null;
      out.whyCode = null;
      if (!p.entries.length) {
        out.whyCode = p.peers.length ? 'only-outbound' : 'no-flow';
        out.why = p.peers.length ? 'no data flow comes into the system from it: the system only sends data to it'
          : 'no data flow joins it to the system';
      } else if (!p.entries.some(located)) {
        out.whyCode = 'no-threat-at-entry';
        out.why = 'no threat event is raised at the elements it sends to, so no step can start there';
      } else if (!out.sources.length) {
        const entity = !!el;
        if (out.step || p.via || (entity && codesAt(el.id).has('S'))) {
          out.whyCode = 'no-hop-in';
          out.why = 'no valid hop leads from it into the system';
        } else {
          // Spoofing at the origin only matters for a drawn origin (an implied one is never a step itself)
          out.whyCode = 'no-way-in';
          out.why = 'the elements it sends to offer no way in (no entry technique)' + (entity ? ', and no Spoofing threat is raised at it' : '');
        }
      }
      return out;
    });

    return {
      version: VERSION, cap: CAP, mode: flowOnly ? 'flow-only' : 'threat-model',
      exposurePoints: exposure,
      crownJewels: els.filter(e => e.type !== 'entity' && cj.get(e.id).crown).map(e => ({ id: e.id, why: cj.get(e.id).why,
        tier: cj.get(e.id).tier, target: crownTargets.includes(e.id) && located(e.id),
        whyNot: !crownTargets.includes(e.id) ? 'it is drawn outside the system (an origin)' : !located(e.id) ? 'no threat event is raised at it, so no sequence step can end there' : null,
        whyNotCode: !crownTargets.includes(e.id) ? 'outside' : !located(e.id) ? 'no-threat' : null }))
        .sort((a, b) => b.tier - a.tier || byId(a.id, b.id)),
      hops, stepTech,
      transit: [...transitEl].sort(byId),
      flows: [...dir].sort(),
      // element labels, for the words of a point covered by another's path ('same path as sequence 7 from MPLS onward')
      labels: Object.fromEntries(els.map(e => [e.id, String(e.label == null ? e.id : e.label)])),
      entities: els.filter(e => e.type === 'entity' || originEl.has(e.id)).map(e => e.id).sort(byId),
      kev: { status: kevStatus, note: 'CISA KEV catalogue examples mapped by CTID to the step’s technique — not checked against your asset.' },
      cves: cveCache,
    };
  }

  // ---- reading a (possibly deserialised) surface ----
  const caches = new WeakMap();
  function ix(surface) {
    let c = caches.get(surface);
    if (c) return c;
    const hop = new Map(), out = new Map();
    for (const h of surface.hops || []) {
      hop.set(h.from + '>' + h.to, h);
      if (!out.has(h.from)) out.set(h.from, []);
      out.get(h.from).push(h.to);
    }
    for (const list of out.values()) list.sort(byId);
    c = { hop, out, flows: new Set(surface.flows || []), pts: new Map((surface.exposurePoints || []).map(p => [p.id, p])),
      targets: new Set((surface.crownJewels || []).filter(x => x.target).map(x => x.id)),
      tier: new Map((surface.crownJewels || []).map(x => [x.id, x.tier])), entity: new Set(surface.entities || []),
      transit: new Set(surface.transit || []) };
    // every element id the hops name, ranked in collator order (distinct ids that compare equal share a rank)
    const ids = [...new Set((surface.hops || []).flatMap(h => [String(h.from), String(h.to)]))].sort(byId);
    c.rank = new Map();
    ids.forEach((id, i) => c.rank.set(id, i && byId(ids[i - 1], id) === 0 ? c.rank.get(ids[i - 1]) : i));
    caches.set(surface, c);
    return c;
  }

  /** Is a → b a valid hop on this surface? */
  function hopOk(surface, a, b) {
    const h = ix(surface).hop.get(a + '>' + b);
    return h ? Object.assign({ ok: true, category: h.category, against: h.against }, h.assumedDir ? { assumedDir: true } : {}) : { ok: false };
  }

  /**
   * Step k of a path from an origin: { element, role, kind, technique, category, sn, observed, name, goal, weakness,
   * cves, against (the hop INTO this step runs against the data flow), hop (the category enabling the hop out),
   * pivotTo } — or null when the path is not walkable on this surface.
   */
  function stepAt(surface, originId, path, k) {
    const I = ix(surface);
    const p = I.pts.get(originId);
    const id = path[k];
    const st = surface.stepTech[id];
    if (!p || !st) return null;
    const n = path.length;
    const last = k === n - 1;
    const next = last ? null : path[k + 1];
    const into = k > 0 ? I.hop.get(path[k - 1] + '>' + id) : null;
    const out = next ? I.hop.get(id + '>' + next) : null;
    if ((k > 0 && !into) || (next && !out)) return null;
    const originStep = p.step && path[0] === p.element;
    // the origin, then (an origin entering through a carrier network) the carrier, then the entry
    const entryAt = originStep ? (p.via ? 2 : 1) : 0;
    let role, t;
    if (originStep && k === 0) { role = 'origin'; t = st.origin; }
    else if (k < entryAt || (I.transit.has(id) && !last)) {
      // a carrier / transit network crossed on the way (an assumption): it is never the entry or the objective
      if (k < entryAt && id !== p.via) return null;
      role = 'transit'; t = st.transit || null;
    } else if (k > 0 && I.transit.has(path[k - 1])) {
      // the step after a carrier network: the way in from the carrier (the same whoever crossed it) — the path's ENTRY when
      // the path enters the system there (a party entering through the carrier, or the carrier as the origin); a path that
      // got in earlier and crosses the carrier between sites moves on there (a pivot or an action — one entry per path);
      // or the objective
      t = last ? st.objective : (st.fromCarrier || st.to[next]);
      role = last ? 'objective' : k === entryAt ? 'entry' : t && t.category === 'LM' ? 'pivot' : 'action';
    } else if (k === entryAt) {
      t = st.entry[originId] || null;
      role = last ? 'objective' : 'entry';
      if (last) t = st.objective;
      else if (!t) t = st.to[next];   // reached by spoofing the trusted party: no separate way in at this element
    } else if (last) { role = 'objective'; t = st.objective; }
    else { t = st.to[next]; role = t ? t.role : 'action'; }
    if (!t) return null;
    const step = Object.assign({}, t, { element: id, role, kind: role,
      against: !!(into && into.against), hop: out ? out.category : null, pivotTo: role === 'pivot' ? next : null });
    // assumedDir: the hop INTO this step follows a data flow whose direction wasn't drawn (t's own is the hop out)
    if (into && into.assumedDir) step.assumedDir = true; else delete step.assumedDir;
    return step;
  }
  function walkOf(surface, originId, path) {
    const out = [];
    for (let k = 0; k < path.length; k++) { const s = stepAt(surface, originId, path, k); if (!s) return null; out.push(s); }
    return out;
  }

  /**
   * Best paths from one origin to every element it can reach (label-setting search over states element × role, so the
   * entry's own technique is charged only at the start). opts.cost(step) → a number ≥ 0 (default 0): charged when the
   * step is left (origin, entry, pivot / action) and, for the objective, on arrival. Order: cost (within 1e-12), then
   * steps, then against-flow hops, then the element ids in collator order.
   */
  function routes(surface, originId, opts) {
    const I = ix(surface);
    const p = I.pts.get(originId);
    const result = new Map();
    if (!p || p.why) return result;
    const cost = opts && typeof opts.cost === 'function' ? opts.cost : null;
    const ends = opts && opts.targets ? new Set([...opts.targets].map(String)) : I.targets;
    const EPS = 1e-12;
    // element ids in collator order, as integers (the same order as byId, without a collator call per comparison)
    const rk = I.rank;
    const rankOf = id => (rk.has(id) ? rk.get(id) : -1);
    const cmpPath = (a, b) => {
      const n = Math.min(a.length, b.length);
      for (let i = 0; i < n; i++) {
        if (a[i] === b[i]) continue;
        const x = rankOf(a[i]), y = rankOf(b[i]);
        const c = x >= 0 && y >= 0 ? x - y : byId(a[i], b[i]);
        if (c) return c;
      }
      return a.length - b.length;
    };
    const cmp = (a, b) => (Math.abs(a.cost - b.cost) > EPS ? a.cost - b.cost : 0) || (a.steps - b.steps) || (a.against - b.against) || cmpPath(a.path, b.path);
    const c = (t, element, role, next) => {
      if (!cost || !t) return 0;
      const v = Number(cost(Object.assign({}, t, { element, role, next: next || null })));
      return Number.isFinite(v) && v > 0 ? v : 0;
    };
    const label = new Map(), done = new Set();
    // a binary heap of (key, label) entries, the best first; an entry whose label was since improved is skipped (lazy
    // deletion) — the same order as scanning every label for the least, in O(log n) a step
    const heap = [];
    const less = (i, j) => cmp(heap[i].l, heap[j].l) < 0;
    const swap = (i, j) => { const x = heap[i]; heap[i] = heap[j]; heap[j] = x; };
    const push = (key, l) => {
      heap.push({ key, l });
      for (let i = heap.length - 1; i > 0;) { const j = (i - 1) >> 1; if (!less(i, j)) break; swap(i, j); i = j; }
    };
    const popMin = () => {
      const top = heap[0], last = heap.pop();
      if (heap.length) {
        heap[0] = last;
        for (let i = 0; ;) {
          const a = 2 * i + 1, b = a + 1;
          let m = i;
          if (a < heap.length && less(a, m)) m = a;
          if (b < heap.length && less(b, m)) m = b;
          if (m === i) break;
          swap(i, m); i = m;
        }
      }
      return top;
    };
    const put = (key, l) => { if (!done.has(key) && (!label.has(key) || cmp(l, label.get(key)) < 0)) { label.set(key, l); push(key, l); } };
    // start AT the point's entry: after the origin (and the carrier it enters through) when the origin is a step itself
    for (const s of p.sources) {
      if (!p.step) { put(s + '|e', { cost: 0, steps: 1, against: 0, path: [s], state: 'e' }); continue; }
      const pre = p.via ? [p.element, p.via] : [p.element];
      const full = pre.concat([s]);
      let c0 = 0;
      for (let k = 0; k < pre.length; k++) {
        const st0 = surface.stepTech[pre[k]];
        c0 += c(st0 && (k === 0 ? st0.origin : st0.transit), pre[k], k === 0 ? 'origin' : 'transit', full[k + 1]);
      }
      // entered from a carrier network (its own, or the origin is one): the way in from the carrier
      const st = I.transit.has(pre[pre.length - 1]) ? 'c' : 'e';
      put(s + '|' + st, { cost: c0, steps: full.length, against: 0, path: full, state: st });
    }
    const best = new Map();   // element → its best label (as an end point)
    for (;;) {
      let u = null, lu = null;
      while (heap.length) {
        const top = popMin();
        if (done.has(top.key) || label.get(top.key) !== top.l) continue;
        u = top.key; lu = top.l; break;
      }
      if (u === null) break;
      done.add(u);
      const id = lu.path[lu.path.length - 1];
      const st = surface.stepTech[id];
      if (lu.state !== 'o' && ends.has(id) && st && st.objective) {
        // as an end point: the objective's own technique, charged on arrival
        const end = Object.assign({}, lu, { cost: lu.cost + c(st && st.objective, id, 'objective') });
        if (!best.has(id) || cmp(end, best.get(id)) < 0) best.set(id, end);
      }
      for (const v of I.out.get(id) || []) {
        // never back to an element already on the path (a carrier network is crossed at most once); the only external
        // party a path steps into mid-way is a carrier / transit network
        if (lu.path.includes(v) || (I.entity.has(v) && !I.transit.has(v))) continue;
        const h = I.hop.get(id + '>' + v);
        let t, role, state;
        if (lu.state === 'e') {
          t = (st.entry[originId] || st.to[v]); role = 'entry'; state = 'm';
          if (!st.entry[originId] && !p.step) continue;   // no way in here
        } else if (lu.state === 'c') { t = st.fromCarrier || st.to[v]; role = 'entry'; state = 'm'; }
        else if (I.transit.has(id)) { t = st.transit; role = 'transit'; state = I.transit.has(v) ? 'm' : 'c'; }
        else { t = st.to[v]; role = t ? t.role : 'action'; state = 'm'; }
        put(v + '|' + state, { cost: lu.cost + c(t, id, role, v), steps: lu.steps + 1, against: lu.against + (h.against ? 1 : 0),
          path: lu.path.concat([v]), state });
      }
    }
    for (const [id, l] of best) result.set(id, { path: l.path, steps: l.steps, against: l.against, cost: l.cost });
    return result;
  }
  function bestPath(surface, originId, target, opts) {
    return routes(surface, originId, Object.assign({}, opts || {}, { targets: [target] })).get(String(target)) || null;
  }

  /**
   * Probable when every step is observed, no hop runs against the flow, no hop follows a data flow whose direction wasn't
   * drawn and no step crosses a carrier / transit network; otherwise possible, saying which steps (the skill: "Possible:
   * one or more hops are extrapolated or rest on an assumption about the system" — crossing a carrier network between
   * sites is such an assumption, and so is a direction nobody drew: a line without arrowheads read as two-way, until
   * the analyst confirms it). `assumed` (the steps whose hop in follows such a flow) is there only when there are some.
   */
  function likelihood(walk, labelOf) {
    const name = id => (labelOf ? labelOf(id) : id);
    const extrapolated = [], against = [], transit = [], assumed = [];
    (walk || []).forEach((w, k) => {
      if (!w.observed) extrapolated.push(k);
      if (w.against) against.push(k);
      else if (w.assumedDir && k > 0) assumed.push(k);
      if ((w.role || w.kind) === 'transit') transit.push(k);
    });
    if (!extrapolated.length && !against.length && !transit.length && !assumed.length) {
      return { rating: 'probable', extrapolated, against, transit,
        why: 'Every step uses a technique MITRE ATT&CK records for the profile’s actors, and every hop follows the data flow.' };
    }
    const parts = [];
    if (extrapolated.length) {
      parts.push(`${extrapolated.length === 1 ? 'step' : 'steps'} ${extrapolated.map(k => `${k + 1} (${name(walk[k].element)}, ${walk[k].technique})`).join(', ')} `
        + `${extrapolated.length === 1 ? 'is' : 'are'} extrapolated — not recorded for the profile’s actors in MITRE ATT&CK`);
    }
    if (against.length) {
      parts.push(against.map(k => `the hop from ${name(walk[k - 1].element)} to ${name(walk[k].element)}`).join(', ')
        + ` ${against.length === 1 ? 'runs' : 'run'} against the data-flow direction — an assumption`);
    }
    if (assumed.length) {
      parts.push(`${assumed.length === 1 ? 'step' : 'steps'} ${assumed.map(k => `${k + 1} (${name(walk[k - 1].element)} → ${name(walk[k].element)})`).join(', ')} `
        + `${assumed.length === 1 ? 'follows a data flow' : 'follow data flows'} whose direction wasn’t drawn — an assumption until the direction is confirmed`);
    }
    if (transit.length) {
      parts.push(`${transit.length === 1 ? 'step' : 'steps'} ${transit.map(k => `${k + 1} (${name(walk[k].element)})`).join(', ')} `
        + `${transit.length === 1 ? 'crosses' : 'cross'} an external carrier network — an assumption`);
    }
    return Object.assign({ rating: 'possible', extrapolated, against, transit }, assumed.length ? { assumed } : {}, { why: `Possible: ${parts.join('; ')}.` });
  }

  /**
   * The selection (AMENDMENT 1 — the cyber-threat-modelling skill's "a small set of sequences that together cover every
   * exposure point and every crown jewel"), hard cap 12, in this order:
   *   (1) each PRIMARY point (internet / public users) → its best crown jewel (sensitivity tier, then fewest steps, then
   *       id) — unless its path from its entry onward is one already chosen ("same path from <entry> onward");
   *   (2) SECONDARY points grouped by convergence: a point whose best path, from its entry or from a carrier / transit
   *       network on it, is identical to an earlier group's sequence from that element onward joins that group ("same
   *       path from <element> onward (sequence N)"); one representative sequence per group (the member first in point
   *       order — a carrier network is listed after the parties that reach the system through it), to its best crown jewel;
   *   (3) each primary point → every OTHER crown jewel it reaches (point order, then crown-jewel rank), skipping a path
   *       identical from its entry onward to one already chosen;
   *   (4) one more for each crown jewel no sequence ends at yet (fewest steps, then fewest against-flow hops, then point
   *       order).
   * While the cap binds, (1)–(3) keep room for every reachable crown jewel no sequence ends at yet. The list is presented
   * primary points first (each point's best crown jewel, then its others), then the secondary groups, then the crown-jewel
   * pass. Anything left out is listed with its why; a point covered by another's path carries `sameAs` [{ seq (1-based
   * index in the list), from, crownJewel, suffix }].
   */
  function sequences(surface, opts) {
    const I = ix(surface);
    const cap = opts && opts.cap ? opts.cap : CAP;
    const picks = [];
    const uncovered = { exposurePoints: [], crownJewels: [] };
    const targets = (surface.crownJewels || []).filter(x => x.target).map(x => x.id);
    const pts = surface.exposurePoints || [];
    const order = pts.map(p => p.id);
    const R = new Map(order.map(id => [id, routes(surface, id)]));
    const tier = id => I.tier.get(id) || 0;
    const primary = p => (p.tier ? p.tier === 'primary' : p.kind === 'internet');
    const reachable = targets.filter(t => order.some(o => R.get(o).has(t)));
    const ranked = r => targets.filter(t => r.has(t)).sort((a, b) => tier(b) - tier(a) || r.get(a).steps - r.get(b).steps || byId(a, b));
    const ended = () => new Set(picks.map(s => s.crownJewel));
    // room for one more sequence ending at t, keeping a place for every reachable crown jewel not yet ended
    const fits = t => { const e = ended(); e.add(t); return picks.length + 1 + reachable.filter(x => !e.has(x)).length <= cap; };
    const add = (p, crown, r, phase, coverage) => {
      const s = { origin: p.id, crownJewel: crown, path: r.path, steps: r.steps, against: r.against, coverage: !!coverage, phase,
        walk: walkOf(surface, p.id, r.path) };
      picks.push(s);
      return s;
    };
    // the first element of a path after the origin (and the carrier it enters through): its entry
    const entryIdx = (p, path) => (p.step && path[0] === p.element ? (p.via ? 2 : 1) : 0);
    const suffixFrom = (path, k) => path.slice(k);
    const sameSuffix = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
    /** a chosen sequence whose path, from element `x` onward, is this suffix (x = suffix[0]) */
    const sharing = (suffix, pool) => pool.find(s => {
      const k = s.path.indexOf(suffix[0]);
      return k >= 0 && sameSuffix(s.path.slice(k), suffix);
    });
    const same = new Map();   // point id → [{ seq: pick object, from, crownJewel, suffix }]
    const noteSame = (p, s, suffix) => {
      if (!same.has(p.id)) same.set(p.id, []);
      same.get(p.id).push({ pick: s, origin: s.origin, from: suffix[0], crownJewel: suffix[suffix.length - 1], suffix: suffix.slice() });
    };
    const why = new Map();    // point id → { why, whyCode }
    // a point no route leaves: why (as before)
    const live = [];
    for (const p of pts) {
      if (p.why) { why.set(p.id, { why: p.why, whyCode: p.whyCode || null }); continue; }
      if (!targets.length) { why.set(p.id, { why: 'the diagram has no crown jewel a sequence could end at', whyCode: 'no-crown-jewel' }); continue; }
      const r = R.get(p.id);
      if (!targets.some(t => r.has(t))) {
        const leaves = p.sources.some(s => (I.out.get(s) || []).some(v => !I.entity.has(v) || I.transit.has(v)));
        // the way on leads back into the carrier network it came through (MPLS → a DC2 router → MPLS …): a path
        // crosses a carrier network at most once
        const carrier = p.via || (I.transit.has(p.element) ? p.element : null);
        // only when crossing it again would reach a crown jewel: what the valid hops reach from its entries without the
        // carrier, and with it (once more) — a crown jewel only in the second is behind the second crossing
        const reach = withCarrier => {
          const seen = new Set(p.sources), todo = p.sources.slice();
          while (todo.length) {
            const u = todo.pop();
            for (const v of I.out.get(u) || []) {
              if (seen.has(v) || (I.entity.has(v) && !I.transit.has(v)) || (v === carrier && !withCarrier)) continue;
              seen.add(v); todo.push(v);
            }
          }
          return targets.some(t => seen.has(t));
        };
        const back = !!carrier && leaves && !reach(false) && reach(true);
        why.set(p.id, back
          ? { why: 'no crown jewel is reachable from it over valid hops without crossing the same carrier network again (a path crosses a carrier network at most once)', whyCode: 'carrier-twice' }
          : { why: leaves ? 'no crown jewel is reachable from it over valid hops'
            : 'no valid hop leaves its entry (no Lateral Movement or Information Disclosure is raised there for a flow onward)',
          whyCode: leaves ? 'no-crown-reach' : 'no-onward-move' });
        continue;
      }
      live.push(p);
    }
    const overCap = p => why.set(p.id, { why: `over the cap of ${cap} sequences`
      + (picks.length >= cap ? '' : ' (room kept for a crown jewel no other sequence ends at)'), whyCode: 'over-cap' });
    // (1) each primary point → its best crown jewel
    for (const p of live.filter(primary)) {
      const r = R.get(p.id);
      const reach = ranked(r);
      const e = ended();
      const t = fits(reach[0]) ? reach[0] : reach.find(x => !e.has(x) && fits(x));
      if (!t) { overCap(p); continue; }
      const path = r.get(t).path;
      const suffix = suffixFrom(path, entryIdx(p, path));
      const s = sharing(suffix, picks);
      if (s) { noteSame(p, s, suffix); continue; }
      add(p, t, r.get(t), 1, false);
    }
    // (2) secondary points, grouped by convergence: one representative sequence per group
    const reps = [];
    for (const p of live.filter(x => !primary(x))) {
      const r = R.get(p.id);
      const best = ranked(r)[0];
      const path = r.get(best).path;
      // where it may join a group: its entry, or a carrier / transit network on its path (its own carrier included)
      const joins = path.map((id, k) => ({ id, k })).filter(({ id, k }) => k === entryIdx(p, path) || I.transit.has(id));
      let joined = null;
      for (const { k } of joins) {
        const suffix = suffixFrom(path, k);
        const s = sharing(suffix, reps);
        if (s) { joined = { s, suffix }; break; }
      }
      if (joined) { noteSame(p, joined.s, joined.suffix); continue; }
      const e = ended();
      const t = fits(best) ? best : ranked(r).find(x => !e.has(x) && fits(x));
      if (!t) { overCap(p); continue; }
      reps.push(add(p, t, r.get(t), 2, false));
    }
    // the crown-jewel pass's candidate for t (fewest steps, then fewest against-flow hops, then point order)
    const at = new Map(order.map((o, i) => [o, i]));
    const passCache = new Map();
    const passCand = t => {
      if (!passCache.has(t)) {
        passCache.set(t, order.filter(o => R.get(o).has(t)).map(o => ({ o, r: R.get(o).get(t) }))
          .sort((a, b) => a.r.steps - b.r.steps || a.r.against - b.r.against || at.get(a.o) - at.get(b.o)));
      }
      return passCache.get(t);
    };
    // (3) each primary point → every other crown jewel it reaches — except a path that runs against the data flow when
    // the crown-jewel pass has a shorter or less-assumed path to that crown jewel (it is left to the pass, step 4)
    for (const p of live.filter(primary)) {
      const r = R.get(p.id);
      for (const t of ranked(r)) {
        if (picks.some(s => s.origin === p.id && s.crownJewel === t)) continue;
        if ((same.get(p.id) || []).some(x => x.crownJewel === t)) continue;
        const rt = r.get(t);
        if (rt.against > 0) {
          const c0 = passCand(t)[0];
          if (c0 && c0.o !== p.id && (c0.r.steps < rt.steps || c0.r.against < rt.against)) continue;
        }
        const path = r.get(t).path;
        const suffix = suffixFrom(path, entryIdx(p, path));
        const s = sharing(suffix, picks);
        if (s) { noteSame(p, s, suffix); continue; }
        if (!fits(t)) continue;
        add(p, t, r.get(t), 3, false);
      }
    }
    // (4) a crown jewel no sequence ends at yet
    for (const t of targets.slice().sort((a, b) => tier(b) - tier(a) || byId(a, b))) {
      if (picks.some(s => s.crownJewel === t)) continue;
      const cands = passCand(t);
      if (!cands.length) { uncovered.crownJewels.push({ id: t, why: 'no exposure point reaches it over valid hops', whyCode: 'unreached' }); continue; }
      if (picks.length >= cap) { uncovered.crownJewels.push({ id: t, why: `over the cap of ${cap} sequences`, whyCode: 'over-cap' }); continue; }
      add(pts.find(p => p.id === cands[0].o), t, cands[0].r, 4, true);
    }
    for (const x of surface.crownJewels || []) if (!x.target) uncovered.crownJewels.push({ id: x.id, why: x.whyNot, whyCode: x.whyNotCode || null });
    // presented: primary points (point order; each point's best first, then its others by rank), then the secondary groups,
    // then the crown-jewel pass
    const pIdx = id => order.indexOf(id);
    const grp = s => (s.phase === 1 || s.phase === 3 ? 0 : s.phase === 2 ? 1 : 2);
    const list = picks.map((s, i) => ({ s, i })).sort((a, b) => grp(a.s) - grp(b.s)
      || (grp(a.s) === 0 ? pIdx(a.s.origin) - pIdx(b.s.origin) || (a.s.phase - b.s.phase) : 0) || a.i - b.i).map(x => x.s);
    const labelOf = id => (surface.labels && surface.labels[id]) || id;
    for (const p of pts) {
      if (list.some(s => s.origin === p.id)) continue;
      const refs = (same.get(p.id) || []).map(x => ({ seq: list.indexOf(x.pick) + 1, origin: x.origin, from: x.from, crownJewel: x.crownJewel, suffix: x.suffix }));
      if (refs.length) {
        uncovered.exposurePoints.push({ id: p.id, why: sameWhy(refs, labelOf), whyCode: 'same-path', sameAs: refs });
        continue;
      }
      const w = why.get(p.id) || { why: `over the cap of ${cap} sequences`, whyCode: 'over-cap' };
      uncovered.exposurePoints.push({ id: p.id, why: w.why, whyCode: w.whyCode });
    }
    for (const s of list) { delete s.phase; }
    return { list, uncovered };
  }
  /** "same path as sequence 7 from MPLS onward" (several: "same paths as sequences 1, 2 from Edge Security onward") */
  function sameWhy(refs, labelOf) {
    const byFrom = new Map();
    for (const r of refs) { if (!byFrom.has(r.from)) byFrom.set(r.from, []); if (!byFrom.get(r.from).includes(r.seq)) byFrom.get(r.from).push(r.seq); }
    return [...byFrom].map(([from, ns]) => `same path${ns.length > 1 ? 's' : ''} as sequence${ns.length > 1 ? 's' : ''} ${ns.join(', ')} from ${labelOf(from)} onward`).join('; ');
  }

  /** Elements (not the external parties) that two or more sequences share: the chokepoints. */
  function convergence(surface, seqs) {
    const I = ix(surface);
    const at = new Map();
    for (const s of seqs || []) {
      if (!s || s.ai || !Array.isArray(s.path)) continue;
      for (const id of new Set(s.path)) {
        if (I.entity.has(id)) continue;
        if (!at.has(id)) at.set(id, []);
        at.get(id).push(String(s.id));
      }
    }
    return [...at].filter(([, ids]) => ids.length >= 2).map(([element, ids]) => ({ element, count: ids.length, sequences: ids }))
      .sort((a, b) => b.count - a.count || byId(a.element, b.element));
  }

  /**
   * Which sequences each exposure point starts and each crown jewel ends — or why none. A point covered by another's path
   * (whyCode 'same-path') names the sequence(s) it shares by their ids in `seqs` (found again by the shared path, so it
   * holds after a review renumbers them): { id, sequences: [], why: 'same path as sequence 7 from MPLS onward', whyCode,
   * sameAs: [{ sequence, from, crownJewel }] }.
   */
  function coverage(surface, seqs, uncovered) {
    const why = (list, id) => ((list || []).find(x => x.id === id) || {}).why || null;
    const code = (list, id) => ((list || []).find(x => x.id === id) || {}).whyCode || null;
    const live = (seqs || []).filter(s => s && !s.ai);
    const labelOf = id => (surface.labels && surface.labels[id]) || id;
    const pts = (surface.exposurePoints || []).map(p => {
      const ids = live.filter(s => s.origin && s.origin.id === p.id).map(s => String(s.id));
      if (ids.length) return { id: p.id, sequences: ids, why: null, whyCode: null };
      const u = ((uncovered && uncovered.exposurePoints) || []).find(x => x.id === p.id);
      if (u && u.whyCode === 'same-path' && Array.isArray(u.sameAs)) {
        const refs = [];
        for (const r of u.sameAs) {
          const suffix = Array.isArray(r.suffix) ? r.suffix : null;
          const fits = q => Array.isArray(q.path) && q.path.indexOf(suffix[0]) >= 0
            && q.path.slice(q.path.indexOf(suffix[0])).join('>') === suffix.join('>');
          // the sequence it was found to share (its number at selection), else — renumbered by a review — any that holds the path
          const s = suffix && (live.find(q => String(q.id) === String(r.seq) && fits(q))
            || live.find(q => r.origin && q.origin && q.origin.id === r.origin && fits(q)) || live.find(fits));
          if (s) refs.push({ seq: String(s.id), sequence: String(s.id), from: r.from, crownJewel: r.crownJewel });
        }
        if (refs.length) return { id: p.id, sequences: [], why: sameWhy(refs, labelOf), whyCode: 'same-path', sameAs: refs.map(({ sequence, from, crownJewel }) => ({ sequence, from, crownJewel })) };
        return { id: p.id, sequences: [], why: 'no sequence starts here (the sequence whose path it shared is no longer in the run)', whyCode: null };
      }
      return { id: p.id, sequences: [], why: why(uncovered && uncovered.exposurePoints, p.id) || p.why || 'no sequence starts here',
        whyCode: code(uncovered && uncovered.exposurePoints, p.id) || p.whyCode || null };
    });
    const cjs = (surface.crownJewels || []).map(x => {
      const ids = live.filter(s => s.crownJewel === x.id || (Array.isArray(s.path) && s.path[s.path.length - 1] === x.id)).map(s => String(s.id));
      return { id: x.id, sequences: ids, why: ids.length ? null : why(uncovered && uncovered.crownJewels, x.id) || x.whyNot || 'no sequence ends here',
        whyCode: ids.length ? null : code(uncovered && uncovered.crownJewels, x.id) || x.whyNotCode || null };
    });
    return { exposurePoints: pts, crownJewels: cjs };
  }

  global.AttackSurface = {
    VERSION, CAP, KINDS, CROWN_WORDS, ENTRY, unnegated, sensitivityTier, zoneRankOf, outsideZoneText, trustOf, crownJewels, kindOf, exposurePoints,
    kevIndexFromRows, kevIndexFromCtid, hopCves, build, hopOk, stepAt, walkOf, routes, bestPath, likelihood, sequences,
    convergence, coverage,
  };
})(typeof window !== 'undefined' ? window : globalThis);
