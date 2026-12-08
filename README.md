# HuntVision · MITRE ATT&CK and ATLAS data instance

A browser-based cyber threat simulator. It keeps a local copy of the MITRE ATT&CK **Enterprise** and
**ICS** datasets (Mobile is available but off by default) and of **MITRE ATLAS**, the knowledge base of
threats to AI systems. It maps ATT&CK Groups, Software and Campaigns, and ATLAS Case Studies, Entities and
Software, to the techniques they use, then to the relevant mitigations and detections. It also maps the
profile's techniques to **NIST SP 800-53 Rev 5** controls and to CVEs in **CISA's Known Exploited
Vulnerabilities** catalog, using the Center for Threat-Informed Defense's (CTID) published mappings.

## Pages

- **Sign in** (`login.html`): the only page anyone can open without signing in.
- **Threat Library** (`index.html`): pull MITRE ATT&CK and ATLAS releases, CTID's NIST 800-53 and KEV
  mappings, and NIST's SP 800-53 Rev 5 control catalogue, into the local database.
- **Hunt Planning** (`simulator.html`): build a threat profile and map it to mitigations and detections.
- **Threat Modeling** (`threatmodel.html`): threat-model an architecture or network diagram with that
  profile, to the CSA Guide to Cyber Threat Modeling, and download the threat register and the
  data-flow diagram with threats.
- **Tabletop Exercise** (`cybersim.html`): an illustrative coverage map of the profile over a generated estate or
  your own architecture diagram, with a modelled attack route and your Threat Modeling attack sequences replayed
  step by step, each step carrying a modelled block rate.
- **Blog** (`blog.html`): a plain-language HuntVision research brief about NIST’s adversarial machine-learning draft.

## Run modes and customer workspaces

This repository contains two related run modes. `python server.py` runs the browser-based prototype described
below; its threat profiles and modeling drafts are stored in each signed-in user's browser and are not shared
between a customer's team. It is for local evaluation, not the multi-customer service.

The Docker deployment runs the tenant-aware HuntVision workspace (`app.main:app`). It stores customer assessments
on the VPS in SQLite, encrypts assessment content with the configured application key, scopes project access by
customer workspace, processes architecture uploads locally, and generates downloadable PowerPoint and Excel
reports. Platform and customer account provisioning uses the `app.cli` commands in the [deployment guide](deploy/README.md).
Use this deployment for `hunt.aiagents007.tech`; do not expose `server.py` as the multi-customer service.
To run this server locally on Windows without Docker, follow [Local setup on Windows](docs/LOCAL_SETUP_WINDOWS.md).

The two interfaces are not yet a single synchronized application: browser-prototype profiles and local browser
catalog caches do not appear in the server-backed customer workspaces. The production workspace uses its
server-rendered Threat Library, Hunt Planning, Threat Modeling, Tabletop Exercise, Reports, and User Management
pages. This boundary is deliberate until the browser features can be connected to tenant APIs and persisted
server-side.

**Brand palette:** choose **AI Agents 007** (the default) or **KIS** in the **Brand palette** dropdown at the top
right of any page, including sign-in. It colours links, buttons, tabs, progress bars and focus rings. The choice is
shared across pages in this browser. Light or dark appearance follows the system setting. Status and data colours
(coverage, the matrix, the DFD preview) and downloaded files remain consistent. The Threat Library, Hunt Planning,
Threat Modeling and Tabletop Exercise pages use a restrained background drawing and translucent cards. The drawing is left
out in Windows High Contrast (forced colours) and when printing.

For bundled software licenses and the rationale for retaining or integrating other products, see [Third-party notices](THIRD_PARTY_NOTICES.md) and the [component alternatives review](docs/COMPONENT_DECISIONS.md).
The current source-review findings and pre-pilot work are recorded in [Security review](docs/SECURITY_REVIEW.md).

## Local prototype sign-in

HuntVision runs behind its own small server, `server.py`, which checks the session on every request.
Until you sign in it serves only the sign-in page and the stylesheet and scripts that page needs. The
Threat Library page, the Hunt Planning and Threat Modeling pages and all their scripts are refused: pages redirect to sign-in, anything else
gets 401. Run it as described under [Run](#run). Don't serve the folder with any other web server:
anyone could then download the app's files without signing in. (The pages notice and refuse to start,
and the sign-in page says why, but the files are out.)

- **First sign-in:** username `admin`, password `admin`. Until that password is changed, the server
  warns when it starts and every page shows a banner. **Change password** is in the page header. The
  new password needs at least 8 characters and can't be the current one, the username or `admin`.
  Changing it ends that account's sessions in other browsers, and any Claude job they had running, and
  gives this browser a new session.
- **Sessions** are a random token in an HttpOnly cookie (SameSite=Lax, and Secure over HTTPS), kept in
  the server's memory. A session ends after 12 hours without use, or when you sign out, which also
  takes this browser's other HuntVision tabs to the sign-in page. It also ends when the password is
  changed elsewhere, or when the server restarts.
- **Failed sign-ins:** five wrong passwords for one username from one address within 15 minutes pause
  signing in to that username from there for 30 seconds. Twenty wrong passwords from one address
  within 15 minutes, for any usernames, pause the whole address. Each further pause doubles, up to 15
  minutes, until an hour passes without a wrong password. Right passwords don't count. Five wrong
  current passwords in **Change password** pause changes to that account in the same way.
- **Passwords** are stored only as PBKDF2-HMAC-SHA-256 hashes (310,000 iterations, random salt) in
  `users.json` (mode 600). By default it lives outside the app folder, in `~/.local/share/threatsim`
  (`$XDG_DATA_HOME/threatsim` if that is set, `%LOCALAPPDATA%\threatsim` on Windows), a folder that keeps
  its earlier name; `--data-dir` puts it elsewhere. The server never serves anything but the app's pages,
  `css/`, `js/` and `examples/`.
- **Forgotten password, or another account:** `python3 server.py --set-password admin` (or a new
  username) asks for a new password. You can run it while the server is running; that account's
  sessions end.

Your browser downloads public reference catalogs from their sources and caches them in IndexedDB.
The Hunt Planning profile and simulation effectiveness settings are saved in a username-scoped local
browser namespace. Threat Modeling also keeps its draft and latest run in this browser under the
signed-in username. This is a temporary safeguard against accounts on the same browser seeing one
another's customer state; it is not server-side workspace storage, does not sync between teammates,
and is not a backup. Data stays on the device after sign-out. Older shared profile keys are not
automatically assigned to an account. `localhost` and `127.0.0.1` count as different addresses.

## Local prototype Hunt Planning

The **Hunt Planning** tab (`simulator.html`; it was called *Threat Profile*, and *Simulator* before that) builds the threat profile and
maps it to mitigations and detections.

1. **Profile:** pick threats in each knowledge base's own categories, by search or with filters:
   - **ATT&CK:** Groups, Software and Campaigns (filters: description keywords, software type and
     platform, campaign activity window).
   - **ATLAS:** Case Studies, Entities and Software, as on the ATLAS site (filters: incident or exercise,
     date, entity type, activity purpose, software type and category). ATLAS records why each case
     study and entity is there (*Adversarial Operation*, *Security Evaluation* or *Unintended
     Consequence*): many ATLAS entities are red teams and researchers, so the picker, the details and the
     workpaper show that purpose, and the filter can keep a profile to real adversary activity.

   An **ATT&CK | ATLAS** switch appears when both are on. **Select all shown** adds everything the
   current filter matches.
2. **Scope:** optionally pull in techniques from software that selected threats use, and from campaigns
   and case studies attributed to selected groups and entities. You can also limit results to chosen
   platforms; each knowledge base is filtered by its own platforms (ATT&CK: Windows, Linux…; ATLAS:
   Predictive, Generative and Agentic AI, Enterprise), so filtering one never empties the other.
3. **Results**, per domain (Enterprise / ICS / ATLAS):
   - **Matrix:** ATT&CK matrix of the profile's techniques. *Usage* shades each technique by how many
     selected adversaries use it; *Coverage* shows simulated posture.
   - **Techniques:** sortable table: who uses each technique, its mitigation and detection counts, and coverage.
   - **Mitigations / Detections:** ranked by priority. Set each row's **Level** slider, or press
     **Mark top 5**, to see how much exposure is left (see [Implementation levels](#implementation-levels)).
   - **Telemetry:** the data components and log sources the detections rely on.
   - **ICS assets:** assets targeted by the profile's ICS techniques.
   - **800-53** and **KEV:** the NIST SP 800-53 Rev 5 controls that mitigate the profile's techniques,
     and the known exploited CVEs mapped to them (see [Control and vulnerability mappings](#control-and-vulnerability-mappings-ctid)).
   - Click any row or matrix cell for details: procedure examples, mitigation guidance, and analytics
     with their log sources. ATLAS details add technique maturity, mitigation categories and AI
     lifecycle phases, attribution with its activity purpose, the matching ATT&CK object where ATLAS
     names one, and sources.
4. **Export:** a Security Architecture Review (below), a NIST Maturity Assessment (below), an Excel workpaper
   (below), a CSV of the technique mapping, or Navigator layers (one JSON per domain; the ATLAS layer opens in the
   ATLAS Navigator).

**Coverage at a glance.** Above the result tabs, four tiles count the profile's techniques, mitigations,
detection strategies and data components. A fifth gives the number of techniques with no mitigation or
detection in place, with a spider chart of **average coverage by tactic**: one axis per tactic the profile's
techniques fall under, in matrix order, and three rings as levels:

- **1** no coverage (red);
- **2** partial: mitigated or detected only (amber);
- **3** mitigated + detected (green).

A tactic's point sits at the average level of its techniques (a technique under several tactics counts in
each), so it moves outward as you mark mitigations in place and detections deployed; its dot takes the
colour of the highest level that average reaches. Averages are rounded down to one decimal, so 3.0 means
every technique of the tactic is mitigated and detected. There is one chart per domain, with a switch when
the profile spans several; it opens on the domain you last picked with that switch (remembered from one
profile to the next), otherwise on Enterprise unless Enterprise has nothing to chart. ATLAS has no
detection strategies, so ATLAS tactics top out at 2. With fewer than three tactics, or too many to label
around a spider on a narrow screen, each tactic's average is shown as a dot on a line from 1 to 3 instead.
Hover or tap an axis, or focus the chart and use the arrow keys, to see a tactic's numbers (Escape closes
them); **Show as table** lists them all, under the KPI tiles (on a narrow screen such as a phone's, under
the chart), and **How to read this chart** explains the scale.

ATLAS has no detection strategies: its detection controls (for example *AML.M0024 AI Telemetry Logging
and Monitoring*) are ATLAS mitigations, so ATLAS techniques count as mitigated or not, never as detected.
The Detections and Telemetry views say so instead of showing empty tables.

Priority uses a weighted greedy method: each step picks the control that covers the most uncovered
techniques, with a technique counting once per selected threat that uses it. Controls with equal
scores share a priority number and are ordered by reach, documented procedure examples, then ID,
so the result doesn't depend on the order you picked threats in. Your selections and
posture are saved in the browser's localStorage.

### Implementation levels

On the **Mitigations** and **Detections** tabs each row has a horizontal slider with five steps, the NIST
Cybersecurity Framework implementation tiers plus a step for nothing in place:

| Level | Name | |
|---|---|---|
| 0 | Not Implemented | not in place / not deployed |
| 1 | Partial | CSF Tier 1 |
| 2 | Risk-Informed | CSF Tier 2 |
| 3 | Repeatable | CSF Tier 3 |
| 4 | Adaptive | CSF Tier 4 |

- **The in-place rule:** a mitigation counts as *in place* (a detection strategy as *deployed*) when its level is
  **Partial or above**. Everything that only knows on and off (coverage, the matrix, the spider chart, priorities,
  the counts, the workpaper, the Security Architecture Review, CSV and Navigator, Cyber Simulation) uses this rule,
  so it behaves exactly as with the old tick boxes.
- Keyboard: arrow keys move one step, Home and End go to Not Implemented and Adaptive. The level's name shows under
  the slider on one line (in the table, Not Implemented is shortened to *Not impl.*; the full name is in its tooltip)
  and is read out by screen readers. The same slider is in a mitigation's or detection's details panel, labelled
  *Implementation* or *Deployment* (its accessible name starts with that word).
- **Mark top 5** sets the five highest-priority items to **Repeatable** (it never lowers a higher level);
  **Reset** sets every item of the profile back to **Not Implemented**.
- Levels are saved with the profile in the browser. A profile saved before the levels existed keeps its ticks:
  each ticked item becomes **Repeatable**.
- The levels themselves (not only on and off) are read by the [NIST Maturity Assessment](#nist-maturity-assessment):
  a control's Current State is the lowest level of its related mitigations.

## Control and vulnerability mappings (CTID)

The Threat Library page pulls two datasets from CTID's
[Mappings Explorer](https://github.com/center-for-threat-informed-defense/mappings-explorer)
(Apache 2.0), in a second group of cards, *Control and vulnerability mappings (CTID)*:

- **NIST SP 800-53 Rev 5:** which security controls mitigate the Enterprise ATT&CK techniques CTID
  mapped (with CTID's comment where it gave one, which is rare, and a list of techniques it judged not
  mappable), and (when available) NIST's description of each control. Techniques added to ATT&CK after
  the release CTID mapped have no controls.
- **CISA Known Exploited Vulnerabilities:** for a selection of the CVEs in CISA's catalog, the ATT&CK
  techniques used to exploit each one and its primary and secondary impacts. CTID has mapped only part of
  the catalog (419 Enterprise and 14 Mobile CVEs, 424 in all, in its 28 Jul 2025 files): a CVE that isn't
  listed hasn't been mapped by CTID, which doesn't mean it isn't exploited.

They take part in the same Pull, version pickers, *Re-pull*, history and *Clear local database* as the
MITRE data, and are stored in a browser database of their own (`threatsim-mappings`, which keeps its
earlier name). CTID publishes no index of its files, so the page reads GitHub's file listing
(api.github.com allows 60 unauthenticated calls an hour; the page reuses a listing it read in the last
hour, and **Check for updates** reads it again). If the listing can't be read, the page uses the files
known when HuntVision was written and says so: newer files may exist.

**Matching to ATT&CK.** CTID mapped these to ATT&CK 16.1 (older versions to older releases); HuntVision
matches them to the stored ATT&CK release by technique ID. A technique ATT&CK has since revoked is
carried forward to its replacement (for example T1562.001 is now T1685); an ID with no current technique
is listed as not current and left out. Each tab, and the workpaper's summary, list those IDs.

On the Hunt Planning tab:

- **800-53** (Enterprise only): how many profile techniques have at least one control, which have none
  and which CTID judged not mappable, then one row per control with its family, the profile techniques
  it mitigates, the coverage gaps it addresses and related ATT&CK mitigations. A profile sub-technique
  also counts for a control CTID mapped to its parent technique, marked *via parent* (HuntVision's rule,
  not CTID's), unless CTID judged that sub-technique not mappable; a control mapped only to a
  sub-technique never counts for the parent.
- **KEV** (Enterprise and Mobile, exact technique matches only): the CVEs mapped to profile techniques,
  with each technique's role (exploitation technique, primary impact, secondary impact). CTID links CVEs
  to techniques, not to threat groups: a CVE is listed because the profile uses one of its techniques,
  not because the selected threats are known to exploit it, nor because it is in your systems. CVEs whose
  exploitation technique is in the profile come first, and **Only CVEs exploited through a profile
  technique** hides the rest. Mobile CVEs need Mobile ATT&CK pulled and switched on.
- **Related ATT&CK mitigations** are HuntVision's own link, not part of CTID's mapping: the profile's
  ATT&CK mitigations that address the same techniques as a control or CVE.
- Drawers: a control shows NIST's description, the profile techniques it mitigates with CTID's notes and
  the related mitigations; a CVE shows its techniques by role, references, and links to the NVD and the
  CISA catalog; technique details list their controls and CVEs, and mitigation details list the controls
  for the same techniques.
- ICS ATT&CK and ATLAS have no such mappings, and their results say so.

NIST SP 800-53 is a NIST publication; the KEV catalog is CISA's.

## NIST SP 800-53 control catalogue (NIST OSCAL)

The Threat Library page also pulls NIST's own catalogue of SP 800-53 Rev 5, in a group of its own, *Control catalogue
(NIST)*: the OSCAL JSON file on the main branch of
[usnistgov/oscal-content](https://github.com/usnistgov/oscal-content)
(`nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json`, about 10 MB, served by GitHub with CORS). It
gives every control and control enhancement (about 1,200, about 1,000 of them not withdrawn) with its name and
statement, which the [NIST Maturity Assessment](#nist-maturity-assessment) lists in full.

- Its card works like the CTID cards: a tick to include it, the shared **Pull** button and *Re-pull even if up to
  date*, a stage line while it pulls, the pull history, and *Clear local database* removes it. There is no release
  list to check: the card offers the file on the main branch, pulls it when it isn't stored, and again with
  *Re-pull*. It shows the stored catalogue's version and last-modified date from the file's own metadata
  (for example *Rev 5.2.0 · 22 Oct 2026*).
- A pull downloads, checks (it must be an OSCAL catalogue of SP 800-53) and stores the file in one transaction,
  so a pull that fails leaves the stored catalogue as it was.
- It is stored in compact form in a browser database of its own, `threatsim-nist-catalog` (`js/nist-catalog.js`,
  global `NistCatalog`): per control or enhancement its ID in the app's form (`AC-2`, `AC-2(1)`, the same form
  as CTID's mapping after HuntVision normalises CTID's `AC-02(01)`), title, family, base control for an
  enhancement, statement, withdrawn flag and catalogue order.
- **Statements** are the control's *statement* part as text: items as lines `a. …`, nested items indented
  (`  1. …`, `    (a) …`), and each OSCAL parameter written as NIST prints it: *[Assignment: organization-defined
  personnel or roles]*, or *[Selection (one or more): organization-level; mission/business process-level;
  system-level]* (a selection's choices may hold assignments themselves).

## NIST Maturity Assessment

**NIST Maturity Assessment**, between **Security Architecture Review** and **Export workpaper** in the War
Room tab's toolbar, writes a maturity assessment of the current threat profile and implementation levels to one
`.xlsx` file named like the workpaper (`huntvision-nist-maturity-assessment-<profile>-<date>-<time>.xlsx`). It
follows the other workbook exports' rules: one export at a time (every workbook button waits, marked
`aria-disabled`, while any builds, and `aria-busy` marks the one building), with progress (*Building NIST
Maturity Assessment…*) and the result in the status line under the toolbar.

It reads NIST's control catalogue (pulled on the Threat Library page, above), CTID's NIST SP 800-53 Rev 5 mapping (pulled on
the Threat Library page) and NIST's CSF to SP 800-53 mapping, which ships with HuntVision (below). It has two sheets.

**NIST Maturity Assessment** lists every NIST SP 800-53 Rev 5 control and control enhancement of the catalogue,
withdrawn ones left out, in the catalogue's order (families AC, AT, AU, CA, CM, CP, IA, IR, MA, MP, PE, PL, PM, PS,
PT, RA, SA, SC, SI, SR; each control followed by its enhancements):

| Column | Contents |
|---|---|
| A Control ID | e.g. *AC-2*, *AC-2(1)* |
| B Control Name | As the catalogue gives it; an enhancement as *Account Management \| Automated System Account Management* |
| C Control Description | The control's statement, with its parameters as NIST prints them (above) |
| D MITRE ATT&CK Mitigations | The profile's ATT&CK mitigations related to the control, as the workpaper's NIST 800-53 sheet relates them: mitigations that address a profile technique the control mitigates according to CTID's mapping. One per line, with the level set on the Mitigations tab in brackets: *M1032 Multi-factor Authentication (Repeatable)*. Lowest level first, so the first line is the weakest link that sets Current State; then the most such techniques shared, then the workpaper's Mitigations sheet order. *—* when there are none |
| E MITRE ATT&CK Techniques | Those profile techniques (the ones the control mitigates that the listed mitigations address), one per line, by ATT&CK ID: *T1078.004 Valid Accounts: Cloud Accounts*. *—* when there are none |
| F Priority | **High** when CTID maps the control to at least one technique of the profile (Enterprise ATT&CK), **Low** otherwise |
| G Current Controls | Blank input, to complete |
| H Current State | A drop-down: *Not Implemented*, *Tier 1* … *Tier 4*, pre-filled by the Current State rule (below); blank when no mitigation relates to the control |
| I Target State | A drop-down *Tier 1* … *Tier 4*, **Tier 3** on every row |
| J Observations | A drop-down *Gap*, *Partial Gap*, *No Gap*, pre-filled by a formula (below); choosing a value replaces the formula |
| K Recommendations | Blank input, to complete |

- **Current State rule:** the **lowest** level among the control's related mitigations in column D (the weakest
  link): level 0 gives *Not Implemented*, levels 1 to 4 give *Tier 1* to *Tier 4* (Partial, Risk-Informed,
  Repeatable, Adaptive: the CSF implementation tiers). A control with no related mitigation (every Low-priority
  control) is left blank, to assess. The drop-down adds *Not Implemented* before Tier 1–Tier 4 because the slider
  has that step.
- **Observations rule:** blank when Current State is blank; *No Gap* when the current tier is at or above the target
  tier; *Gap* when Current State is *Not Implemented*; otherwise *Partial Gap*. It is a formula, so it follows edits
  to H and I in Excel and LibreOffice.
- Hidden helper columns L–N hold each control's CSF function codes (such as `GV;PR`) and its Current and Target
  State as numbers (Not Implemented = 0, Tier n = n), for the summary's formulas. The filter covers them (hidden),
  so sorting keeps them with their rows.
- The sheet has the workpaper's header style, frozen header row and columns A–B, a filter, wrapped text, input
  styling on G–K, conditional formatting (Priority High; Observations Gap red, Partial Gap amber, No Gap green;
  Current State by tier), explicit row heights (LibreOffice under-fits wrapped rows; Excel stops a row at 409
  points, the cell keeps its full text), and prints A3 landscape one page wide with the header row repeated. A
  list too long for one Excel cell (32,000 characters) keeps whole lines and ends *+N more …*.

**Executive Summary** gives the profile, the time, the ATT&CK version, the data sources and their versions (the
OSCAL catalogue's version and last-modified date, CTID's NIST mapping version, NIST's CSF mapping file), a short
how-to, then:

- **Key figures:** controls listed; High and Low priority; Current State counts (Not Implemented, Tier 1–4, blank);
  Observations counts (Gap, Partial Gap, No Gap); the profile's Enterprise techniques in scope; the ATT&CK
  mitigations mapped. The counts are live formulas over the assessment sheet (COUNTIF, COUNTBLANK) with their values
  at export cached, so they follow your edits; LibreOffice recalculates them to the same values.
- **Maturity by CSF function:** one row per function, Govern, Identify, Protect, Detect, Respond and Recover:
  controls mapped, High-priority controls, controls assessed (Current State not blank), the average Current State
  over the assessed controls (Not Implemented = 0, Tier n = n), the average Target State and the gap. Live formulas
  (COUNTIFS, AVERAGEIFS over the helper columns) with cached values. Beside the table, a native, editable Excel
  **radar chart** of the two averages over the six functions (series "Current State (average)" and "Target State
  (average)", value axis 0–4, rings 1–4) reads the table, so it follows too. A function with no assessed control
  plots both averages at 0, and the table's Note column says so.
- **Notes:** the Current State rule, the slider levels and the in-place rule, the Observations rule, the CSF 1.1
  → Govern derivation, and that Low-priority controls are assessed manually; sources and licences.

**CSF functions.** A control's functions come from NIST's own mapping of the Cybersecurity Framework to SP 800-53
Rev 5, published with SP 800-53 Rev 5 Update 1:
<https://csrc.nist.gov/files/pubs/sp/800/53/r5/upd1/final/docs/csf-pf-to-sp800-53r5-mappings.xlsx> (sheet
*CSF to SP 800-53r5*). It maps CSF **1.1**, which has Identify, Protect, Detect, Respond and Recover but no Govern.
CSF 2.0 created **Govern** from the 1.1 categories ID.BE (Business Environment), ID.GV (Governance), ID.RM (Risk
Management Strategy) and ID.SC (Supply Chain Risk Management), so subcategories in those four count as Govern
(GV) and the other ID categories stay Identify. Where NIST wrote *-1 controls from all security control families*
(ID.GV-1, ID.GV-3) or *all -1 controls* (DE.DP-2), every XX-1 control is meant (AC-1, AT-1 … SR-1). The file maps
base controls only: an enhancement takes its base control's functions. A control can belong to several functions;
a control in no subcategory has none and is left out of the CSF table and chart. csrc.nist.gov serves no CORS
headers, so the mapping ships with HuntVision as data, `assets/nist/csf-to-800-53r5.json` (each subcategory with
its text, its control IDs as NIST wrote them and expanded, the control → functions index, the source URL, the CSF
version and the Govern derivation), built from NIST's workbook by `tools/csf-mapping.py`:

```bash
python3 tools/csf-mapping.py csf-pf-to-sp800-53r5-mappings.xlsx assets/nist/csf-to-800-53r5.json   # needs openpyxl
```

**Empty states.** The file is always written, with a note saying what to pull on the Threat Library page:

- Catalogue not pulled: the assessment sheet has one note row, and the summary says so.
- CTID's NIST mapping not pulled, or no Enterprise ATT&CK part in the profile: every row is Low priority with *—*
  in D and E and a blank Current State, and the summary says why.

NIST SP 800-53, its OSCAL catalogue and the CSF mapping are NIST publications, works of the US government; the
workbook cites them.

## Excel workpaper

**Export workpaper**, in the toolbar beside the threat profile on the Hunt Planning tab, writes the current
profile and posture to an `.xlsx` workbook:

| Sheet | Contents |
|---|---|
| Executive Summary | Overall readiness with the **readiness bar**, readiness per domain, controls in place, how many statuses have changed since export, the top 10 recommended mitigations and detection strategies per domain, coverage by tactic, the profile at a glance, the threat profile, and scope and method notes |
| Matrix (Enterprise) / Matrix (ICS) / Matrix (ATLAS) | Matrix of the profile in that domain's tactic order, shaded by how many selected threats use each technique, with a live coverage column (✓ mitigated + detected, M mitigated only, D detected only, ✕ no coverage) |
| Techniques | Every profile technique: tactics, platforms, who uses it, its mitigations and detection strategies, its NIST 800-53 controls (#), live coverage, procedure examples, and CTID's note where it judged a technique not mappable to 800-53 |
| Mitigations | **Implementation status** drop-down (*In Place* / *Not In Place*), owner, target date and notes; status at export and a live *Changed* flag; priority, adds, weighted score and cumulative coverage at export; live count of unmitigated techniques it addresses |
| Detections | **Deployment status** drop-down (*Deployed* / *Not Deployed*), the same tracking and priority columns, analytics, data components and log sources |
| ICS Assets | Assets targeted by the profile's ICS techniques, with live counts of exposed and fully covered techniques |
| Telemetry | Data components and log sources the detection strategies rely on, with a live count of deployed strategies using each |
| Analytics | One row per analytic log source: what to collect and what to look for, with the strategy's live deployment status |
| Control Map | Each technique-to-control link, with the control's live status and how the mitigation applies |
| NIST 800-53 | One row per NIST SP 800-53 Rev 5 control that CTID maps to a profile technique or to its parent technique (HuntVision's roll-up, marked *via*): the techniques it mitigates (and how many through a parent technique), live counts of the gaps it addresses and of the techniques not fully covered, related ATT&CK mitigations and how many are in place (live), and CTID's comment where it gave one (rare) |
| Known Exploited CVEs | One row per CVE, role and profile technique: the CVE (linked to the NVD), the vulnerability and its type, the technique's role, the technique's live coverage, CTID's note and references |

The drop-downs start at the posture you set in HuntVision. Everything that depends on them is a formula:
technique coverage, the readiness figures and bars, the matrix status column and the columns marked
*(live)*. Changing a status recalculates the workbook; no macros are involved. Columns marked
*(at export)*, including priorities, keep their values from export time; to re-rank, set the same
statuses in HuntVision and export again. Controls with equal priority scores share a priority number and
are listed by reach, documented procedure examples, then ID.

The NIST 800-53 and Known Exploited CVEs sheets inform but don't change readiness; the summary's
*Mappings (CTID)* row names the datasets and versions, and lists technique IDs carried forward or not
current. *Profile at a glance* counts the controls and CVEs and the profile techniques with no 800-53
control. When a mapping is used, the summary also carries source and licence rows for CTID's Mappings
Explorer (Apache 2.0), NIST SP 800-53 and CISA's KEV catalog. Each sheet is always present and says why
when it has no rows (not pulled, no Enterprise or Mobile techniques, nothing mapped).

Workbooks that include ATLAS name each domain by its own title (for example *ATLAS v2026.10*), show
each ATLAS threat's case type and activity purpose, note that ATLAS's detection controls are
mitigations, and carry the ATLAS licence (Apache 2.0) beside the ATT&CK terms of use.

The bars are conditional formatting on cells, so they work in Excel, LibreOffice Calc and Google Sheets.
Every formula also stores its value at export, so file previews that don't recalculate still show the
right figures. Sheets print landscape with page footers. The summary sets its own page breaks so
headings stay with their rows; tables repeat their header row and key columns on every page and leave
long description columns out of the print area; the matrices print on A3, split between tactics when
they are too wide for one page.

The workbook is built in the browser with [ExcelJS](https://github.com/exceljs/exceljs) 4.4.0 (MIT,
`js/vendor/exceljs.min.js`, licence in `js/vendor/exceljs.LICENSE.txt`). It loads only when you first
export. ATLAS YAML is parsed with [js-yaml](https://github.com/nodeca/js-yaml) 4.3.2 (MIT,
`js/vendor/js-yaml.min.js`, licence in `js/vendor/js-yaml.LICENSE.txt`) on the Threat Library page.

## Security Architecture Review

**Security Architecture Review**, left of **NIST Maturity Assessment** and **Export workpaper** in the same toolbar, writes a
review deliverable for the current threat profile and posture to one `.xlsx` file named like the workpaper
(`huntvision-security-architecture-review-<profile>-<date>-<time>.xlsx`). It follows the same rules as
Export workpaper: it is there whenever the profile has results, one export runs at a time (every workbook button
waits, marked `aria-disabled`, while any builds), and progress and the result show in the status line under the
toolbar. It has two sheets.

**Summary** is the workpaper's Executive Summary, written by the workpaper's own code from the same data, so
every figure, word and style matches the Executive Summary the workpaper would give for the same profile and
posture. Its figures are values at export, not formulas (the sheets the workpaper's formulas read are not in
this file); the yellow box under the title says so, and that *(live)* figures and references to other sheets
belong to the workpaper. After *Coverage by tactic* it adds **Mitigation & Detection implementation by
tactic**: the Hunt Planning tab's spider chart for the domain the chart shows (its default is the page's:
Enterprise when it has tactics to chart), as a table (Tactic, Average (1–3) rounded down to one decimal as on
the page, Techniques, Mitigated + detected, Partial, No coverage, and the share of each tactic's techniques
with a mitigation in place and with a detection strategy deployed) and, beside it, a native Excel radar chart
of the averages (rings at 1 no coverage, 2 partial, 3 mitigated + detected) that reads the table, so it stays
editable in Excel and LibreOffice. With fewer than three tactics the table stays and the chart is left out.

**Security Architecture Review** has one row per NIST SP 800-53 Rev 5 control that the workpaper's NIST
800-53 sheet lists for the profile (CTID's mapping, Enterprise ATT&CK only), in the same order:

| Column | Contents |
|---|---|
| A S/N | Row number |
| B Security Control | Control ID and name, e.g. *AC-2 Account Management* |
| C Control Description | The NIST SP 800-53 Rev 5 control text from CTID's descriptions file, pulled with the NIST mapping (or why it is not available) |
| D Relevant Mitigations | The ATT&CK mitigations of the profile that address a technique the control mitigates (the workpaper's related mitigations), one per line as *ID Name*: those in place on the Hunt Planning tab (level Partial or above) first, marked *(in place)*, then those sharing the most of the control's techniques, then in the order of the workpaper's Mitigations sheet (priority at export). Every one is listed |
| E Relevant Detections | The profile's ATT&CK detection strategies for those techniques (as on the workpaper's Detections sheet), one per line as *ID Name*: deployed ones first, marked *(deployed)*, then those covering the most of the control's techniques, then in the order of the workpaper's Detections sheet (priority at export). In ATT&CK v20.1 each detection strategy covers a single technique, so there the workpaper's priority decides the order after the deployed ones. Every one is listed |
| F Relevant CVEs Mitigated | CISA KEV CVEs that CTID's KEV mapping ties to those techniques (any role), newest CVE ID first: up to 10, then *+N more — see the workpaper's Known Exploited CVEs sheet*; *—* when there are none |
| G Control Status | A drop-down: **Implemented** when every mitigation in column D is in place on the Hunt Planning tab (level Partial or above), **Partially Implemented** when some are, **Not Implemented** when none are. A control no mitigation of the profile relates to is *Not Implemented*, column D says why and the status cell carries a note. Conditional formatting colours the three values (green, amber, red), so a reviewer's edit recolours |
| H Current Controls | Blank input cell, to complete |
| I Recommendations | Blank input cell, to complete |

The sheet has the workpaper's header style, frozen header and first two columns, a filter, wrapped text, and
prints A3 landscape one page wide with the header row repeated. Each row is given a height that fits its
tallest cell (set explicitly, because LibreOffice's own fit of these rows comes out short). Excel stops a row at
409 points (about 30 lines): for the broadest controls (SI-4 can relate to 40+ mitigations and 100+ detection
strategies) the cell still holds the full list (formula bar, filter, copy), but the sheet and a print show only
the first lines, which is why in-place mitigations and deployed detections are listed first.

It depends on the Threat Library page's pulls: Enterprise ATT&CK, and the control and vulnerability mappings (CTID) for
NIST SP 800-53 Rev 5 (with its control descriptions) and CISA KEV. Without the NIST mapping, or without an
Enterprise ATT&CK part in the profile, the file is still written and the review sheet says why it is empty and
how to fill it; without KEV, column F says the mapping was not pulled. The review lists only IDs present in
the loaded ATT&CK data and the pulled CTID files.

## Threat Modeling

The **Threat Modeling** tab carries out cyber threat modeling to the *Guide to Cyber Threat Modeling*
of the Cyber Security Agency of Singapore (CSA), Section 3, over an architecture or network diagram. Its
lenses are the Sectorial Threat Profile written on the page, else the threat profile built on the Hunt Planning
tab, and it produces the two deliverables a CSA threat model is judged on. It is a port of the `cyber-threat-modelling` skill's
method (STRIDE-LM gates, severity scoring, ATT&CK attack modelling), driven by HuntVision's own MITRE data.

1. **Threat profile.** The groups, software and campaigns (ATT&CK) and case studies, entities and
   software (ATLAS) picked on the Hunt Planning tab. Their techniques are cited first (◆) wherever they fit; without
   a Sectorial Threat Profile written in step 4, the profile's themes are also the lenses. With neither, a generic
   external attacker is assumed.
   The Hunt Planning tab's platform filter and knowledge-base switches don't apply here: techniques are matched
   to each element's own platforms, and the profile card says so.
2. **Architecture diagram.** Choose a file or drop it on the page. Whatever it is, it is turned into a data-flow
   diagram in CSA notation **in your browser**, and nothing is sent anywhere (see
   [From any diagram to a data-flow diagram](#from-any-diagram-to-a-data-flow-diagram-in-your-browser) below):

   | File | How it is read |
   |---|---|
   | draw.io: `.drawio` or `.xml` (compressed or not), or a draw.io `.png` / `.svg` export, which carries the diagram | A diagram that is already a CSA data-flow diagram (the example, a file this page or the DFD skill wrote, CSA shapes with every connector glued between two elements) is **read as drawn**, as described here; a connector with no arrowhead at either end is read as two-way, its direction assumed. Any other diagram (icons, lines ending on a container or short of a shape, buses, grouping boxes) is **rebuilt by rules**, and the page says why; **Read it as drawn instead** is offered, and **Rebuild it anyway** for one read as drawn. A diagram too large to rebuild in the browser (over 600 shapes or 500 lines) is read as drawn, and the page says so. As drawn: shapes are elements (CSA Figure 3: rectangle = external entity, ellipse = process, double ellipse = cluster of processes, cylinder = data store; for icons and plain boxes the style and the label decide), connectors are data flows, large dashed containers are trust zones. An element's draw.io properties (*Edit Data*) `purpose`, `sensitivity`, `auth`, `trust`, `crown_jewel`, `ai` and `type` are read as its context. A word with a connector attached is an element too, unless it reads as a note (a number, a sentence, 'Note:'); a connector that ends on another connector joins its flow, and one dropped on a zone's title ends on the zone. In a file with several pages, the page with the most data flows is read and the page says which; copy another page into a file of its own to model it. A page that is only a pasted picture is read as a picture. |
   | PowerPoint `.pptx` | Rebuilt by rules from the slide's shapes, connectors and open freeforms (a line drawn as a freeform is a line); with several slides, the one that looks most like a diagram, with a select to read another. A slide that is already a CSA data-flow diagram is read as drawn, as for draw.io: any shape, freeform or text box with a connector attached is an element, except callouts, block arrows and numbered markers; two concentric circles are a cluster; text next to a connector, in a text box or a shape with no fill or outline, is its label. A slide that is only a picture is read as a picture. |
   | Picture: `.png`, `.jpg`, `.gif`, `.webp` | Read in your browser (text with Tesseract.js, boxes, icons, lines and arrowheads with OpenCV.js; nothing is sent anywhere) into a draft data-flow diagram, shown beside the picture with what to check listed under it. Picture reading is **beta**: the draft is approximate, a banner on the comparison says so, and every data flow is listed for you to check. On the project's generated test diagrams about nine components in ten, four data flows in five and seven directions in ten are found (png; jpg and scanned PDF pages a little lower). Public architecture pictures (grid and dark backgrounds, cloud icon sets, hand-drawn-looking sketches, busy slides) are much harder: on ten used while improving the reader it now finds about six components in ten, three data flows in ten and one direction in five (it found four in ten, one in ten and almost none before); on four kept apart, chosen before they were read and read only at the final check, with no change to the reader after (the held-out figure: hand-drawn-looking and excalidraw-style sketches, a small icon picture), about half the components, one data flow in six and almost no directions (png: 47 % of the components, 18 % of the data flows, 4 % of the directions; jpg 49 %, 12 %, 1 %). Six more were meant to be kept apart too, but their readings were looked at while the reader was being tuned, so they are not a clean held-out measure (png 65 %, 17 %, 5 %; jpg 65 %, 27 %, 8 %). Photographed diagrams are unmeasured. The list of what to check does not catch every mistake: on the test diagrams its questions ask about four in five of the wrong readings (png 83 %, jpg 76 %, scanned PDF pages 79 %), on four generated diagrams set apart from tuning fewer (43 % to 71 %; their results were looked at during two rounds of tuning the questions, so this is not a clean held-out figure), and it also asks you to confirm what the picture does not say (lines without arrowheads, the pairs a bus joins). While picture reading is beta, every data flow no other question asks about is listed apart, under "Check every data flow against the picture", and most of those are right and only need a look. Check every component and data flow against the picture, or decompose it by hand, or have Claude read it when the server allows (see below). |
   | PDF `.pdf` | The page that looks most like a diagram (a select lists the others, up to 50 pages). A page drawn with vector shapes is read from its drawing operators and text with pdf.js; a scanned page, or one that is a single embedded picture, is rendered (at most 3 megapixels) and read as a picture (below). An encrypted or broken PDF gets a message, as does a page drawn with so many lines, or so long a line, that drawing it would hold the page for seconds (export that page as a PNG). |
   | `.svg` that draw.io didn't write | Refused: "This SVG isn't from draw.io: export it as PNG or PDF." It is never rasterised. |
   | `.json` | A decomposition saved from this page (restored as saved), or the DFD skill's `model.json` (read as an already translated reading, then checked and written as a draw.io file; with no picture to compare it with). Any other JSON is refused. |

   **PowerPoint icons, flow badges and legends.** On a slide, a group that holds an icon drawn from shapes and lines
   (or a picture) and one caption is read as one component: its name is the caption's first line, the rest of the
   caption its description, its type comes from the icon (a cylinder is a data store, a person glyph an external
   entity) and the words, and the icon's own strokes are never data flows. A group holding several captioned icons
   gives one component each; a connector or a legend sample grouped with its text stays a line and its label; a zone
   drawn as a group with its title stays a zone, its members separate; icons that are not grouped with their caption
   are read as before. A small numbered or lettered circle on a line (a flow badge, "1", "6a", "B"; a name such as
   "R1" or "S3" only when the slide lists that mark) is never a component, and lines that stop at a badge and carry on
   beyond it are one data flow (crossing lines each one, a line fanning out one per branch), unless the badge sits on
   a component's edge, a line end there is attached to another shape, or the two lines both point into it or leave it
   on the same side. A box headed like a legend ("Legend", "Key", "Data Flows", "Trust Boundaries") whose rows are
   samples (a badge, a line, a swatch) and their text, or text rows "3  A → B  what it carries", or an untitled box of
   such rows, is a legend: nothing in it is a component, zone or data flow (a zone listing its components' icons with
   their names is not one). A "Data Flows" row labels the data flow marked 3; its ends must match that flow's
   (abbreviations such as "Edge FW" for "Edge Firewall" are understood), and where they don't you are asked, with
   "The drawing is right" and "The legend is right" (which joins the line as the row says) as answers. Arrowheads
   drawn on the line decide its direction; the row's arrow is used only for a line drawn without any, and the reading
   says so. A zone title's second line, "(Production)", is part of the zone's name and never a component.

   **Load the example** opens `examples/sovereign-ai-architecture.drawio`: the Sovereign AI reference
   architecture (a single picture in its source deck) re-modelled as a CSA data-flow diagram, with each
   element's context filled in. Visio files: open them in draw.io and export as XML.
3. **System decomposition** (CSA §3.2). Check the elements, data flows and trust zones that were read,
   and edit them. Fill in each element's context: what it does, the data it holds, how it authenticates,
   how far it is trusted. This drives the threats and their severity more than anything else. Elements
   are crown jewels and AI elements when their context says so, unless you set them. **Load component
   context** takes a JSON object keyed by element name or id, as the skill's `component_context.json`;
   its values replace what the elements had, and the page says how many it filled in and whose it
   replaced. The decomposition stays in this browser between visits, for the signed-in user only
   (pictures don't), and tabs open on the page share it; **Save the decomposition** downloads it.
   Replacing or clearing it asks first. The last ten removals, and a loaded context file, can be undone,
   latest first, with **Undo** at the foot of the editor or Ctrl+Z (⌘Z on a Mac) outside a text field.

   **The DFD check.** As soon as a decomposition is set (a draw.io, PowerPoint or JSON file, the example,
   Claude's reading of a picture, a picture decomposed by hand, or the decomposition restored from your
   last visit), the page checks it with the method of the `architecture-to-drawio-dfd` skill (its
   `dfd_drawio.py`, ported to `js/tm-dfdcheck.js`). A **DFD check** panel above the editor shows:
   - **The fixes it makes itself.** An element drawn in another trust zone than the one it was given is
     put in the innermost zone its centre is drawn in. One centred exactly on a border of its own zone (a
     firewall drawn on the boundary between two zones, whatever their sizes, or on the edge of a zone
     inside its own) keeps its zone: a redraw moves it inside that zone, and a layout kept as drawn lists
     it as straddling that border.
     When every element and zone has a position, the layout is redrawn in CSA notation: scaled to about
     2,200 px wide from the drawing's own width (a picture Claude read is scaled from the picture's
     width, as the skill does), each element at the standard size for
     its type, centred where the diagram draws it, elements that would overlap moved apart inside their
     zone, and zones enlarged where they no longer fit what they hold. A picture Claude read is always
     redrawn, as the DFD method lays out what it reads, and what is still wrong is listed. Any other
     diagram is redrawn unless the redrawn layout would have more problems with where things are drawn in
     all (elements overlapping, outside or across the border of their trust zone, or inside one they
     aren't in; trust zones overlapping) than the diagram as drawn: then it keeps its own layout, and the
     panel says what the redraw would add and offers **Redraw in CSA notation anyway**. A decomposition
     laid out already (by this page, or a file the skill wrote) isn't scaled again. Every trust zone is
     made at least 20,400 px², as the `cyber-threat-modelling` skill's parser takes a dashed box under
     20,000 px² for an element unless its name has a zone word (a fix of its own when the diagram keeps its
     layout). A ★ after an element's name is read as the crown-jewel mark. **Undo the fixes** puts back
     the zones and the layout as read, small zones included (see the draw.io file below); your other
     edits stay. **Apply the fixes** makes them again.
   - **What is left to look at**, errors first, each with what to do and a button that opens the editor
     at the row concerned: data flows that don't join two elements, elements with no data flow, elements
     outside every trust zone (not external entities, which usually are), trust zones that hold nothing,
     no trust zones at all, elements drawn outside their zone, on a zone's border or overlapping, elements
     with no context, no crown jewel marked, and names missing or used twice. The check never adds a data
     flow, or puts an element in a zone, that the diagram doesn't show. It runs again as you edit, so a
     finding goes as soon as it is fixed, and a screen reader hears how much is left when that changes,
     except when the editor's status line already speaks for the edit (a removal, Undo or Ctrl+Z, a flow
     reversed, a context file loaded, changes made in another tab): then the new count is shown in the
     panel only, and a screen reader hears the count again when it next changes.
     None of these stops the threat model; the line under **Run** says how many are still open. The threat
     model and both deliverables use the decomposition as checked.
   - **A preview of the DFD in CSA notation**, with a picture Claude read shown beside it so the two can
     be compared. An element added by hand, or moved to another zone, has no position from the diagram:
     the preview and the draw.io file put it in a free spot of its zone, and when the zone is full they
     make room in it: everything below that spot (or to its right) moves along and the zones across that
     line grow, so no other element changes zone and no zone comes to overlap another. Where a zone that
     partly overlaps this one would grow along with it, the room is made just before or past that zone
     instead. The drawing may get bigger. An element in no zone (added so, or moved out of its zone) goes
     below the diagram, and so would one in a zone that other zones cover entirely, which leaves no room
     to make. In a decomposition saved with some positions and not others, what is in a zone with no
     position is laid out with that zone.
   - Two downloads that go together:
     - **Download as draw.io (CSA DFD)**, `<system>-dfd.drawio`: the skill's draw.io file, with blue CSA
       shapes, red dashed trust zones and dark-red outer zones, connectors glued to their elements, a ★
       after a crown jewel's name, and each element's type, purpose, sensitivity, authentication, trust,
       crown-jewel and AI flags as its draw.io properties (*Edit Data*). It opens in draw.io. For tools
       that read only the shapes, two style keys are added to the skill's: `shape=csaActor` on external
       entities (draw.io has no shape of that name and draws its plain rectangle) and `double=1` on
       clusters (draw.io ignores it on a double ellipse). An element drawn at 20,000 px² or more (only a
       diagram that keeps its own layout has one: every standard size is smaller) whose name has a zone
       word (network, cloud, internal, tier…) gets draw.io's default fill, as the skill's parser takes a
       large box with no fill and such a name for a trust zone. An element centred exactly on the border
       of a zone it isn't in is written a pixel inside its own zone, so readers that go by the centre put
       it there. An element centred where two zones inside its own zone meet can't be moved out of both:
       the file puts it in one of them.
       For the decomposition as checked, with the check's fixes standing, the `cyber-threat-modelling`
       skill's parser (`parse_drawio.py`) reads from it every element's type (from its shape) and trust
       zone (from where it is drawn), every trust zone, and every data flow's ends and label, as the check
       has them (tested on the example and the test diagrams, and on edits of them); the names of crown
       jewels end in " ★" there. It doesn't read the properties. After **Undo the fixes** the file has the
       diagram's own zones and positions, and that parser reads a dashed zone under 20,000 px² whose name
       has no zone word as an element (what it holds goes in the zone round it, if there is one).
     - **Download component context (JSON)**, `<system>-dfd-context.json`: each element's name, type,
       purpose, sensitivity, authentication and trust (and its crown-jewel and AI flags, when set), keyed
       by its id in the draw.io file, in the form of that skill's `component_context.json`. A field left
       empty isn't written, so the skill uses its own words for it (an attacker "defeating its
       authentication mechanism", "sensitive" data) rather than a blank. Give the skill both files (its
       `--drawio` and `--context`). The skill rates an element a crown jewel by words in its name and
       context (restricted, classified, PII, personal data, payment, card, financial, health, secret,
       credential…), not by the ★ or the crown-jewel flag; the page adds no words to your context, so say
       in an element's sensitivity what makes it a crown jewel.

     A decomposition downloaded as checked and uploaded here again has nothing to fix (rarely, an element
     written a pixel inside its zone comes to touch a neighbour there, and the upload is then redrawn).
     After **Undo the fixes** the file has the diagram's own positions, so an element the panel lists as
     drawn in another zone than its own is read, here and by the skill, in the zone it is drawn in; uploaded
     here again, the file is fixed again, as the diagram was.
4. **Threat model** (CSA §3.3), built in the browser in well under a second:
   - **Sectorial Threat Profile.** Write the threats your sector's threat profile names in the box above
     **Run**, one per line (bullets and numbers are fine): "Ransomware attacks", "State-sponsored espionage
     targeting customer data", "Supply chain compromises". It is kept in this browser for the signed-in
     user, whatever diagram is loaded. Each line is a lens, STP-1, STP-2… in the order written, chosen as
     the `cyber-threat-modelling` skill chooses it (`stride_lm.py`): ransomware or extortion, state-sponsored
     espionage or exfiltration, supply chain or vendor, shared infrastructure or tenant, insider; a line that
     names none of these gets the default lens (an opportunistic external attacker). The lens sets the
     threat actor, the categories it emphasises, the techniques it adds and how the attack ends; the page
     shows under the box which lens each line selects. A threat profile built on the Hunt Planning tab
     then supplies preferred techniques (◆ first) and its actors' names where a row cites their techniques;
     it never removes a row. Without a written STP, the profile's ATT&CK techniques are grouped into themes
     (edge exploitation, network-device compromise, virtualisation, credential abuse, cloud, implants,
     anti-forensics, host compromise, lateral movement, data theft, disruption, supply chain, covert C2),
     each theme the profile uses is a lens with MITRE's procedure examples as its evidence, and crown-jewel
     theft is added, marked *extrapolated*, when the profile records none. With neither, the skill's
     default lens is the only one, and the page says that writing an STP gives better results.
   - **STRIDE-LM walk.** Every element is walked against all seven categories through the skill's two
     gates: the structural one (STRIDE-per-element: an external entity can only be spoofed or fail to
     be held to account; a data store can't be spoofed or elevate privilege) and the contextual one
     (its context, its place in the flow graph, the lens). Every threat that passes the gates is raised,
     one row per lens per element and category, as the skill writes its register. **Shorter register**
     (off by default, remembered for you) keeps the earlier behaviour: the best lens for each category and
     at most two to five threats per element (two for an external entity, five for an exposed crown
     jewel). Every applicable category that isn't raised is listed on the STRIDE-LM coverage tab and in
     the register's coverage sheet with why: the contextual gate, no lens covering it, no technique for
     it, or the shorter register; the run's summary says how many threats the shorter register left out.
   - **ATT&CK.** Each event cites up to five techniques: the profile's own first (◆), suited to the element
     (network devices, ESXi, containers, cloud…), then the lens's and the generic STRIDE-LM ones in the
     skill's order. HuntVision leaves out what doesn't suit the element where the skill doesn't: T1190
     and T1133 only on an element that faces outside, techniques for platforms the element doesn't run,
     host techniques on a data store's tampering and repudiation, phishing on servers. Mitigations (M-IDs)
     and detection strategies with their data sources come from the same local MITRE data, so every ID is
     one MITRE publishes.
   - **Severity** is the skill's score: what the category costs if it lands, what is at stake (crown
     jewel +3, sensitive data +1), exposure (+1), the lens emphasising the category (+1), and for lateral
     movement, a flow out of the element's zone (+1). High from 6, Medium from 4. It is a triage aid, not
     a risk rating. Whether MITRE attributes a cited technique to the threat profile doesn't change it:
     that is the *profile match*, shown apart (◆ on each technique, and "Profile match: n of m" beside
     the severity and on the last line of the register's Techniques cell). AI rows score the same way,
     their MAESTRO layer emphasising the category. A crown jewel with no High threat event is flagged in
     the run's warnings and in the register's About sheet: the context may understate what it holds.
   - **Attack sequences** (the CSA Table of Attack) run from the **exposure points** to the **crown
     jewels**, over the one attack surface the Cyber Simulation also reads (`js/attack-surface.js`):
     - *Exposure points (origin → entry zone)*: every external user group, partner, supplier, vendor,
       cloud or AI service, other system, carrier network, OT source and management path drawn in the
       decomposition is its own origin (an internal privileged group counts as a management path), as is
       anything drawn in an outside zone that sends into the system (the Internet drawn as a cluster).
       **Each origin with each zone it enters is one exposure point**: "Internet (External Boundary) →
       External DMZ (DC1)" and "… → External DMZ (DC2)" are two; an origin sending to two elements of one
       zone is one. A party that reaches the system **only through a carrier network** (HCloud → MPLS) has
       one point "via" it ("HCloud1 → via MPLS"), not one per router. An exposed element (DMZ / perimeter /
       Internet-facing) that **nothing drawn feeds** — no origin and no element as trusted or less trusted
       sends to it — is an entry of an implied, "not drawn" origin for its zone. A user group drawn in an
       internal zone is an *internal user group*, not an internet one. Internet and public-user points are
       **primary**, every other kind **secondary**. Exposure points are numbered X1… in a fixed (English)
       collation (kind — a carrier network last, after the parties that reach the system through it — then
       origin, entry zone, ids), whatever the browser.
     - *The origin is the first step* whenever it carries its own Spoofing threat (an entity, or the
       Internet drawn as an element): every sequence starts at the outermost party on its path, never at
       an interior device. The Internet drawn as the origin (not a user group) cites a network technique
       first (a proxy, then a trusted relationship) with its own weakness ("public network — the actor's
       traffic is indistinguishable from ordinary Internet sources"); a cloud environment named as one
       ("HCloud1") or whose trust says so is a cloud service (a trusted relationship).
     - *Zones*: a zone named for a network or security **device** (firewall, router, switch, gateway,
       proxy, WAF, load balancer, IPS / IDS, VPN concentrator) is part of the system — never outside, never
       an origin: perimeter when its label also names the internet / external / edge / perimeter / DMZ
       ("Internet Firewall (DC1)"), else internal ("Tier 1 Firewall"). "DMZ", "perimeter" and "edge" win
       over "external" / "internet" ("External DMZ" is a DMZ). A third party's zone stays outside even when
       it names the party's device ("Partner Gateway", "Supplier API Gateway"). A zone named for a carrier
       ("MPLS", "WAN") is the carrier's only when what is drawn in it is the carrier itself (an element
       named for the network, a cloud or a link — "MPLS Cloud"); a zone holding the system's own devices,
       servers or crown jewels ("WAN" holding the edge routers) or naming the system's own sites
       ("Corporate WAN", "Campus Backbone", "Branch Offices (SD-WAN)") is part of the system. An element
       whose own label names a device is never the carrier.
     - *Carrier / transit networks* (MPLS, WAN, SD-WAN, carrier, leased line, VPN / IPsec tunnel,
       interconnect, backbone, metro-ethernet, dark fibre, DCI, ExpressRoute / Direct Connect / private
       link — never the Internet itself, a user group, partner, vendor, cloud service or management party;
       carrier words in a name win over "cloud", "provider" and "public" — "MPLS Cloud", "WAN Provider",
       "MPLS (public carrier)", "VPN over the Internet" are carriers — but not over a product or service
       named with them: "Shipping Carrier API", "WAN Optimiser", "Remote Access VPN" are not. When the
       carrier word is only in a bracket, a dash tail or a "via" clause, the label's head noun — its last
       noun — decides: a link ("Inter-DC link (DCI)", "DR Backhaul", "DC to DR (DCI)", "Store to DC
       (SD-WAN)"), a network or its operator ("Network Cloud (MPLS)", "Telecom Operator (MPLS)") or a
       provider's bare name ("Singtel (MPLS)") is the carrier; a party, provider, site, people, a cloud
       service, a device or a server reached over it ("Payroll Provider (via VPN)", "Secondary DC (DCI)",
       "AWS Cloud (Direct Connect)", "Jump host (VPN)") is that thing. To change how a label is read, name
       the carrier in the head ("MPLS – Singtel") or the party ("Singtel Provider (MPLS)"))
       drawn as an entity or in an outside zone: an origin (an attacker inside the carrier), **and** a step
       a path may cross between sites — into it from a system element by the usual rule, out of it along
       its flow on its Spoofing, never the objective and never twice on one path. An origin whose only
       flows go to a carrier network enters through it (one exposure point "via" the carrier). The
       crossing is flagged "crosses an external carrier network — an assumption", carries no KEV
       examples, and makes the sequence *possible*. The step after the carrier cites the way in from it —
       network boundary bridging, a trusted relationship, remote access or valid accounts first (its weakness:
       the carrier trusted into the site); on a path that got in earlier it is a move on, not a second entry.
       A party entering through a carrier is titled by its own way in (its origin technique).
     - *Crown jewels*: the elements marked so, else those whose purpose or sensitivity names a crown-jewel
       word (the reason is shown).
     - *Valid moves*: a step moves only where a data flow joins the two elements **and** the element left
       carries the STRIDE-LM threat that enables the move: Spoofing to leave an external party, Lateral
       Movement along a flow (else Information Disclosure), and only Information Disclosure against a
       one-way flow (credentials or knowledge that open the next element), flagged as an assumption.
     - *The path*: the fewest steps, then the fewest hops against the data flow, then the element IDs
       (the rule the Cyber Simulation's route also follows).
     - *The selection* (the skill: "a small set of sequences that together cover every exposure point and
       every crown jewel"), at most 12, in this order: (1) each primary point to its most sensitive
       reachable crown jewel; (2) secondary points grouped by **convergence** — a point whose path, from its
       entry or from a carrier network on it onward, is identical to an earlier group's sequence joins that
       group and is listed "covered — same path as sequence N from MPLS onward"; one sequence per group (its
       first point); (3) each primary point to every **other** crown jewel it reaches — except a path that
       runs against the data flow when step (4) has a shorter or less assumed path to that crown jewel (the
       10-step Internet path to Government Data with 4 against-flow hops gives way to the 2-step OT / IoT
       one); (4) one more for each crown jewel no sequence ends at yet. A path identical from its entry onward to one already
       chosen is never repeated (two user groups entering the same gateway: the second is "same path as
       sequences 1, 2 from Edge Security onward"). When the cap binds, room is kept for every reachable
       crown jewel. Every exposure point or crown jewel left out is listed with why (no valid move leaves
       it, no crown jewel is reachable, not without crossing the same carrier network again (only when a
       crown jewel does lie beyond that second crossing), over the
       cap…). The list reads primary points first (each one's best crown jewel, then its others), then the
       secondary groups, then the crown-jewel pass. For a diagram read from a file, once the model has been run,
       step 3's reach check lists every (entry point, crown jewel) pair reachable over the data flows that the run
       does not show as an attack sequence, each with its shortest path over the data flows, and the summary
       carries them too.
     - *Not emulated* (analyst judgement, as in a hand-run threat model): pass-through hops through devices
       before the first exploited one ("transit — permitted traffic" rows for routers or switches), a
       credential detour through a member server, and data-in-transit objectives (replication sniffed on a
       WAN router). Every step here is a compromised step except the origin and a carrier network crossed.
     - *Each step* names its element, STRIDE-LM category, technique (the way in at the entry, the move
       to the next element in between, the goal at the crown jewel: data theft, tampering or disruption),
       a weakness class in words only (no exploit detail), and the register row (S/n) it rests on. Among
       the threat events of the step's category at the element, the step cites observed tradecraft first —
       a technique MITRE records for the profile's actors (in the role's own order at the entry and origin)
       — and the most severe event's lead technique only when none is.
     - *KEV examples*: up to three CVEs a step from the CISA Known Exploited Vulnerabilities catalogue that
       CTID maps to **that step's technique**, newest first — those matching the element's product class
       first, else technique-only ones labelled *not product-specific*; never a CVE mapped to another
       technique, none for an external party. They are catalogue examples, not checked against your
       asset. They need the CISA KEV mapping pulled on the Threat Library page (read with the Cyber Simulation's own
       loader, so both tabs cite the same CVEs); without it the steps carry none and the tab says so.
     - *Possible / probable*: probable when every step's technique is one MITRE records for the profile's
       actors (◆), no hop runs against the data flow, no hop follows a data flow whose direction wasn't
       drawn and no step crosses a carrier network; otherwise possible, naming the extrapolated, against-flow,
       assumed-direction ("step 3 (A → B) follows a data flow whose direction wasn't drawn") and
       carrier-crossing steps (the skill: a hop that rests on an assumption about the system makes a path
       possible). A data flow's direction is assumed when its line was drawn without arrowheads and read as
       two-way; once you confirm it (step 3), the sequences over it are rated as usual. The paths don't change,
       only the ratings, and a diagram drawn with arrowheads (the example) is rated as before.
     - *Convergence points (chokepoints)*: elements two or more sequences pass through — a control there
       could disrupt each of them (an assumed path, not an assessed control).

     The Attack sequences tab lists the exposure points and crown jewels, each with its sequences or why
     none, the convergence points, and per sequence its origin, crown jewel, likelihood and a step table
     (element · STRIDE-LM · technique · weakness · KEV examples · S/n). Sequences are reasoned, assumed
     paths for analyst review, not proof that a path is exploitable; nothing is executed. The AI
     (MAESTRO / ATLAS) attack sequences still follow fixed AI templates and are not yet drawn from the
     exposure points to the crown jewels (a known limit). After Claude's review drops rows, the attack
     surface is rebuilt and an exposure point that lost its sequence gets a new one; a kept sequence whose
     path or step technique the rebuilt surface no longer gives (e.g. a re-rated row) is drawn again from
     it, so the Cyber Simulation's route under None still equals it.
   - **AI elements** (models, training, inference, feature and vector stores, agents, MLOps) also get the
     AI pass: MAESTRO layers L1–L7 and AI threat events with MITRE ATLAS techniques, mitigations and case
     studies, numbered after the ATT&CK locations, with AI attack sequences. It needs ATLAS pulled on the
     Threat Library page.
5. **Deliverables**, both from the same run, so they can't disagree:
   - **Threat register**, `Cyber_Threat_Modelling_Register.xlsx`: *Threat Register* (one row per threat
     event: S/n coloured by severity, threat (STP), techniques, STRIDE-LM category, threat actor,
     sequence of attack, threat event, component with its DFD number and zone, mitigations, detections;
     the AI rows after a separator), *Table of Attack (CSA)* (S/N, point of entry (origin), threat actor,
     sequence of attack (DFD #), steps (element, STRIDE-LM, technique, weakness, related S/n), crown jewel
     reached, possible / probable, KEV CVE examples, threat event, examples; under it the exposure points
     and crown jewels with their sequences or why none, and the convergence points), *AI Table of Attack (MAESTRO)*, *STRIDE-LM
     Coverage*, *Threat Profile*, *AI Threat Profile (MAESTRO)*, *MAESTRO Coverage* and *About*
     (method, scope, verification, how to read severity, assumptions and limits, sources). No merged
     cells, so it filters and sorts.
   - **Data-flow diagram with threats**, `Dataflow_Diagram_with_Threats.pptx`, in the CSA design: external
     entities as rectangles, processes as circles, clusters as double circles, data stores as cylinders,
     data flows as arrows with their labels, trust boundaries as red dashed lines, crown jewels with a
     yellow star, and each threat-event location as a red octagon with its DFD number. Figure 1 is the
     whole DFD; then one slide per attack sequence, with the path highlighted and the rest faded, naming
     its crown jewel, possible / probable, the technique at each step and the chokepoints on the path; then
     the AI threats and the AI attack sequences. When the diagram had positions (draw.io, PowerPoint, or
     a picture read by Claude), the DFD keeps its layout, as the DFD check left it; otherwise it is laid
     out in rows of zones.

   The workbook is built with ExcelJS (above) and the deck with
   [PptxGenJS](https://github.com/gitbrent/PptxGenJS) 4.0.1 (MIT, `js/vendor/pptxgen.bundle.js`, which
   includes JSZip; licences in `js/vendor/pptxgen.LICENSE.txt`). Both load only when first needed.

   The last run's results, Claude's text and review decisions included, are kept in this browser for
   the signed-in user (IndexedDB) and come back on the next visit, marked out of date if the decomposition, the profile or
   the MITRE data has changed since. Replacing or clearing the decomposition drops them.

The register and diagram are a rigorous first pass for an analyst, not a finished assessment: scope
(CSA §3.1), existing controls and full attack scenarios remain the analyst's.

### From any diagram to a data-flow diagram (in your browser)

Everything here runs in your browser. Nothing is sent anywhere, and it works with no Internet access: the
HuntVision server is still needed, as it serves the page and the libraries the reading uses. Only the optional
Claude reading of a picture sends anything, and only when you ask for it ([Claude (optional)](#claude-optional)).

1. **The page or slide.** A PDF, a PowerPoint deck or a draw.io file with several pages is scored page by page, and
   the one that looks most like a diagram is read; a select names the others.
2. **What is drawn** is read into shapes, lines and texts: draw.io cells, PowerPoint shapes, a PDF page's drawing
   operators and text (pdf.js), or, for a picture or a scanned page, the text by OCR (Tesseract.js) and the boxes,
   containers, icons, lines and arrowheads by image processing (OpenCV.js), in background workers so the page stays
   responsive. A file already in CSA notation is read as drawn (see the table above).
3. **Rebuilt by rules** into the DFD skill's data-flow diagram: components and their types (CSA shapes, icons, the
   words in a label), trust zones and the boxes that only group things (left out), lines joined to the components
   they touch, a bus expanded into a flow per pair, a line ending on a zone (or glued to it) joined to its most
   plausible member and asked, a line that stops short of a component joined to the one it points at and asked,
   unnamed components named, context hints filled in only where the file is empty and marked "(assumed …)". A type, crown-jewel flag, context
   value or `direction="assumed"` the file itself states always wins. Every such decision is kept with its reason.
4. **The DFD check** (step 3 above) fixes what it can and lists the rest.
5. **The reading is checked against what was drawn**: everything read is used or explained; for a picture, ink no
   item explains is marked (magenta), and captions without an icon, loose line ends and unused arrowheads are
   counted. The original (the picture, the PDF page as rendered, or a wireframe of what was read from the file) is
   shown beside the result, open, with numbered markers.
6. **Written as a draw.io file and read back**: the model the threat model uses is the one read back from the file
   you download (written again whenever you change the decomposition, before **Run** or a download).
7. **The deliverables** (below).

**Check the reading** lists what the rules weren't sure of, numbered by position, in groups: *Changes the threat
model* (a type, the ends or direction of a flow, a zone or just a grouping, a crown jewel); for a picture, while
picture reading is beta, *Check every data flow against the picture (beta)*; *Fill in* (names and context values left
empty or assumed, one row per element); and *Spelling (OCR)*. Each row has quick actions (A → B / B → A / Both ways,
the type, "Join to…", Trust zone / Just a grouping, **Looks right**, **Show**, which highlights it on both figures).
A change to ends or zones rebuilds the diagram, keeping every edit you made to a component or flow that came from
the diagram, as one step you can undo; re-uploading the same file puts your answers back. Some rows answer many
questions in one click: "Lines without arrowheads are two-way network links", "Every pair a bus joins exchanges
data", "They are processes", "These data flows match the picture"; each holds its questions in a closed list, to
answer one by one instead.

**Directions nobody drew.** A line without arrowheads is read as a two-way flow, as the skill does, and its direction
is marked as assumed. Until you confirm it (one flow at a time, or every such line at once with "Lines without
arrowheads are two-way network links"), every attack sequence that follows it is rated **Possible**, saying that the
direction of this data flow wasn't drawn; the line under **Run** says how many flows have no drawn direction. Confirming
changes no path, only the ratings. The draw.io file marks such flows `direction="assumed"`.

**Crown jewels are confirmed before Run.** For a rebuilt diagram, **Run** waits until at least one crown jewel is
confirmed, as the attack sequences end at crown jewels: a ★ or crown-jewel words in the diagram mark one (ticked); the
strongest proposals (at most two pre-ticked, with their reasons: a data store holding personal or payment data, a
system of record, a safety or control system…) can be confirmed in one click from the line under **Run**; the others
are set to No. A diagram read as drawn is not gated, as before.

**Can an attacker reach the crown jewels?** Over the data flows alone, as the attack surface rules see them: which
crown jewels no entry point reaches and why, entry points that lead nowhere, and, once the model has been run, every
(entry point, crown jewel) pair that the run does not show as an attack sequence of its own, each with its shortest
path (also in the summary). Which pairs are shown is the threat model's own choice, made from its threat events, so
the list is taken from the run (before a run it only counts the reachable pairs, and after an edit it waits for the
next run). The threat model shows up to 12 attack sequences, from the entry points to every crown jewel they reach,
not one for every pair, so a pair can be left out below the cap too. The register still lists every threat event.

**Deliverables:** **Download as draw.io (CSA DFD)** (every flow glued, its arrows written at both ends; it opens in
draw.io), **Download preview (.png)** (the original above the DFD with its legend, in paper colours),
**Download model.json** (the DFD skill's editable source, in the original's coordinates when unedited), **Copy
summary** (counts, crown jewels, assumptions, what is left to check, and the pairs not shown as sequences), and the
component context. The `cyber-threat-modelling` skill's `parse_drawio.py` reads the draw.io file's components, trust
zones and data flows, but it ignores two-way arrows: it reads every flow one way, from its source to its target, so
a two-way flow keeps only its first direction there.

**How well it reads** (the project's ten generated test diagrams, each in every form, scored against hand-made truth
with `corpus/score.js` on the model read back from the draw.io file; components / types / zone of each component /
trust zones / data flows / directions / marked crown jewels; the lowest diagram in brackets):

| Input | Components | Types | In zone | Zones | Flows | Directions | Crown jewels |
|---|---|---|---|---|---|---|---|
| draw.io, draw.io `.svg` | 1.00 | 1.00 | 1.00 | 1.00 | .99 (.94) | .99 (.94) | 1.00 |
| PowerPoint (shapes) | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| PDF (vector) | .99 (.96) | .99 (.96) | .98 (.83) | .98 (.83) | .94 (.86) | .93 (.86) | 1.00 |
| the skill's `model.json` | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| picture `.png` (and a picture-only slide), beta | .92 (.84) | .88 (.69) | .90 (.65) | .94 (.75) | .80 (.55) | .72 (.52) | 1.00 |
| picture `.jpg`, beta | .91 (.83) | .89 (.71) | .87 (.65) | .92 (.75) | .75 (.49) | .67 (.49) | 1.00 |
| scanned PDF page, beta | .90 (.74) | .87 (.70) | .85 (.69) | .93 (.75) | .74 (.45) | .67 (.45) | 1.00 |

**Pictures are beta.** The test diagrams are drawn by one generator, and the reader was tuned on them. On four more
generated diagrams set apart from tuning (their per-diagram results were looked at during two rounds of tuning, before
rule changes, so they are not a clean held-out measure): png .89 / .78 / .82 / .92 / .65 / .54 (directions just under the .55 that
would ship pictures as normal). On public architecture pictures it is far weaker: on ten used while improving it
(png) components .62, types .53, in zone .48, flows .30, directions .21; on four kept apart and read only at the final
check (twice with the final reader, with no change to it in between, and once with the earlier reader for the before
figure), components .47, flows .18, directions .04 (jpg .49, .12, .01). Picture reading ships as normal only when such
held-out public pictures reach components .70, flows .60 and directions .55, so it is **beta**: a banner says the
draft is approximate, and every data flow is listed to check against the picture. What it reads worst: icon-only
diagrams, grid or dark backgrounds, busy slides with screenshots, hand-drawn-looking sketches, curved connectors,
labels covering a line, thin or open arrowheads, and directions in general; diagrams drawn by hand on paper, and
photographs of diagrams, are unmeasured. That is why the draft is always shown beside the picture with what to check.
Read lines can also decide whether a crown jewel is reached at all: on two of the ten test pictures (png) the threat
model built from the draft has no attack sequence to a crown jewel that the diagram's own threat model reaches. In the
Google Cloud ML platform, the two outside sources whose data reaches the raw data lake (the card transactions feed,
through Pub/Sub and Dataflow, and a third-party data provider, directly) are drawn as building icons outside the
cloud; the reader did not find them, so their lines were lost with them (the API gateway too), and no entry point left
in the draft reaches the lake. In the OT network, the safety
instrumented system joins the network only by a long dashed diagonal line from the engineering workstation, which the
reader did not find. Before **Run**, check that every entry point, and every line to a crown jewel, is in the draft. On the test diagrams the
reading's own questions ask about four in five of its remaining mistakes (png 83 %, jpg 76 %, scanned PDF 79 %), at
least one question in three pointing at a real mistake; they also ask you to confirm what the picture doesn't say
(lines without arrowheads, the pairs a bus joins), counted apart.

**Speed and size** (measured in headless Chromium, 4 vCPU, the server on the same machine): a draw.io or PowerPoint
diagram of up to 60 components takes well under a second and fetches nothing more. A vector PDF page loads pdf.js
(about 1.75 MB, more only when the PDF needs its fonts or image decoders). The **first picture** loads the reader:
about 16.9 MB (Tesseract.js and its English model, OpenCV.js), about 14 s at 10 Mbit/s or 70 s at 2 Mbit/s, then cached
by the browser for good (a new version comes in a new folder); a 3-megapixel picture then reads in about 4.5 s (about
8 s in a browser without WebAssembly SIMD), a scanned PDF page in about 4.7 s. Pictures over 40 megapixels are
refused before they are decoded, and larger ones are read at 3 megapixels.

The libraries, all Apache-2.0, served by HuntVision from `js/vendor/` and fetched only when needed:
[Tesseract.js](https://github.com/naptha/tesseract.js) 7.0.0 with tesseract.js-core 7.0.0 and the English
`best_int` model (`js/vendor/tesseract-7.0.0/`, 9.1 MB; licences and notices there), loaded with the first picture;
[OpenCV.js](https://opencv.org) 4.12.0 (`js/vendor/opencv-4.12.0/`, 10.9 MB), loaded with the first picture;
[pdf.js](https://github.com/mozilla/pdf.js) 6.5.438 (`js/vendor/pdfjs-6.5.438/`, 3.5 MB with its standard fonts,
colour profiles and image decoders, licences there), loaded with the first PDF.

### Claude (optional)

If the server's operator sets `ANTHROPIC_API_KEY` and installs the Anthropic Python SDK
(`pip install -U "anthropic>=0.108"`, Python 3.10 or later), the tab can also:

- **Read the picture with Claude:** an optional upgrade, for pictures only (an image, a scanned PDF page,
  a slide that is only a picture), beside the draft your browser made of it. The browser always reads the
  picture first, and nothing is sent; only when you press **Draft not good enough? Read the picture with
  Claude** (in the head of the comparison, never the default) is the picture sent to Anthropic's API,
  after a one-time question in each browser ("Don't ask again in this browser"). For a scanned PDF it is
  the page as rendered. Claude reads it the way the DFD method reads a picture by eye, in up to three
  passes, each a Claude job of its own (with its progress and **Cancel**), counted as one job of the day (the
  server runs a check pass only within the hour after its first pass, for the same user, with the same picture
  and parts: it compares a digest of them):
  1. **Read:** the whole picture with a magenta coordinate grid labelled in the picture's own pixels
     (every 100 px, or 200 px on a picture over 2,500 px; where a very long picture is shown so small that
     the labels would run into each other, only every 2nd, 5th, 10th, … line is labelled), and the picture cut into overlapping parts
     (about 3 × 2 for a landscape picture up to about 2,000 px wide, whatever its size, 2 × 3 for a portrait
     one, more for a larger one, at most 12; 60 px overlap), each enlarged to about 2,000 px on its long edge
     (2 times for a picture up to 1,000 px, at most 3 times; never made smaller unless it is over the size
     Claude takes) with the same grid, so
     small labels, arrowheads and number markers are legible. Claude is asked to read every part before
     writing anything, to give every position in the picture's pixels, and to end with "(assumed)" any
     name it gives an unlabelled icon, any flow label not written in the picture and any context the
     picture doesn't state.
  2. **Check:** your browser checks the reading (the DFD check, without fixing anything, and the counts
     zone by zone) and draws it over the gridded picture: zones in red, elements in blue, data flows as
     green arrows (arrowheads drawn over every label, so the direction always shows), each with its id.
     Claude is then sent the picture and its parts again (with the same instructions as the first pass, so
     Anthropic's prompt caching can reuse them rather than charge for them in full), that drawing,
     its own reading and the check's findings (as data: what the reading holds, without the editor's advice
     on filling in context or labels), compares them zone by zone and returns its whole reading corrected,
     with what it changed and why. A data flow it leaves as it was keeps its id, so the ids in what it
     changed name the flows in the reading kept.
  3. **Check again,** only when the check changed the reading (its zones, elements or data flows) and the
     DFD check still finds errors.

  Your browser draws these images in a background worker where it can, so even a very large picture
  doesn't make the page stop responding. The reading with the fewest errors is kept (normally the last). If a check pass is cancelled or fails,
  the reading before it is kept and the page says so; if you leave the page during a pass, coming back
  picks that pass up (the picture isn't kept, so no later pass runs). Claude's reading then goes through
  the same steps as the draft: the DFD check,
  the draw.io file written and read back, crown jewels to confirm, and a list of what to check that also
  names each component and data flow Claude found and the draft didn't, or the other way round, the
  names (of components and trust zones), flow labels and context Claude assumed, each change it made when it checked its reading, and its
  notes. Positions are in the picture's own pixels (model.json is in them). **Back to the in-browser draft** puts the draft back, with any changes you had made to it,
  as one step you can undo; it is kept until you leave the page. Claude is asked to follow the DFD method's rules for reading
  a picture (this has been tested against a mock of the API only): trust zones are the containers that
  mark a change in trust (a network segment, a DMZ, a cloud account, a third party's area, a national or
  sovereign boundary…), not those that only group things; external entities include external SaaS and
  the Internet; an element's box is its icon or shape (not icon and caption) and its centre decides its
  zone; a caption's second line goes in purpose; an inference is allowed only when marked "(assumed)"; a
  bus or fan-out line becomes one flow per pair it joins (beyond about 12, one to the nearest
  representative element, said in the notes); flows join elements, never zones; and likely crown jewels
  are proposed in its notes for you to confirm. The DFD check (step 3) then redraws the reading.
  **Accuracy:** with this method (grid, enlarged parts, a check pass), two separate Claude readings of a
  difficult real network diagram, made outside the app, agreed with each other on every component and on
  about nine data flows in ten. The button's own accuracy has **not been measured in this build**: it was
  tested against a mock of Anthropic's API only, with no key. Check its reading as you would the draft's.
- **Have Claude write the threat events in more detail:** rewrite each event's title, sequence of
  attack and description, and each attack sequence's narrative, for this system and this threat actor.
- **Have Claude review the threat model:** after the run (and after the detail, if that is ticked too),
  Claude reviews the whole draft as an analyst would before delivery, following the cyber-threat-modelling
  skill's checklist: does each threat event describe something that could happen to *this* system, do the
  crown jewels carry the High ratings, is any omission hard to defend, and do the techniques fit the event
  and not only its STRIDE-LM category. It sees the system's name, the Sectorial Threat Profile, every
  element with its context, zone and crown-jewel flag, the flows, every row (element, category, lens,
  severity, techniques, text), the categories left out at each element with why, and a catalogue of the
  techniques it may propose, built in the browser from the local MITRE data (those the rows cite, the
  STRIDE-LM candidates, the profile's, ATT&CK techniques whose tactics and platforms suit the elements, and
  ATLAS's when there are AI elements). A large register goes in parts of about 60 rows, an element's rows
  always together, each part with the whole model. It returns proposals, each with a reason: add a threat
  event (element, category, lens, severity, text and techniques), drop one, change a severity, or replace
  a row's techniques; and notes, such as context that looks understated.

  Nothing it proposes changes the register until you accept it. The proposals are listed above the
  results, to accept or reject one by one or all at once, and the downloads wait until each is decided.
  What you accept goes through the engine: technique IDs are checked again against the local MITRE data
  and the catalogue (any other ID, invented or real, is dropped and never shown; a proposal left without a
  technique is set aside), technique names, mitigations and detections are looked up locally, a severity
  is only ever High, Medium or Low, rows and DFD numbers are numbered again, and an attack sequence that
  loses a step's threat event (or a valid move) is drawn again from its exposure point over the rebuilt
  attack surface, or left out when none can be (a warning says so). A rejected proposal
  changes nothing. On screen, rows Claude's review added, re-rated or re-mapped are marked; the register's
  *About* sheet has a *Claude's review* section listing what was proposed, accepted and rejected, the rows
  added, dropped (with their draft S/n) and changed, each with Claude's reason, and the notes you kept.
  Your decisions are kept with the last run in this browser.

Technique IDs, mitigations, detections and severities never come from Claude. A rewritten field is
dropped, and the engine's own text kept, if it names an ATT&CK or ATLAS ID (technique, mitigation, group,
software, campaign, case study) or a CVE that its event doesn't carry, or holds a link or an e-mail
address.

The detail and review boxes start unticked; the browser remembers each user's own choice. Events and attack
sequences Claude rewrote are marked *by Claude*, or *partly by Claude* where some of its text was refused,
and the register's *About* sheet lists the rows holding Claude's text: review its wording before relying
on it. An answer that isn't the shape asked for (a field of the wrong kind, a coordinate out of range)
isn't used, and the page says so.

**What is sent:** only when a signed-in user presses **Draft not good enough? Read the picture with
Claude** (or **Read the picture with Claude** when the browser couldn't read the picture), or runs the
threat model with the detail or the review box ticked: the picture (with the grid drawn on it, enlarged parts
of it and, for a check pass, Claude's own reading drawn over it, that reading and the check's findings; never
the file's name), or the decomposition (element names and context) and the draft register text, and for a review also the flows, the Sectorial Threat Profile, the
categories left out and the technique catalogue, go to Anthropic's API. Diagram and STP text is sent as
data, not instructions, and only answers for the events, rows and elements that were sent are kept (the
server also drops any technique ID outside the catalogue before the page sees it). Characters a reader can't see (zero-width and bidi
controls, tag characters, variation selectors) are left out of what is sent, and the log says how many.
A picture is redrawn before it is sent (any picture your browser reads, up to 40 megapixels; PNG, or JPEG if large; each image at most 2576 px on the long edge
and 3.75 megapixels, a pass's images at most about 15 MB together), so the file's own metadata isn't sent. Without the key or the SDK nothing is sent anywhere
and the controls don't appear; an SDK that fails to load, or is older than 0.108, leaves Claude off,
and the server says why when it starts.

The server uses `claude-opus-5-5` (set `THREATSIM_CLAUDE_MODEL` for another; the `THREATSIM_` variables
keep their earlier name), with adaptive thinking and structured JSON output, and opts into Anthropic's
server-side fallback, so a request a safety classifier declines is retried on the model Anthropic
recommends for it (`THREATSIM_CLAUDE_FALLBACK=off` stops this,
for an account or API gateway that refuses it; the start-up line says whether it is on). Calls run as
background jobs that the page checks every few seconds, so a proxy's read timeout doesn't cut them off:
one at a time per user (a second request waits for the first and offers to cancel it), three started at
a time per server (at most 8 more may be uploading), and at most 100 started per user in 24 hours (set
`THREATSIM_CLAUDE_JOBS_PER_DAY`; `0` for no limit). A picture may take as long as it needs to upload on
a slow line while it keeps coming: after 15 seconds it must average 8 KB/s (a picture larger than 6 MB,
fast enough to arrive within about 13 minutes), and 30 seconds without data ends it. While a job runs the page shows its progress and a **Cancel** button. A job stops after 15
minutes and keeps what it has done. Leaving the page (closing it, reloading, or going to another tab of
the app) stops it too, and so does signing out, or a password change that ends the session that started
it; coming back in the same browser tab, the page picks up what the job did and says what stopped it. A
result waits on the server for 15 minutes, or until the page has used it. One enrichment holds at most
400 threat events and 50 attack sequences: the page sends the first ones and the rest keep the engine's
text. One review holds at most 1,000 rows, 200 elements, 600 flows and a catalogue of 1,200 techniques
(2 MB in all); a larger register isn't sent for review, and the page says why. A review is one job, so it
counts once against the daily limit however many parts it takes; a run with both the detail and the review
ticked is two jobs, one after the other. A review stopped part-way offers what it proposed for the parts it
finished. The review has been tested against a mock of the API only.
Each call costs money on the operator's Anthropic account; the server logs one line per job with
how many requests were sent, answered or broken off and the tokens Anthropic reported. With systemd, put the key in an environment file that
only root can read (`EnvironmentFile=/etc/huntvision/claude.env` holding `ANTHROPIC_API_KEY=…`). Behind
nginx, raise `client_max_body_size` (see [Hosting](#hosting)) or larger pictures are refused.

## Tabletop Exercise

The **Tabletop Exercise** tab draws the threat profile over an estate and lets you step through it. Nothing is
executed: every command, log line and alert it shows is an illustrative example.

**The board.** Without an upload it builds a generated, illustrative estate: each tile is one in-scope technique,
grouped in kill-chain bands (**Refresh Architecture** re-rolls the depiction only). **Upload architecture** (or
**Use the example architecture**) reads a draw.io / PowerPoint / JSON diagram the way the Threat Modeling tab does
and draws *your* elements, each carrying one in-scope technique assigned by kill-chain stage (or inert when none
fits), over your data flows (**Wire diagram** or **Bands** view). A node's colour is **coverage**: whether a control
you marked in the Hunt Planning mitigates or detects its technique (✓ covered, M mitigated, D detected, ✕ gap, · no
control mapped, ∅ inert). Coverage is a claim you made, redrawn — not verified efficacy and not a likelihood.

**Scenarios** (the ladder above the board):

| Scenario | What it does |
|---|---|
| **None** | Sets aside every control you marked. |
| **Baseline** | The controls you marked in the Hunt Planning. |
| **Virtual Patching** (hypothetical) | Adds M1050, M1037, M1031, M1021 and M1030 (WAF + network perimeter) on **perimeter** elements only: elements next to an external party you drew, or in a DMZ / internet / perimeter / public / external trust zone (a generated estate has no topology, so its first band stands in). On the route and the sequences it also sets the Virtual Patching **Control Effectiveness** (default 95%) as the block rate of perimeter steps (below). |

Scenarios never add detections, and a control a scenario adds is never credited to you.

**The walk** has three modes:

- **Modelled route** (an uploaded diagram with data flows): exposure point → crown jewel, over the *same attack
  surface* as Threat Modeling (`js/attack-surface.js`, global `AttackSurface`). The **Exposure point** picker lists
  every exposure point — each external party you drew (user group, partner, supplier, vendor, cloud / AI service, other
  system, carrier network, OT source, management path; an internal privileged group counts as the management path)
  with the zone it enters, a party that reaches your system only through a carrier network "via" it, plus an exposed
  element nothing you drew feeds ("not drawn") — marked primary (Internet / public users) or secondary, with the
  threat-model sequences it starts, the sequence whose path it shares ("covered by threat-model sequence 7 (same path
  from MPLS onward)"), or why it starts none. A zone named for a firewall, router or switch is part of your system,
  never a starting point. A route may cross a **carrier network** between your sites (MPLS, WAN …) once: that step is
  an external party outside your control — shown in the step table with "—" for mitigations and rate, no KEV
  examples, not counted as a rated step (an assumption). The origin is the first step when it is a drawn party (the
  Internet drawn as an element too): a starting point, never rated. A primary point with several sequences lists them
  ("threat-model sequences 1, 2, 3"), and each objective you pick replays its own under None. A point covered by
  another's path routes from its own origin and says where it joins that sequence ("joins threat-model sequence 7 at
  MPLS"): from there, under None, the same steps and techniques. The **Objective** defaults to the
  crown jewel the threat model's sequence for that exposure point ends at (crown jewels by Threat Modeling's rule:
  the explicit flag, else a crown-jewel word in the element's purpose or sensitivity — the same set in both tabs);
  you can pick another. A move needs a drawn data flow **and**, with a saved threat model for this diagram, a threat
  the threat model raised at the element being left that enables it (a move against a flow's direction is flagged as
  an assumption). Each step is judged with **its own technique**, the one the threat model cites for the step's role
  (the way in at the entry, the move toward the next element, the action, the goal at the objective). Under **None**
  the route *is* the threat-model sequence for that exposure point (same elements, techniques and KEV examples);
  under Baseline or Virtual Patching it is the route most likely to get through, and the panel says when it
  **differs from threat-model sequence N**. An internal privileged group is not evaluated (a gap, not protection).
  With **no saved threat model for this diagram** (none run yet, or run on another version of it), the tab builds
  the same exposure points and crown jewels from the diagram alone; any data flow is then a move and each step is
  judged with the technique this tool assigned to the element — the panel says so.
- **Threat model sequences**: replays the attack sequences of your last Threat Modeling run in this browser
  (on the same diagram), step for step, each step judged with the technique the threat model cites there; the panel
  names the exposure point it starts at, the crown jewel it ends at and the threat model's possible / probable.
- **Kill-chain tour**: every element in kill-chain stage order — a stage ordering, not a path. Its coverage view is
  unchanged.

**Modelled block rates (route and sequences).** A checked mitigation does not guarantee that a step is blocked, so
each step carries a *modelled block rate* p — the chance the defence stops the adversary there. These rates are the
model you set, an assumption labelled as such on the page, never a measured likelihood or a test result. The page
shows the rates (as percentages, in words) and never the formulae; the method is documented here:

- The step's **relevant mitigations** are the mitigations ATT&CK (or ATLAS) maps to its technique, excluding
  awareness-, recovery- and assessment-type ones (e.g. Audit, User Training, Vulnerability Scanning, Data Backup,
  ATLAS's AI Red Team and AI Telemetry Logging), which are shown but never counted.
  **x = in place ÷ relevant** under the scenario (x = 0 when none is mapped).
- **None:** p = 0. **Baseline:** p = c × x. **Virtual Patching:** p = v on a perimeter step (applied by the
  scenario whatever x is), c × x on every other step. c and v are the **Control Effectiveness** you set (below);
  by default c = 0.8 and v = 0.95.
- A step the model cannot evaluate (no in-scope technique, a technique outside this profile's scope or not in the
  loaded data, a person inside your boundary) has p = 0 — a gap, not protection. External parties are starting
  points and get no rate.
- **Cumulative** over the n steps: **P_stop = 1 − Π(1 − pᵢ)**, the chance the defence stops it at some step, and
  **P_reach = Π(1 − pᵢ) = 1 − P_stop**, the chance it reaches the objective (or the end of the sequence). Four
  steps at 0.8 give P_stop = 1 − 0.2⁴ = 0.9984; four at 0.95 give 0.99999375; four at 0.6 give 0.9744. Percentages show up to two
  decimals and never round a rate below 1 to "100%" or above 0 to "0%" ("> 99.99%", "< 0.01%").
- Detections do not change p. A detection you marked is shown as information (an alert would plausibly be raised),
  and the Security Analyst console shows its alert lines.
- The **modelled route** is the valid route from the exposure point to the objective the adversary is *most likely*
  to get through: the one with the highest P_reach. Because a step's technique — hence its p — depends on its role
  and on the next element, the search is edge-weighted: leaving a step costs −ln(1 − p) of that step's technique, and
  the objective's own step is charged on arrival (`AttackSurface.bestPath` with that cost). Ties go to fewer steps,
  then fewer moves against a flow's direction, then the lower element ids — the threat model's own path rule — so
  under None (every p = 0) the route equals the threat-model sequence, and the same diagram and posture always give
  the same route. Each scenario has its own route.

**Control Effectiveness** (a group beside the scenario ladder, shown for an uploaded architecture). The two block-rate
coefficients above are yours to set — an assumption about how well your controls work, never a measured likelihood:

| Slider | Range (steps of 1%) | Default | Meaning |
|---|---|---|---|
| **Baseline** (c) | 60%–90% | 80% | The block rate of a step when *all* its relevant mitigations are in place (p = c × x; fewer in place, proportionally less). Used by Baseline, and by Virtual Patching off the perimeter. |
| **Virtual Patching (hypothetical)** (v) | 91%–98% | 95% | The block rate of a perimeter step under Virtual Patching (p = v, whatever is in place). |

- Both apply at once: the route panel's None / Baseline / Virtual Patching rows, the step table, the cumulative row,
  the wire-diagram badges, the walk (its line, the Target panel and the console's running and concluding lines), the
  threat-model-sequence replay, and every text that names a rate (the rules, captions, the scenario tooltip and note,
  the element panel) follow the current values, recomputed live (once per animation frame) as you move a slider.
  None stays 0 at any setting (so under None the route still equals the threat-model sequence), and a step the model
  cannot evaluate stays 0.
- Because the route is the one most likely to get through, a new value can change the route itself. A walk in
  progress keeps its place when its steps are unchanged (the current step re-renders with the new rates); when the
  route changes, the walk restarts at its first step and the live region says so. A threat-model-sequence replay
  never changes its steps, so its walk always keeps its place.
- The setting is kept **per viewer** in this browser (`localStorage` key `threatsim.cs.effectiveness.v1`, JSON
  `{ baseline, vpPerimeter }`) and follows a change made in another tab. A stored value out of range is clamped,
  one that cannot be read falls back to the default, and with storage blocked the setting lasts for the page.
  **Reset** returns to the defaults, 80% / 95%.
- A generated estate has no route and no rates, so the group is hidden there. Its Virtual Patching texts (the scenario tooltip and note, the
  operations banner) still name the rate; when yours is not the default they add where it comes from ("your Control
  Effectiveness setting; change or reset it on an uploaded architecture").
- The group is one row beside the scenario buttons, at their height: the two sliders with their % readouts and Reset.
  What each slider means (and that it is an assumption) is the slider's tooltip and is read to screen readers with it.
- The sliders are native range inputs in a labelled group (arrow keys, Page Up / Down, Home / End; the value is
  read as a percentage), one slider per line on a phone, and readable in forced colours.
- The Cyber Simulation has no export, and no other export (the Hunt Planning workpaper, the Threat Modeling
  register and deck) carries a Cyber Simulation rate, so the coefficients appear only on the page.

The route / sequence panel shows a step table (element · technique · relevant mitigations in place "m of n (x%)",
each named as marked by you or added by the scenario · modelled block rate · detection marked · **KEV examples**), the cumulative row
("modelled chance the defence stops it somewhere" and "chance it reaches …"), and those two values under each of the
three scenarios — rates only, no formula text anywhere on the page. On the wire diagram each step's badge shows its
rate (○ 0%, △ under 50%, ▲ 50–89%, ● 90% or more).

**KEV examples per step (route and sequences).** CISA Known Exploited Vulnerabilities the CTID KEV mapping links to
*the step's technique* (exact ID): first those whose CISA name is a product of the element's kind, from its label
(tier 1, "product-class match"); if none, technique-only examples marked **"not product-specific"** (tier 4); never a CVE
CTID maps to another technique; at most 3, newest first; an external party gets none. A threat-model sequence (and,
with a saved threat model, the route) shows the run's own examples (`walk[k].cves`); a run saved before they were kept,
or the no-threat-model route, works them out in the tab with the same function (`AttackSurface.hopCves` →
`CyberKev.hopRank`). They appear in the step table's KEV column, on the wire tags as you walk, in the Threat Actor
console and in the Target panel — always CISA catalogue examples, not checked against your asset and never a finding
that it is vulnerable. The kill-chain tour keeps the element's own KEV examples.

**Threat Actor & Security Analyst consoles.** As you step, the Threat Actor screen shows example commands for the
technique class, the step's modelled block chance and the step's KEV examples (not checked against your asset). The Security Analyst screen shows synthetic events composed from those commands — never
captured — checked against the pulled SigmaHQ rules (rule authors kept, Detection Rule License 1.1): an alert line
when a detection you marked is in place, a candidate rule to deploy when none is. On the modelled route and in the
Threat model sequences, the Security Analyst screen reports only the threat actor's chance of success: at every step
one `[Σ]` line, e.g. `[Σ] step 2/3 · chance the threat actor is still succeeding: 76.76%` (P_reach after that step,
Π(1 − pᵢ) over the rated steps so far), and at the Outcome step
`[=] estimated chance the threat actor succeeds at its objective (Model Registry): 15.35%` — the same value as the
panel's "chance it reaches …". A starting point or a step the model cannot evaluate adds no block, so the value
carries over unchanged. The analyst screen shows no block rate and no "chance stopped" figure; those stay on the
panel, the overlay badges, the Threat Actor screen and the Target panel. These are the model you set, not a measured
likelihood.
The Target and Telemetry panels list the element, its technique, the step's modelled block chance, the share of
relevant mitigations in place and the ATT&CK log sources. On a phone the step table becomes one card per step.

## Run

```bash
cd mitre-threat-sim-pro
python3 server.py
```

Open http://localhost:8000, sign in (`admin` / `admin` the first time) and change the password. Then
press **Pull** on the Threat Library page. Needs Python 3.8 or later; nothing to install. (Only the Threat
Modelling tab's optional Claude features need more: see [Claude (optional)](#claude-optional).)

Options:

| Option | Default | |
|---|---|---|
| `--host` | `127.0.0.1` | address to listen on; `0.0.0.0` for every interface |
| `--port` | `8000` | |
| `--data-dir` | `~/.local/share/threatsim` | where `users.json` (the accounts) is kept; keep it outside the app folder |
| `--cert`, `--key` | | serve HTTPS with this certificate and private key (PEM) |
| `--behind-proxy` | off | take the visitor's address and the scheme from a reverse proxy on the same machine |
| `--set-password USER` | | set USER's password (creating the account if new), then exit |

The server is a single process using only the Python standard library. It keeps sessions in memory,
so restarting it signs everyone out.

## Hosting

These steps put HuntVision on a Linux server at `https://huntvision.example.com`. systemd runs it, and
nginx sits in front of it to handle HTTPS. Use your own names and paths. Any system with Python 3.8
or later can run `server.py`; only the service and proxy set-up differ.

1. **Install the code, and an account for the service to run as.** The accounts file goes in
   `/var/lib/huntvision`, away from the code, so updating the code never touches it.

   ```bash
   sudo git clone https://github.com/kumudtech/HuntVision-Rebrand.git /opt/huntvision
   ```

   ```bash
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin huntvision
   ```

   ```bash
   sudo install -d -o huntvision -g huntvision -m 700 /var/lib/huntvision
   ```

2. **Set the admin password before the server can be reached**, so `admin` / `admin` never works on
   the network. Check that it ends with `Saved in /var/lib/huntvision/users.json`. Add other accounts
   the same way, for example `--set-password alice`.

   ```bash
   sudo -u huntvision python3 /opt/huntvision/server.py --data-dir /var/lib/huntvision --set-password admin
   ```

3. **Run it as a service.** Create `/etc/systemd/system/huntvision.service`:

   ```ini
   [Unit]
   Description=HuntVision
   After=network.target

   [Service]
   User=huntvision
   ExecStart=/usr/bin/python3 /opt/huntvision/server.py --host 127.0.0.1 --port 8000 --data-dir /var/lib/huntvision --behind-proxy
   Restart=on-failure
   NoNewPrivileges=true
   ProtectSystem=strict
   ProtectHome=true
   PrivateTmp=true
   ReadWritePaths=/var/lib/huntvision

   [Install]
   WantedBy=multi-user.target
   ```

   Then start it, now and at every boot:

   ```bash
   sudo systemctl daemon-reload
   ```

   ```bash
   sudo systemctl enable --now huntvision
   ```

   `sudo journalctl -u huntvision` shows its start-up messages and a line for each request.
   `ProtectHome=true` hides `/home` and `/root` from the service, so keep the code and the data
   directory elsewhere, as here.

4. **Put nginx in front for HTTPS.** Get a certificate for the name with certbot's nginx plugin, which
   also renews it through nginx (`sudo certbot certonly --nginx -d huntvision.example.com`). Then add a
   site like this and reload nginx (`sudo nginx -t && sudo systemctl reload nginx`):

   ```nginx
   server {
       listen 443 ssl;
       server_name huntvision.example.com;
       ssl_certificate     /etc/letsencrypt/live/huntvision.example.com/fullchain.pem;
       ssl_certificate_key /etc/letsencrypt/live/huntvision.example.com/privkey.pem;

       client_max_body_size 25m;   # pictures sent to Claude from the Threat Modeling tab (a pass is at most 24 MB)

       location / {
           proxy_pass http://127.0.0.1:8000;
           proxy_set_header Host $http_host;
           proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
           proxy_set_header X-Forwarded-Proto $scheme;
       }
   }

   server {
       listen 80;
       server_name huntvision.example.com;
       return 301 https://$host$request_uri;
   }
   ```

   The proxy must pass on the Host header that the browser sent, port included. The server refuses
   any sign-in whose origin doesn't match it. The redirect block assumes HTTPS on port 443. The server
   adds a Strict-Transport-Security header to its HTTPS answers itself.

   With Apache, enable the modules (`sudo a2enmod proxy proxy_http headers ssl`), then put
   `ProxyPreserveHost On`, `ProxyPass / http://127.0.0.1:8000/` and
   `RequestHeader set X-Forwarded-Proto "https"` in the `*:443` virtual host that holds the SSL
   settings. With Caddy, `reverse_proxy 127.0.0.1:8000` is enough.

   The in-browser diagram reader's libraries (`js/vendor/tesseract-7.0.0/`, `opencv-4.12.0/`, `pdfjs-6.5.438/`) are
   served by `server.py` itself, signed in only, with the types they need (`.wasm`, `.gz` without a
   `Content-Encoding`, `.ttf`, `.pfb`, `.icc`, allowed only under `js/vendor/`) and
   `Cache-Control: private, max-age=31536000, immutable` (a new version is a new folder). The proxy needs no change
   for them; a cache in front of it must not recompress or re-label them. Each browser fetches about 17 MB of them
   the first time it reads a picture (about 14 s at 10 Mbit/s), and nothing again after.

5. **Open the firewall for the web ports**, 443, and 80 for the redirect and certbot, and keep your way
   in, such as SSH, open. With ufw:

   ```bash
   sudo ufw allow OpenSSH
   ```

   ```bash
   sudo ufw allow 80,443/tcp
   ```

   ```bash
   sudo ufw enable
   ```

   The service listens on 127.0.0.1, so port 8000 can't be reached from outside anyway.

6. **Sign in** at `https://huntvision.example.com` with the password from step 2, then pull the data on
   the Threat Library page. Each person's browser downloads the MITRE data and CTID's mappings itself, from
   `raw.githubusercontent.com`, so their network must allow that. It also reads CTID's file listing from
   `api.github.com`; without it the page falls back to the files known when HuntVision was written and
   says newer files may exist.

**Without a reverse proxy**, HuntVision can serve HTTPS itself. certbot keeps its keys readable only by
root, so have it copy them where the service can read them, at issue and at every renewal:

```bash
sudo certbot certonly --standalone -d huntvision.example.com --deploy-hook 'install -D -m 640 -g huntvision -t /etc/huntvision "$RENEWED_LINEAGE"/fullchain.pem "$RENEWED_LINEAGE"/privkey.pem && systemctl restart huntvision'
```

certbot's standalone mode answers on port 80 itself, so keep port 80 open and free of other servers, at
issue and at every renewal. In the service, use this `ExecStart` and add
`AmbientCapabilities=CAP_NET_BIND_SERVICE` so it can use port 443:

```ini
ExecStart=/usr/bin/python3 /opt/huntvision/server.py --host 0.0.0.0 --port 443 --data-dir /var/lib/huntvision --cert /etc/huntvision/fullchain.pem --key /etc/huntvision/privkey.pem
```

The hook restarts the service after each renewal, because the server reads the certificate only when it
starts. Prefer the reverse proxy for anything facing the internet: it shields the server from slow or
flooding clients. The server's own defence is a cap of 128 open connections.

**Looking after it:**

- **Updating:** `sudo git -C /opt/huntvision pull`, then `sudo systemctl restart huntvision`. Restarting
  signs everyone out.
- **Back up** `/var/lib/huntvision/users.json`, which holds the accounts.
- **Run commands as the service account** (`sudo -u huntvision ...`), as in step 2. If you run
  `--set-password` as root, it keeps the file owned by the account that owns the data directory.
- **Forgotten password:** run the step 2 command again. It works while the service is running and ends
  that account's sessions.
- **Don't serve the folder any other way.** Don't point a web server's document root (nginx `root`,
  Apache `DocumentRoot`) or a static file host at it. Anyone could then download the app's files
  without signing in.

## How it works

- **Checking for updates:** reads MITRE's release lists every time the page loads, and again when you
  press **Check for updates**, and compares the latest version of each domain with what's stored:
  - ATT&CK: `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json`.
  - ATLAS: `https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/manifest.yaml`. Every
    ATLAS release since 2021.05 is listed in format v6, which is what HuntVision reads.

  - CTID's mappings: GitHub's file listing of the Mappings Explorer repository
    (`https://api.github.com/repos/center-for-threat-informed-defense/mappings-explorer/git/trees/main?recursive=1`),
    reused for an hour, with a built-in list of known files as the fallback.

  If one list can't be reached, the others still work.
- **Pull:** downloads each selected domain that's out of date: the STIX 2.1 bundle for ATT&CK, the
  release's YAML file (`dist/v6/ATLAS-<release>.yaml`) for ATLAS. It checks that the file's version is
  the one requested, normalizes it, then replaces that domain's data in a single IndexedDB transaction.
  If a pull fails, the data already stored is left as it was.
- The **Pull** dropdown on each card can pin an older release. The **Re-pull** checkbox downloads
  again even when the stored data is current. ATLAS added entities and software in release 2026.10;
  older ATLAS releases have case studies only. ATLAS releases before 2026.05 don't link sub-techniques
  to their parents or tactics, so HuntVision takes the parent from the ID (`AML.T0043.000` →
  `AML.T0043`) and its tactics, as later releases state explicitly.

## Database (`mitre-attack-db`, IndexedDB)

| Store | Key | Contents |
|---|---|---|
| `meta` | domain | stored version, release date, source URL, pulled-at, counts |
| `objects` | `<domain>\|<id>` | slim normalized records: `kind`, `attackId`, `name`, `description`, `platforms`, `tactics`, `parent` (sub-techniques), `aliases`, `analyticRefs`, `logSources`, `active` … |
| `relationships` | `<domain>\|<id>` | `relType` (uses, mitigates, detects, attributed-to, subtechnique-of, targets, revoked-by), `source`, `target`, endpoint kinds, `active` |
| `raw` | `<domain>\|<id>` | original object: `{stix}` for ATT&CK (citations, external references), `{atlas}` for ATLAS |
| `history` | auto | log of pulls |

`active` is false for revoked or deprecated objects, and for relationships that touch one.

ATLAS (domain `atlas`) is stored in the same records, keyed by ATLAS ID (`atlas|AML.T0051`):

| ATLAS | `kind` | Extra fields |
|---|---|---|
| Tactic | `tactic` | `shortname` (lower-cased name, as in ATLAS's own STIX) |
| Technique, sub-technique | `technique` | `tactics`, `parent`, `isSubtechnique`, `maturity`, `platforms` |
| Mitigation | `mitigation` | `categories`, `lifecyclePhases` |
| Case study | `case-study` | `caseType` (Incident / Exercise), `actor`, `target`, `reporter`, `firstSeen` / `lastSeen` |
| Entity | `entity` | `entityType`, `aliases` (associated entities) |
| Software | `software` | `softwareType` (tool / malware), `softwareCategories`, `aliases` |

Every ATLAS record also keeps `references` and, where ATLAS gives one, `attackRef` (the matching ATT&CK
object). ATLAS relationships keep their own type in `atlasType` and map to the `relType` the Hunt Planning tab
walks: `employs` (case study → technique), `implements` (software → technique) and `uses` become `uses`;
`specializes` becomes `subtechnique-of`; `mitigates` and `attributed-to` keep their names. `reported-by` is
reporting provenance, never attribution, so the Hunt Planning tab doesn't follow it. Case-study steps keep their
`tactic`, `stepId` and `leadsTo`.

Mapping paths the Hunt Planning tab follows:

```
Group / Software / Campaign --uses--> Technique
Campaign --attributed-to--> Group,   Group --uses--> Software
Case Study / Entity --uses--> Technique (ATLAS employs) ,   Software --uses--> Technique (ATLAS implements)
Case Study --attributed-to--> Entity,   Case Study / Entity --uses--> Software
Mitigation --mitigates--> Technique
Detection Strategy --detects--> Technique
Detection Strategy .analyticRefs -> Analytic .logSources[].dataComponent -> Data Component
Technique (ICS) --targets--> Asset
```

### CTID mappings (`threatsim-mappings`, IndexedDB; `js/mappings-db.js`, global `MappingsDB`)

| Store | Key | Contents |
|---|---|---|
| `meta` | source (`nist-800-53-r5`, `kev`) | stored version, ATT&CK version it maps to, files with their URLs, pulled-at, counts |
| `rows` | `<source>\|<domain>\|<n>` | one CTID mapping: `capabilityId` (NIST form, `AC-2`; or the CVE), name, group (control family or vulnerability type), `mappingType`, `techniqueId` and name as CTID wrote them, `comments`, `references`, `status` |
| `details` | `<source>\|<id>` | NIST control descriptions, as plain text |
| `history` | auto | log of mapping pulls (shown with the MITRE pulls on the Threat Library page) |

Technique IDs stay as CTID wrote them (ATT&CK 16.1); the Hunt Planning tab matches them to the stored ATT&CK
release when it loads, following `revoked-by` relationships to replacements.

### NIST control catalogue (`threatsim-nist-catalog`, IndexedDB; `js/nist-catalog.js`, global `NistCatalog`)

| Store | Key | Contents |
|---|---|---|
| `meta` | source (`nist-800-53-r5-catalog`) | catalogue title, version, last-modified and OSCAL version (from its metadata), URL, bytes, pulled-at, counts |
| `controls` | `id` (`AC-2`, `AC-2(1)`) | `title`, `family`, `familyTitle`, `base` (enhancements), `statement` (text, parameters rendered), `withdrawn`, `order` |
| `history` | auto | log of catalogue pulls (shown with the other pulls on the Threat Library page) |

## API for other pages (`js/attack-db.js`, global `AttackDB`)

`getObjects(domain, kind)`, `getObject(domain, id)`, `getRaw(domain, id)`, `findByAttackId(id, domain?)`,
`relationshipsFrom(domain, id, relType?)`, `relationshipsTo(domain, id, relType?)`,
`relationshipsByType(domain, relType)`, `search(text, {domain, kinds, limit})`, `getAllMeta()`.

`SimEngine.runProfile(models, { selection, opts, inPlace, resolve, mappingIndex, platformsFor })` (`js/sim-engine.js`)
is the shared profile-analysis entry point: it runs the whole per-domain analysis (analyze → posture → priority →
CTID mappings) the Hunt Planning tab's `analyze()` uses, so another page can build the same `results` the same way.

A new page must load `js/auth.js` and then `js/theme.js` in its `<head>`, like `index.html` and `simulator.html`. The server only
serves files it knows, so also add the page to `ROOT_FILES` in `server.py`. To let sign-in return to it,
add it to `PAGES` in `server.py`, `js/auth.js` and `js/login.js`. Files outside `css/` and `js/` need
their folder added to `SERVED_DIRS`, and a file type not listed in `TYPES` needs adding there. For a line drawing
behind the page, give its `<body>` a `data-backdrop="<name>"`, add `assets/backdrops/crimson-<name>.webp` and
`azure-<name>.webp`, and add the two `background-image` rules for it beside the others in `css/app.css`; text that
sits straight on the page, outside a card, needs the page colour behind it there too (see the rule after them).
