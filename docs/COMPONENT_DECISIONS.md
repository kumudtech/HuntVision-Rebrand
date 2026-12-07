# HuntVision component and alternatives review

## Decision

Keep HuntVision as the integrated product and implement its customer workspace and workflow code in this repository. Use established products as optional interoperability targets where their formats help customers move data. Do not embed another full security product just to replace a library or to avoid an attribution file.

## Product fit

| Area | Candidate | Fit | HuntVision decision |
|---|---|---|---|
| Threat modeling | [OWASP Threat Dragon](https://github.com/OWASP/threat-dragon) | Apache-2.0, self-hostable, supports STRIDE, CIA, LINDDUN, and other models. It is a useful peer and possible interchange target, but does not provide HuntVision's combined ATT&CK/ATLAS/NIST/KEV library, customer-pinned intelligence snapshots, Hunt Planning, and unified report flow. | Keep HuntVision's architecture review and threat register. Consider importing/exporting Threat Dragon model JSON after the customer-scoped project API is in place; do not run a second threat-modeling application inside this product. |
| ATT&CK visualization | [MITRE ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) | Navigator layers are a portable JSON format for viewing and sharing technique annotations. HuntVision already exports Navigator-compatible layers from Hunt Planning. | Keep the native Hunt Planning matrix and its existing layer export. Add layer import only if customer workflows need it. Avoid sending customer-authored layers to a public Navigator instance; Navigator's project advises self-hosting when layers are sensitive. |
| Active adversary emulation | [Apache Caldera](https://github.com/apache/caldera) | It runs adversary-emulation operations using an asynchronous C2 server and agents. That is a different operational capability from HuntVision's current illustrative, non-executing Cyber Simulation. | Do not add agents, C2, or remote execution to this product. Keep simulation deterministic and clearly labelled as a planning exercise. A future lab integration would require a separately scoped, explicitly authorized environment. |
| Diagram/PDF/image reading | PDF.js, Tesseract.js, OpenCV.js | Locally served permissive libraries; they parse file formats and OCR without sending diagrams to a third-party service by default. Reimplementing these formats is high cost and likely less reliable. | Keep the libraries and preserve their full notices. Keep file-size/page limits and local-processing disclosure. |
| Excel/PowerPoint output | ExcelJS, PptxGenJS | MIT-licensed libraries handle complex Office Open XML output. A replacement would mean owning broad format compatibility and spreadsheet/presentation edge cases. | Keep the libraries. Implement HuntVision's report structure, calculations, and wording in our own modules. |

## Product-specific code to own

1. **Tenant boundary:** every customer, user, project, assessment, diagram-derived structure, hunt profile, review decision, and export must be associated with a server-verified workspace. Browser-local IndexedDB/localStorage is not a tenant boundary.
2. **Identity and roles:** platform administration, customer administration, analyst permissions, account lifecycle, audit events, and password/session controls must be enforced by server routes, not only hidden UI controls.
3. **Project workflow:** architecture extraction, crown-jewel selection, analyst review, hunt plan generation, simulation framing, and PowerPoint/Excel content should remain HuntVision-owned workflow code.
4. **Reference-data interoperability:** keep MITRE/NIST/CISA/CTID/Sigma identities and attributions intact; pin source versions to assessments and support standards-based Navigator layer interchange.
5. **Customer confidentiality:** use local processing for diagrams by default, tenant-scoped encrypted storage, and explicit opt-in before any external AI service receives customer material.

## Current implementation gap

The supplied upstream application has authenticated pages, but its accounts are a single server-wide `users.json` list. Hunt profiles and modeling drafts remain in browser storage; they are now namespaced by signed-in username to reduce cross-account exposure on a shared browser, but they are not stored or shared by customer workspace. The public reference catalogs remain browser-cached. This is a rebranded standalone build, not yet a multi-customer SaaS release. The earlier HuntVision branch in this clone contains a tenant-aware SQLite/security foundation that can inform the implementation, but its APIs and data model still need to be integrated with the upstream user interface and workflow before customer deployment.

Do not describe this branch as tenant-isolated or deploy it for multiple customers until that integration is complete and reviewed.
