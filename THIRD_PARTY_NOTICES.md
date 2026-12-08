# HuntVision third-party notices

HuntVision includes open-source libraries and icon assets. Their licenses remain in the indicated files; this index is a guide and does not replace those full license texts.

| Component | Use in HuntVision | License | Full notice |
|---|---|---|---|
| ExcelJS 4.4.0 | Browser-generated Excel workbooks | MIT | `js/vendor/exceljs.LICENSE.txt` |
| PptxGenJS 4.0.1 (bundled with JSZip) | PowerPoint report generation | MIT | `js/vendor/pptxgen.LICENSE.txt` |
| js-yaml 4.3.2 | Parsing framework YAML | MIT | `js/vendor/js-yaml.LICENSE.txt` |
| PDF.js 6.5.438 | Reading vector and scanned PDF diagrams | Apache-2.0 | `js/vendor/pdfjs-6.5.438/LICENSE.txt` and notices under `wasm/`, `iccs/`, and `standard_fonts/` |
| Tesseract.js 7.0.0 and tesseract.js-core | Local OCR for image and scanned-PDF diagrams | Apache-2.0 | `js/vendor/tesseract-7.0.0/LICENSE.txt` and `THIRD-PARTY-NOTICES.txt` |
| OpenCV.js 4.12.0 | Local image processing before OCR | Apache-2.0 | `js/vendor/opencv-4.12.0/LICENSE.txt` |
| Lucide 1.72.0 icons | Cyber Simulation node icons | ISC; derived Feather icons retain MIT attribution | `assets/sim-icons/LICENSE` |
| Inter variable font | Application typography | SIL Open Font License 1.1 | `app/static/fonts/inter-OFL.txt` |
| JetBrains Mono variable font | Technical identifiers and code | SIL Open Font License 1.1 | `app/static/fonts/jetbrains-mono-OFL.txt` |

MITRE ATT&CK, MITRE ATLAS, NIST, CISA KEV, CTID mappings, and Sigma rules are public reference data with their own terms and attribution. See the source-specific notices and usage descriptions in `README.md` and the data pages. The upstream HuntVision source attribution and reuse permission are recorded in `UPSTREAM_NOTICE.md`.

## Replacement policy

We keep these permissively licensed, locally served libraries where they perform substantial, well-tested file-format or OCR work. Reimplementing PDF parsing, OCR, Excel, or PowerPoint formats solely to remove a notice would add maintenance and correctness risk without removing obligations attached to the public data or source code. HuntVision-specific product behavior, customer isolation, access control, data persistence, workflow orchestration, and report content should be implemented and maintained as HuntVision code.
