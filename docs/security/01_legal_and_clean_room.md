# Legal and clean-room boundary

This project performs interoperability-oriented analysis for an independent reimplementation. Phase 1 recovered no redistribution or modification grant for Omziff itself. Freeware is not open source; neither cross-mirror equality nor component licensing grants rights to the application. This document is an engineering boundary, not a legal opinion or a finding that reverse engineering is permitted in every jurisdiction.

Permitted analysis inputs, subject to their own terms:
- Publicly specified algorithms, mathematical constants and published file-format specifications, with source attribution.
- The separately recovered DCPcrypt component under its David Barton MIT notice, retaining that notice when reusing covered source. Its licence does not extend to Omziff-specific code. A component-source match is not proof of an application call path.
- Measured behavior/format facts and independently written analysis tools and reimplementation code.

Not permitted for the Rust project or distribution: Omziff code (including disassembled/decompiled translations), assets, icons, UI strings copied as product copy, DFM layouts, executable images or extracted resources. Analysis-only dumps/resources remain in ignored vendor/omziff/. Reports may cite minimal strings and instruction facts necessary to locate evidence; they are not UI specifications to reproduce verbatim. No Rust code is authorized in Phase 2.

Keep implementation work separate from proprietary code/layout evidence: hand off only reviewed behavior/format descriptions and independently obtained specifications. The current analyst has seen proprietary bytes; this alone is not a legally certified clean-room process. Establish an appropriate reviewer/implementer separation and rights review before shipping.

Phase 2 handling: the work order explicitly permits bounded Unicorn emulation of the packer stub as an unpacking technique. No Windows execution environment, real external API calls, or original application instruction execution is allowed. Stop before original entry-point code; do not call this zero emulation. Retain no execute bits on samples or dumps. Windows sandbox observations and compatibility vectors remain blocked pending separate authorization.

Sources: ../reverse_engineering/00_acquisition.md and ../reverse_engineering/02_source_and_license.md; evidence/25_readme.txt and evidence/51_dcp_mit.txt under reverse_engineering.
