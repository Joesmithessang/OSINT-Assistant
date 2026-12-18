# Changelog

## 1.0.1 � 2026-12-17

- Standard release includes ready-to-import libraries; start with `python bootstrap.py web` and no setup.
- Bundled launches stay inside the installed Python process and ignore old virtual environments.
- Pinned library hashes, retained third-party licenses, release smoke checks and updated analyst documentation.

## Unreleased — Offline Team Installation

- Offline release builder bundles universal dependency wheels with SHA-256 checks; cases and keys remain excluded.
- Setup automatically uses bundled dependencies without contacting a package index, and checks installed dependencies.
- Windows Setup/Start shortcuts, optional browser launch, incomplete-setup guidance, and team installation documentation.
- Updated Word analyst guide included in the repository and both release bundles, with offline setup and the API licensing reference table.

## 1.0.0 — 2026-12-07

- Case-organized collection for multiple indicators, with JSON/CSV and combined triage notes.
- Separate OSINT source directory and API-key management.
- API lookup or manual entry from saved findings; failed refreshes preserve previous results.
- Provider-labelled forms, AbuseIPDB single-paste parsing, editable fields and custom key/value data.
- Clipboard screenshots, supporting files, editable/removable findings and readable case folders.
- Analyst-editable case notes with explicit save/restore and findings-change notices.
- Live-only analyst workflow; synthetic responses restricted to automated tests.
- Hybrid Analysis canonical GET hash lookup; URLScan explicit scan visibility and result retrieval.
- Contributor/source-extension guides, CI checks, private IOC inventory utility and source-only packaging.

Provider fields and note wording remain open to ongoing source-by-source refinement. This release does not add sandbox submission for ANY.RUN/Hybrid Analysis or claim full provider-website parity.

### Workspace refinements — 8 December 2026

- Persistent note order and layout settings; automatic RDAP-first, shortest-first source sections.
- Manual review outcomes can be saved without findings when there are no results or review is unavailable.
- Findings form collapses after saving by default.
- Other WHOIS Lookup supports analyst-selected services.
- Multiline source forms, single ANY.RUN Task URL, and updated Sucuri/URLVoid notes.
