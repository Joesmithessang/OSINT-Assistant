# OSINT Assistant — agent context

## Product intent

A single-analyst, local workspace to collect and organize OSINT by case/event, then export concise notes and structured findings to a warroom or another case system. This is not an evidence-handling platform, autonomous analyst, or incident-disposition engine.

## Established workflow

- Case/event → normalized indicator → applicable sources → API/manual findings → combined case note → export.
- Multiple IOCs per case. A single indicator has no redundant IOC heading in its note; multiple indicators use IOC-1, IOC-2, etc.
- API Void and IPVoid are retired from selectable sources. Sucuri and URLVoid support manual entry for URLs/domains.
- Workspace Settings persist under the output root in `.workspace-settings.json`. Default note ordering pins RDAP first, then sorts source sections by rendered text length; custom ordering, compact spacing, and collapse-after-save are available. Do not rewrite analyst-edited notes when settings change.
- No Matching Results and Unable To Review may be saved with empty findings.
- WHOIS / Domain Lookup groups RDAP, CentralOps, and Other WHOIS Lookup. The latter accepts an analyst-selected report URL.
- Sources is a read-only catalog. API keys is separate credential management.
- Add provider findings supports an API lookup or manual entry after initial collection. Refresh replaces only that provider's API result, after explicit replacement confirmation, preserving manual entries and attachments. Failed lookups do not erase saved data.
- No analyst-facing Demo mode. Synthetic fixtures exist only for automated tests, with explicit test-server opt-in.
- Every manual source supports Additional data, optional inclusion in notes, and custom key/value fields. AbuseIPDB supports a single pasted report plus editable parsed fields. Do not infer unknown values.
- Clipboard screenshot paste and file upload share one attachment area. Review outcome precedes Save findings. Saved manual entries can be edited/removed.
- Saved findings update in place, with failed-save rollback and concurrent-edit checks. No archive/version UI or age-based editing limit.
- Case notes are deterministic by default. Analysts can Edit/Save/Cancel or Restore generated note. Saved edits are used in case downloads/bundles; subsequent findings changes trigger a review notice rather than overwrite their text.

## Storage and source conventions

`event_ref` is the normalized case/event ID. `case_id` identifies a saved collection. New folders use `investigations/CASE-12345/OSINT-#CASE-12345-Dec-7-2026/`, suffixing independent same-date lookups with -02, -03. An edit keeps its folder name. Screenshots are source-number PNGs alongside collection artifacts; other documents live in attachments/. Edited case notes live at event scope in case_note.json.

JSON is the native data format. CSV preserves JSON leaf paths/types. Collection status and provider verdict are distinct. Retain missing values as null and real zero/false values. A missing result is not a benign verdict. Manifests detect file changes; they are not signatures or a chain-of-custody system.

## Provider behavior to preserve

- RDAP first in notes; include available domain/nameservers/registration/network/abuse contact data. Defang start/end IPs. Do not call missing fields redacted without explicit provider evidence.
- Virus Total: `(N/M) (Last Analysis Date: ...) | report URL`. Manual Last Analysis Date and Vendors Analysis are required for recorded findings. Other properties/categories are optional. Keep related detected-file statements separate from vendor ratios.
- Bluecoat: `Symantec Bluecoat: Categorization; ... | Last Time Rated/Reviewed; ...`.
- Palo Alto: `Palo Alto URL Filtering: Categories; ... | Risk Level; ...`. Neither of these two note lines appends the provider URL; findings/exports retain it.
- AbuseIPDB: score/reports/reporters/activity/risk/date, then IP Details and report link. Never infer website Activity/Risk labels from API scores. Preserve raw pasted text and analyst overrides.
- URLScan is scan-only, with explicit visibility. Check result never resubmits. Manual Summary stays complete. Notes use workspace ordering: RDAP first, then shortest source sections first by default; custom order is available in Settings. API cannot supply website scan totals, Google Safe Browsing or current DNS; Additional data explains these gaps. Do not invent zero-day age labels.
- Hybrid Analysis uses GET https://hybrid-analysis.com/api/v2/search/hash; the old www host redirects and POST is retired. Preserve report status/errors separately from verdict. Findings limit visible report summaries to 10; JSON/CSV retain all returned records.
- ANY.RUN API is TI Lookup, separate from manual sandbox reports. No new sandbox submission workflow is implemented.

## Architecture and validation

Read [architecture](docs/architecture.md) and [adding sources](docs/adding_sources.md) before extending the code. Source capability metadata lives in osint/catalog.py and osint/providers.py. Manual definitions live in osint/manual.py. Formatting belongs in osint/outputs.py, not browser code.

Run the Python suite, JS syntax and the two JS regression scripts listed in README. Use a separate localhost server and temporary output for browser QA. Do not alter the analyst's running server or mix QA cases into their investigations. Production binds only to 127.0.0.1.

## Working rules

Standard distribution uses tools/build_release.py and pinned requirements-bundle.txt: source allowlist plus ready-to-import pure Python vendor libraries, metadata/licenses and a hash manifest. Analysts run python bootstrap.py web with installed Python; no setup, pip or venv process is used by the distribution. Start.cmd invokes the same launcher. Contributor source checkouts retain a separate setup action. API network permissions and OS execution policies remain outside application control. Publish the tested ZIP and checksum to GitHub Releases for the corresponding commit.

Preserve credentials, user records, and other contributors' changes. Do not delete historical data just because backward compatibility is unnecessary. The requested test reset has not been authorized yet; a private IOC inventory has been extracted first. Never package investigations, local-data, archives or secrets. Do not print credentials.

Keep UI concise, useful and provider-labelled. Use progressive disclosure. Source-specific refinements follow analyst samples; do not independently claim complete provider website/API parity. Prefer focused changes and meaningful tests over speculative abstractions or new infrastructure. No browser automation/OCR dependencies, external note-writing model, database, or frontend build step is needed.
