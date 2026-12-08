# Architecture and methodology

## Data flow

1. `indicators.py` identifies and normalizes the lookup input. `catalog.py` and the provider registry determine applicable collection methods.
2. `engine.py` coordinates selected providers. Its HTTP client bounds requests, handles errors and avoids forwarding credentialed requests through arbitrary redirects.
3. API adapters return normalized findings plus provider references. `manual.py` validates analyst fields; `abuseipdb_manual.py` extracts labelled values from pasted text; `manual_edits.py` applies explicit corrections and custom fields.
4. `evidence.py` stages a complete collection package. `saved_findings.py` compares the original saved record and commits in-place updates with rollback on commit failure.
5. `outputs.py` formats deterministic provider notes and typed CSV. `cases.py` groups independent collections into case-level views/exports; `case_notes.py` stores an optional analyst-authored note.
6. `web_app.py` supplies the loopback HTTP API and static assets. `web/app.js` coordinates forms/views, `provider_terms.js` presents provider terminology, and `source_directory.js` renders the source catalog.

## Responsibilities

| Module | Owns |
| --- | --- |
| `catalog.py` | Source labels, groups, descriptions; capability directory |
| `providers.py`, `rdap.py`, `urlscan_scan.py` | Provider-specific network contracts and normalization |
| `engine.py` | Selected-source orchestration, statuses and test-fixture transport |
| `workspace.py` | API additions/refreshes on an existing indicator; current summary counts |
| `credentials.py` | Credential Manager/environment lookup; never report serialization |
| `manual.py`, `manual_edits.py`, `abuseipdb_manual.py` | Manual schemas, parsing and analyst corrections |
| `evidence.py`, `saved_findings.py` | Artifacts, attachment validation and safe replacement |
| `cases.py`, `case_notes.py` | Case grouping, note edits and bundles |
| `outputs.py`, `brief.py` | Notes/CSV and evidence coverage |

## Design decisions

**Collect facts before formatting.** API and manual entries stay separately attributable. A website label is not automatically equivalent to an API field; record the mapping and its limits. Store raw pasted text so an analyst can correct a parser without re-copying the report.

**No hidden analysis.** Notes follow explicit rules. An analyst decides relevance and disposition. Missing values remain missing; zero, false and conflicting observations are retained.

**One collection, editable findings.** Updating a source replaces its API row, leaving other rows and manual entries intact. A failed API attempt cannot erase successful saved findings. This is intentionally simpler than evidence versioning.

**Case note ownership.** Generated notes follow current findings. An analyst-edited note stays under analyst control; a digest detects when findings have changed and prompts review. Case-note save conflicts are rejected rather than silently overwriting another tab's work.

**Portable local runtime.** Standard-library HTTP server, Python packages, static HTML/CSS/JS and files on disk. No server database or frontend toolchain. Windows credentials are machine/user scoped; environment variables work elsewhere. This is a loopback tool, not a multi-user hosted service.

## HTTP boundaries

All application POST requests require the local session token and matching origin/host. Requests and uploaded files are bounded. Existing collection packages are verified before mutation. Public API lookups reject reserved/private indicators. URLScan scan submission requires explicit visibility and does not retry POST automatically.

`/api/sources` is the scope directory; `/api/keys*` manages credentials; `/api/collect` creates a collection; `/api/collect-source` enriches one saved source; `/api/manual` saves/edits observations; `/api/remove-finding` removes a source entry; `/api/event*` and `/api/case-notes*` provide case views/exports and note editing.

Synthetic provider fixtures remain internal test infrastructure. Production HTTP/CLI does not expose Demo mode.

Workspace preferences live in `osint/preferences.py`, with validation and atomic local saves. Generated source sections are sorted in `outputs.py`; case note generation receives the output folder preferences explicitly. Edited case notes remain independent. Preferences contain no provider findings or credentials.
