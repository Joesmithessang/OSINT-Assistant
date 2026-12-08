# Triage notes and exports

Notes are formatted locally from saved facts. API and manual observations stay separately attributable. Analysts may save a case-level text override; underlying source data and generated indicator notes remain unchanged.

## Layout

Start with `#CASE-ID`, then `Domain Analysis: indicator`, `IP Analysis: indicator`, `URL Analysis: indicator`, or `File hash Analysis: indicator`. Defang indicator URLs/domains/IPs. A single IOC needs no extra IOC label; multiple IOCs use numbered sections. Separate provider observations with a blank line, including repeated entries for the same provider.

Use `Key: value; Key: value` for ordinary fields, comma-separated bracketed lists, and pipes between major sections/reference links. API timestamps render as `7 Dec 2026, 12:30 UTC`; analyst-relative dates remain as entered. Missing values stay missing; zero and false remain meaningful. Do not include routine API/manual status metadata or collection IDs in concise provider lines.

## Approved provider rules

| Source | Note behavior |
| --- | --- |
| RDAP | First per IOC. Registration dates, domain/nameservers or network/range, organization/country and published abuse contact when available. Defang network endpoints. Only describe redaction when the provider explicitly reports it. |
| VirusTotal | `Virus Total: (6/93) (Last Analysis Date: 1 day ago) | URL`. Manual date and vendor analysis required for recorded findings; related detected-file statements remain separate from the ratio. API ratio uses returned analysis counts; exact website denominator parity is not assumed. |
| Symantec Bluecoat | `Symantec Bluecoat: Categorization; Finance | Last Time Rated/Reviewed; > 7 days`. No appended URL in this note line. |
| Palo Alto | `Palo Alto URL Filtering: Categories; Financial-Services | Risk Level; Low-Risk`. No appended URL in this note line. |
| AbuseIPDB | Score, total reports, reporters, explicit activity/risk/whitelist and date; then IP Details and reference. Do not infer activity/risk from scores. |
| URLScan | Follows workspace note order. Verdict/reference followed by complete Summary. API uses available scan facts; website-only scan totals, Safe Browsing and current DNS require manual input. No invented classification or zero-day domain age. |
| Hybrid Analysis | Up to three returned report summaries, verdict-bearing reports first; retain analysis state/error separately. State truncation; all returned reports remain in data exports. |
| ANY.RUN | Distinguish manual sandbox findings from API TI Lookup results. |
| Other sources | Recorded relevant fields and report references; refinements follow analyst examples. |

Additional data and custom fields enter notes only when opted in. URLScan's latest recorded manual Summary supplies its note rather than duplicating the API summary. Other independent API/manual observations remain visible separately.

## CSV contract

One row per JSON leaf: event_ref, collection_id, indicator, mode, source, provenance, json_pointer, value_type, value_json. Parse value_json as JSON to recover null/boolean/number/list/object/string values. This preserves multiline/Unicode text and array positions. Metadata formula prefixes are escaped for spreadsheet use. JSON/CSV represent collected fields, not every field a vendor may expose.

## Website manual findings

Sucuri records the malware heading/explanation and blacklist heading/count in multiline fields. Notes combine these in parentheses; optional site properties remain in JSON/CSV. URLVoid uses the displayed Detections Counts ratio in the note, with Report Summary properties available as optional fields. ANY.RUN has one Task URL control, stored as the report reference and used in notes. CentralOps groups each available field on a fresh indented section.

Manual text controls accept line breaks and wrap long strings. Provider text limits are 12,000 characters, or 30,000 for URLScan/AbuseIPDB pasted summaries; Additional data supports 30,000. Validation preserves overlong pasted text for correction. Manual JSON records allow up to 1 MiB, including Unicode escaping; report URLs allow 8,192 characters. These limits are enforced on save, not silently truncated.
