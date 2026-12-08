# Case workspace

Each case/event contains one or more indicator collections. The case card lists its IOCs; Add IOC keeps the case selected and opens another lookup. Saved cases can be searched and reopened.

## Findings

Choose applicable sources during initial lookup, or use Add provider findings later. API-capable providers offer API lookup and manual entry. No-key RDAP works directly; other API providers require account credentials and entitlement. Refreshing a saved API row requires replacement confirmation. Manual entries are independent and remain intact.

Manual fields use provider labels. Additional data is always stored and appears in notes only when selected. Custom fields are key/value pairs with their own note-inclusion switch. AbuseIPDB can parse one pasted report into reviewable fields. Save records the effective values, original pasted text and explicit corrections.

Paste a PNG with Ctrl+V while entering manual findings, or use the shared file chooser/drop area. Each observation supports one PNG and one PDF/TXT/JSON/CSV/LOG document. Edit findings retains attachments unless replaced. Remove entry/source updates findings, counts, notes and exports.

## Notes and exports

The case note combines all current indicator collections. Edit note unlocks the text area; Save note stores analyst text at case scope. Cancel discards the draft. Restore generated note regenerates from current findings. Later source changes preserve edited notes and show a review notice.

Copy, case-note download and entire-case bundle use the effective case note. Indicator exports contain that indicator's collected data and generated note. JSON is the native record; CSV encodes every collected JSON leaf with its type/path. Attachments are retained as files, not transcribed.

## Storage

`investigations/<case>/OSINT-#<case>-<Mon>-<day>-<year>/` contains collection artifacts. Independent same-day collections get numeric suffixes. Changes save in place with no version history or time window. `case_note.json` lives directly under the case when an edited note exists.

The app verifies package hashes before reading/modifying findings. Concurrent changes from another tab reject a stale save. This protects ordinary local editing, not a forensic chain of custody.
