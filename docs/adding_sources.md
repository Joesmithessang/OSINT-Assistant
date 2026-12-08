# Adding or refining a source

Use one indicator type end-to-end before expanding coverage. Start with a representative provider result, the exact labels analysts see, and the desired note line.

1. **Register scope.** Add a stable ID to `REGISTRY` in `osint/providers.py`. Declare supported indicator kinds, optional lookup function, credential environment aliases and timeout. Add its label/group/description in `osint/catalog.py`. The UI directory and key management derive capabilities from this registry.
2. **Implement API collection if available.** Accept `(client, kind, value)` and return `(findings_dict, report_url)`. Use the provided HTTP client. Validate response identity and types; preserve meaningful false/zero values. Do not add implicit submission, retrying POST, or unsupported fallback calls. Manual-only sources need no adapter.
3. **Define manual fields.** Add exact provider labels to `osint/manual.py`. Use short hints and optional fields unless the analyst specifies requirements. Report URL, Additional data, attachments and custom key/value fields are shared controls.
4. **Add parsing only when useful.** For a single-paste workflow, retain the original text, parse known labels conservatively, flag ambiguity and expose corrections. Never infer reputation from unrelated numbers or turn missing content into a benign verdict.
5. **Define the note.** Extend `source_lines()`/`provider_note_lines()` and the provider order in `osint/outputs.py`. Add browser terminology/rendering only when generic fields are insufficient. CSV automatically exports collected JSON leaves; avoid duplicate export mappings.
6. **Validate the whole path.** Add a sanitized fixture and meaningful tests covering identity mismatch, missing/zero values, parsing, saved-source refresh, manual entry, expected note and JSON/CSV. Test failures without deleting previous results. Verify the browser for each supported indicator type; no key should ever appear in HTML, logs or exports.
7. **Document limits.** Update provider capabilities/terminology and the changelog. Note manual-only fields and account-dependent API availability. Avoid promising website/API parity without a matched report comparison.

Source IDs appear in saved JSON and attachment names. Do not rename them casually. User test data does not impose compatibility requirements, but cleanup must not delete it without an explicit request.
