# Standalone and runbook integration

Extract the standard application release (including vendor and bundled-libraries.json) into an independent folder or a SOC repository. The assistant has no dependency on the parent runbook. Use installed Python directly; no setup or virtual environment is needed. Existing Windows Credential Manager keys are scoped to the current user/machine, not copied into the repo.

```powershell
python bootstrap.py web
python bootstrap.py collect iana.org --case CASE-12345 --sources rdap --result-json --fail-on-incomplete
```

Use an absolute bootstrap.py path when invoking from another directory. The bootstrap defaults output to its own investigations folder. `--output PATH` overrides it. A case ID and explicit API/manual source selection are required. API collection is live. Manual-only mode makes no provider requests.

`--result-json` prints one JSON object with collection ID, mode, overall status, summary and absolute artifact paths. It cannot be combined with verbose/list-sources output. Exit 0 means the command completed; 2 is invalid input/configuration; with `--fail-on-incomplete`, exit 3 means an API collection is incomplete. Inspect per-source statuses to understand partial results. No command sends notes to a warroom automatically.

## Manual imports

`--manual FILE.json` imports an observation; `--manual-screenshot FILE.json IMAGE.png` additionally attaches a PNG. Select the source using `--manual-sources`.

```json
{
  "source": "bluecoat",
  "indicator": "example.org",
  "observed_at": "2026-12-07T12:00:00Z",
  "report_url": "https://sitereview.bluecoat.com/",
  "observation": "",
  "fields": {"categories": "Finance", "last_reviewed": "> 7 days"},
  "review_status": "recorded",
  "additional_data": "",
  "include_additional_in_notes": false
}
```

Use provider keys from manual.py. Include a timezone in observed_at. Additional data inclusion must be a JSON boolean. Import validation rejects unknown fields/source mismatches and malformed typed values. `--cache-from evidence.json` can reuse verified matching live findings less than 15 minutes old; URLScan submissions are not reused through this cache.
