# OSINT Assistant

A local SOC workspace for collecting OSINT, organizing findings by case, and producing concise triage notes. Version 1.0.1.

[Download the Word analyst guide](docs/OSINT-Assistant-Analyst-Guide.docx) for the methodology, starting the application, analyst workflow and API usage/licensing table. The guide is included in both release ZIPs. Licensing and pricing references retain their stated review date; check current provider terms before deployment.

## Start

Download **[osint-assistant.zip from GitHub Releases](https://github.com/Joesmithessang/OSINT-Assistant/releases/latest)** and extract it. All required libraries are included. Python 3.10 or newer must already be installed.

From the extracted application folder:

```powershell
python bootstrap.py web
```

Open **http://127.0.0.1:8765**. Add `--open-browser` to open it automatically, or use **Start.cmd** on Windows. Stop with Ctrl+C. No setup, pip installation or virtual environment is needed. Cases and notes stay local; live provider lookups need permitted network access.

See [installation and troubleshooting](docs/installation.md). GitHub's automatic **Source code** download is for contributors and does not contain bundled libraries.

## Workflow

1. Enter a case/event ID and an IP, domain, URL or file hash.
2. Choose API, Manual, or both from the applicable sources. API requests are live; there is no Demo mode.
3. Review findings. Use **Add provider findings** to run another API lookup or record manual findings without repeating the investigation.
4. Paste a screenshot with Ctrl+V or choose a supporting file. Add optional context and choose whether it belongs in the note.
5. Add more IOCs to the same case. Edit/remove saved findings as needed.
6. Review the combined **Case triage note**. Edit and save it if needed, then copy or export it with the case data.

**Sources** lists the entire supported scope. **API keys** manages credentials for integrated providers. Windows stores keys in Credential Manager; other platforms use the environment variables in `.env.example`. Saved keys take precedence over environment variables. `.env` files are not loaded automatically.

URLScan submits a new scan with explicitly selected visibility. **Check result** retrieves an accepted scan without resubmitting. Hybrid Analysis looks up existing hash reports. ANY.RUN's API integration is TI Lookup, not sandbox submission, and needs the corresponding entitlement.

## Workspace settings

Open **Settings** to choose automatic or custom note order. Automatic puts RDAP first, then shorter source sections before longer ones. Custom lets you move sources up or down; RDAP stays first. You can also choose compact spacing and whether the findings form collapses after saving.

Preferences are stored in `investigations/.workspace-settings.json` and survive restarts. A different output folder has its own settings. They are excluded from the source release. Generated case notes use the current settings; analyst-edited notes are retained and marked for review when their generated source changes.

For WHOIS, choose RDAP, CentralOps, or **Other WHOIS Lookup**. The last option accepts records from your preferred service; use its report URL. **No Matching Results** and **Unable To Review** can be saved without entering findings.

## Storage and exports

```
investigations/
  CASE-12345/
    OSINT-#CASE-12345-Dec-7-2026/
      evidence.json
      evidence.csv
      triage_notes.txt
      evidence_summary.json
      osint_report.txt
      manifest.json
      virustotal-001.png
      attachments/
    case_note.json                 # only when the analyst saves an edited note
```

Further lookups on the same date use `-02`, `-03`, etc. Edits update the existing collection in place. There is no version history or editing deadline. An edited case note is retained when findings change; the UI asks you to review it or restore the generated note.

JSON and CSV contain all **collected** fields, not every field a provider might expose. The entire-case ZIP includes all current collections, attachments, combined JSON/CSV and the effective case note. Indicator-level exports remain source data and generated indicator notes.

## CLI / runbook integration

```powershell
python bootstrap.py collect iana.org --case CASE-12345 --sources rdap,virustotal
python bootstrap.py collect iana.org --case CASE-12345 --manual-sources bluecoat,paloalto
python bootstrap.py collect https://example.org/ --case CASE-12345 --sources urlscan --urlscan-visibility unlisted
python bootstrap.py doctor
```

Choose sources explicitly. A manual-only lookup makes no provider requests. `--result-json` emits status and absolute artifact paths; `--fail-on-incomplete` returns code 3 for incomplete API collection. Use `--output` to select a different case folder. See [runbook integration](docs/runbook_integration.md) for imports and command contracts.

## Development

Source contributors run `python bootstrap.py setup` first. Build the standard application ZIP with `python tools/build_release.py`, then validate it with `python tools/check_release.py`.

```powershell
.venv/Scripts/python.exe -m unittest -q
node --check web/app.js
node --check web/source_directory.js
node tests/test_provider_terms.js
node tests/test_manual_tabs.js
python bootstrap.py package
```

Node is needed only for frontend checks. Tests use mocked network responses and fixtures; they do not require real API keys. The contributor source ZIP is `dist/osint-assistant-source.zip`. It excludes saved investigations, credentials, local IOC inventories, archives and virtual environments.

| Location | Purpose |
| --- | --- |
| `osint/` | Provider collection, parsing, case storage and notes |
| `web/` | Static browser interface; no build step |
| `tests/` | Regression tests |
| `tools/` | Local maintenance utilities |
| `docs/` | Architecture, source-extension and workflow references |
| `investigations/`, `local-data/`, `archive/`, `dist/` | Local generated/private data; ignored by Git |

Start with [architecture](docs/architecture.md), [adding a source](docs/adding_sources.md), and [contributing](CONTRIBUTING.md). [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) gives coding agents the current product constraints.

## Local test IOC inventory

```powershell
.venv/Scripts/python.exe tools/export_test_iocs.py
```

Outputs `local-data/test-iocs/test-iocs.json` and `test-iocs.txt`. This inventories lookup inputs without deleting records. Related indicators found inside provider reports are intentionally excluded. Keep this local inventory out of the GitHub repository.
