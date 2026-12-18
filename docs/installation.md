# Start OSINT Assistant

The standard application release includes all required libraries. You only need an installed Python 3.10 or newer and a browser. No setup command, pip installation or virtual environment is required.

## Download And Start

1. Download **osint-assistant.zip** from [GitHub Releases](https://github.com/Joesmithessang/OSINT-Assistant/releases/latest). Choose this named asset, not GitHub's automatically generated Source code ZIP.
2. Extract the entire ZIP into a writable local folder.
3. Open a terminal in the extracted `osint-assistant` folder and run:

```powershell
python bootstrap.py web
```

4. Open **http://127.0.0.1:8765** in your browser. Keep the terminal open; Ctrl+C stops the server.

To open the browser automatically, use `python bootstrap.py web --open-browser`. Windows users can also double-click **Start.cmd**. It uses the same installed Python and launcher.

The [Word analyst guide](OSINT-Assistant-Analyst-Guide.docx) explains the methodology, workflow and API licensing reference table.

## What Runs Locally

The launcher imports the included `vendor` libraries within the Python process you start. It does not install anything, launch a Python executable from `.venv`, or contact a package index. An old `.venv` is ignored when the bundled release is present. Package metadata and third-party licenses are retained under `vendor`. Do not remove `vendor` or `bundled-libraries.json`.

Cases, attachments, parsing, notes and exports stay local. Provider websites and live API lookups still require permitted network access and applicable API credentials. API access may need a different proxy or certificate configuration from your browser.

## Troubleshooting

| Symptom | Action |
|---|---|
| Python not found | Ask workstation support for an approved Python 3.10+ installation. |
| Windows blocks Python or reports access denied immediately | Capture the exact message and blocked executable path for IT. A missing setup step does not explain an operating-system execution block. This release avoids starting `.venv` Python, but cannot override workplace policy blocking installed Python or scripts. |
| Bundled libraries missing or damaged | Extract a fresh complete application ZIP. The launcher does not download replacements. |
| Missing library with a source checkout | Use the standard release asset. Contributor source checkouts require development setup. |
| Browser does not open | Omit `--open-browser` and visit the displayed localhost URL yourself. |
| Port already in use | Stop the previous assistant, or run `python bootstrap.py web --port 8766`. |
| Cannot save data | Use a writable local folder and check folder permissions. |
| API certificate, proxy or access error | Obtain approved provider access and network configuration from IT. Do not disable certificate verification. |

## Keep Your Cases

Cases and preferences are in `investigations/`. Credentials remain local, in Windows Credential Manager on Windows. Back up case data according to team practice. When updating, extract into a new folder, stop the old instance, then copy your `investigations` folder into the new workspace. The release contains no cases or keys. No virtual environment needs to be copied or recreated.

## Maintainer Build

From a connected contributor checkout:

```powershell
python tools/build_release.py
python tools/check_release.py
```

The builder verifies pinned universal wheels from `requirements-bundle.txt`, prepares ready-to-import libraries on the build machine, and produces `dist/osint-assistant.zip` plus its SHA-256 checksum. It includes the Word guide and dependency licenses while excluding cases, keys, build paths and executable library components. Hashes detect damaged files, not publisher identity; distribute through your team's normal software process.

`check_release.py` extracts into a temporary folder with spaces, disables site packages, plants an unusable `.venv` to confirm it is ignored, checks doctor/manual collection and runs the regression suite. It makes no provider requests. Publish the tested ZIP and checksum as GitHub Release assets for the matching commit.

`python bootstrap.py package` produces `dist/osint-assistant-source.zip` for contributors. Source checkouts can use `python bootstrap.py setup` to create a development environment; analysts do not need this step.
