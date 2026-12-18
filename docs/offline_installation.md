# Offline Installation

Use the offline ZIP when the workstation cannot access PyPI. This removes package downloads from workstation setup; it does not bypass network policy or bundle Python.

## Analyst Setup

The bundled [Word analyst guide](OSINT-Assistant-Analyst-Guide.docx) covers setup, the complete workflow and the API licensing reference table.

1. Obtain the approved `osint-assistant-offline.zip` release through your team's software transfer process.
2. Extract **all** files into a writable local folder. Do not run from inside the ZIP.
3. Ensure Python 3.10 or newer is installed. The reported work laptop has Python 3.11.
4. Open **Setup.cmd** once. It creates a local `.venv`, checks bundled dependency hashes, installs locally, and checks dependencies. No administrator privileges are normally needed.
5. Open **Start.cmd**. Your browser opens the workspace. Keep the terminal open; Ctrl+C stops the server.
6. Create a case and choose Manual sources to check the basic workflow. Add API credentials only for sources your team uses.

Command-line equivalent:

```powershell
python bootstrap.py setup --offline
python bootstrap.py web --open-browser
```

Setup automatically selects offline installation whenever `wheelhouse/` exists. It never falls back to a package index if the bundle is damaged. Hash checks detect damaged files; they are not a publisher signature. Use a trusted release and your organization's software review process.

## Network And Troubleshooting

| Symptom | Action |
|---|---|
| Python not found | Ask your workstation support team for an approved Python 3.10+ installation. |
| Offline dependencies missing or damaged | Extract a fresh complete offline ZIP. Do not copy only the launch scripts. |
| Setup incomplete | Run Setup.cmd and check its final message before starting the app. |
| Cannot write files | Extract into a writable local folder. Avoid running directly from a read-only share. |
| Port already in use | Stop the earlier assistant terminal, or run `python bootstrap.py web --port 8766 --open-browser`. |
| API TLS, proxy, or access error | Request the approved proxy/certificate configuration and provider access from IT. Offline setup does not grant API access. Do not disable certificate verification. |

Manual entry, parsing, attachments, notes, and exports run locally. Visiting provider websites and performing API lookups require permitted network access. A successful installation does not prove those endpoints are accessible. Browser access and Python API access may use different proxy and certificate settings.

Cases and preferences are in `investigations/`. Keys remain local (Windows Credential Manager on Windows). Keep the working folder and back up case data according to team practice. To move the application, copy its data and source files but recreate `.venv` with Setup.cmd in the new location; virtual environments are not portable. Never distribute your working `.venv`, cases or keys as a team release.

## Maintainer Build

On a connected build machine, from the repository root:

```powershell
python tools/build_offline_bundle.py
```

The builder downloads universal wheels from PyPI, resolving for Python 3.10, and creates `dist/osint-assistant-offline.zip` plus its SHA-256 checksum. Wheel versions and hashes are recorded in the ZIP's `wheelhouse/manifest.json`. The original wheels retain their license files. Rebuilds may select newer compatible dependencies; test every release before distribution.

The release uses the source-package allowlist, plus downloaded wheels and startup instructions. It excludes local cases, credentials, environments and private deliverables. Only builder/launcher code belongs in Git; release ZIPs stay in ignored `dist/`. `python bootstrap.py package` continues to produce the separate source-only ZIP.

Validate each release by extracting into a fresh folder, running offline setup, `pip check`, the Python tests, and a manual-only lookup with package-index access disabled. Test on the team's actual Python and workstation policy before wider rollout.
