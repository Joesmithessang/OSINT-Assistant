# Contributing

Read README and PROJECT_CONTEXT before changing behavior. This project prioritizes a simple analyst workflow and source-accurate notes.

## Local development

Run `python bootstrap.py setup`. Use a separate port and temporary output for UI work:

```powershell
python bootstrap.py web --port 8766 --output "$env:TEMP/osint-dev-cases"
```

Only select providers/indicators intended for live testing; there is no Demo mode. Automated tests use synthetic fixtures and patched network calls. Do not commit keys or test case folders.

## Change checklist

- Keep provider network logic, manual validation and note formatting in their respective modules.
- Add tests for meaningful new behavior or regressions; use sanitized fixtures.
- Run the Python suite and JS checks in README, then rebuild the source package.
- Explain the trigger, changed behavior, validation and limitations in the PR.
- Update current docs rather than appending contradictory historical instructions.

[Adding sources](docs/adding_sources.md) describes the integration path. [Architecture](docs/architecture.md) explains the data flow. CI checks Python on Windows/Linux and JavaScript syntax/regressions. No deployment or publication happens automatically.

## Release

Update `osint.__version__` and CHANGELOG, run checks, then run `python tools/build_release.py` and `python tools/check_release.py`. Publish the tested `dist/osint-assistant.zip` and checksum as GitHub Release assets for the matching commit. The standard ZIP includes ready-to-import libraries, their licenses, code and the Word guide, never local cases or keys. `python bootstrap.py package` builds a separate contributor source ZIP. Update pinned hashes in `requirements-bundle.txt` deliberately when upgrading libraries. Select a license before distributing the application under an open-source license; none is implied by this repository preparation.

For the first repository push, use the extracted source ZIP from `python bootstrap.py package`. It contains application code, tests, fixtures and documentation only. Do not copy investigations, screenshots, local inventories, credentials, workspace settings, virtual environments or archives into the repository. Set the repository remote only after the owner supplies it.
