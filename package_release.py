"""Build a source-only ZIP suitable for copying into a SOC repository."""
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parent


def source_files():
    files = [ROOT / name for name in ('bootstrap.py', 'osint_assistant.py', 'web_app.py',
             'package_release.py', 'requirements.txt', 'requirements-bundle.txt', 'Start.cmd', 'docs/OSINT-Assistant-Analyst-Guide.docx', 'CONTRIBUTING.md', 'CHANGELOG.md', 'SECURITY.md', 'README.md', 'PROJECT_CONTEXT.md', 'AGENTS.md', '.gitignore', '.env.example')]
    for pattern in ('osint/*.py', 'osint/fixtures/*.json', 'web/*.html', 'web/*.js', 'web/*.css', 'docs/*.md', 'tests/*.py', 'tests/*.js', 'tools/*.py', '.github/workflows/*.yml', '.github/*.md'):
        files.extend(ROOT.glob(pattern))
    return sorted(set(files))


def build(destination=None):
    destination = Path(destination or ROOT / 'dist' / 'osint-assistant-source.zip')
    destination.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(destination, 'w', zipfile.ZIP_DEFLATED) as archive:
        for path in source_files():
            if path.is_symlink() or not path.resolve().is_relative_to(ROOT):
                raise ValueError('Release source must remain within the project')
            archive.write(path, 'osint-assistant/' + path.relative_to(ROOT).as_posix())
    return destination


if __name__ == '__main__':
    print(build())
